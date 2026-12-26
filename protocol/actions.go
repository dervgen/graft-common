package protocol

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	// MaxActionDescriptorsPerAgent bounds local/repo action descriptors advertised in a heartbeat.
	MaxActionDescriptorsPerAgent = 64
	// MaxActionParamOverrides bounds parameter keys in ActionDescriptor.ParamTierOverrides.
	MaxActionParamOverrides = 12
	// MaxActionParamOverrideValues bounds value-to-tier entries per parameter override.
	MaxActionParamOverrideValues = 16
	// MaxActionOverrideKeyLen bounds a parameter name key in ParamTierOverrides.
	MaxActionOverrideKeyLen = 64
	// MaxActionOverrideValLen bounds a parameter value literal in ParamTierOverrides.
	MaxActionOverrideValLen = 128

	maxUpdatePhaseLen   = 48
	maxUpdateVersionLen = 64
	maxUpdateErrCodeLen = 64
)

var (
	actionIDPattern         = regexp.MustCompile(`^(?:(?:repo|host):)?[a-z0-9][a-z0-9_-]{1,47}$`)
	actionParamKeyPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	updatePhasePattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9_.:-]{0,47}$`)
	updateVersionPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
	updateErrorCodePattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$`)
	validActionCategories   = map[string]bool{"deploy": true, "release": true, "test": true, "build": true, "ops": true, "cloud": true, "diag": true}
	validActionSources      = map[string]bool{"host_extension": true, "repo_playbook": true, "repo_script": true}
	forbiddenActionKeyParts = []string{"secret", "token", "password", "passwd", "private_key", "api_key", "credential", "script_path"}
)

// UpdateStatusSummary reports non-sensitive local self-update state from graft-agent.
type UpdateStatusSummary struct {
	Phase         string `json:"phase,omitempty"`
	TargetVersion string `json:"target_version,omitempty"`
	LastErrorCode string `json:"last_error_code,omitempty"`
	FailedCount   int    `json:"failed_count,omitempty"`
}

// ActionDescriptor advertises strictly sanitized, non-sensitive metadata for one
// locally registered host extension or trust-pinned repository playbook action during heartbeat.
// It never carries script paths, source code, or secret environment variable names.
type ActionDescriptor struct {
	ParamTierOverrides map[string]map[string]string `json:"param_tier_overrides,omitempty"`
	ActionID           string                       `json:"action_id"`
	Category           string                       `json:"category,omitempty"`
	BaseTier           string                       `json:"base_tier"`
	Source             string                       `json:"source,omitempty"`
	Destructive        bool                         `json:"destructive,omitempty"`
	DefaultDryRun      bool                         `json:"default_dry_run,omitempty"`
}

// NormalizeActionRiskTier normalizes an action risk tier ("A", "B", or "C") and fails closed to "C".
func NormalizeActionRiskTier(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "A":
		return "A"
	case "B":
		return "B"
	case "C":
		return "C"
	default:
		return "C"
	}
}

func actionTierRank(tier string) int {
	switch tier {
	case "A":
		return 1
	case "B":
		return 2
	default:
		return 3
	}
}

func maxActionTier(a, b string) string {
	na := NormalizeActionRiskTier(a)
	nb := NormalizeActionRiskTier(b)
	if actionTierRank(nb) > actionTierRank(na) {
		return nb
	}
	return na
}

func isForbiddenActionParamKey(key string) bool {
	lower := strings.ToLower(key)
	for _, bad := range forbiddenActionKeyParts {
		if strings.Contains(lower, bad) {
			return true
		}
	}
	return false
}

func isSafeOverrideValue(val string) bool {
	if val == "" || len(val) > MaxActionOverrideValLen {
		return false
	}
	if strings.Contains(val, "..") || strings.ContainsAny(val, `/\`) {
		return false
	}
	for i := 0; i < len(val); i++ {
		c := val[i]
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

// ValidateActionDescriptor checks strict naming, risk tier monotonicity, and non-sensitive bounds.
func ValidateActionDescriptor(d ActionDescriptor) error {
	if !actionIDPattern.MatchString(d.ActionID) {
		return fmt.Errorf("protocol: invalid action_id %q", d.ActionID)
	}
	if d.Category != "" && !validActionCategories[d.Category] {
		return fmt.Errorf("protocol: invalid action category %q for %q", d.Category, d.ActionID)
	}
	if d.Source != "" && !validActionSources[d.Source] {
		return fmt.Errorf("protocol: invalid action source %q for %q", d.Source, d.ActionID)
	}
	baseTier := strings.ToUpper(strings.TrimSpace(d.BaseTier))
	if baseTier != "A" && baseTier != "B" && baseTier != "C" {
		return fmt.Errorf("protocol: invalid action base_tier %q for %q", d.BaseTier, d.ActionID)
	}
	if d.Destructive && baseTier != "C" {
		return fmt.Errorf("protocol: destructive action %q must have base_tier C, got %q", d.ActionID, baseTier)
	}
	if len(d.ParamTierOverrides) > MaxActionParamOverrides {
		return fmt.Errorf("protocol: action %q param_tier_overrides exceeds %d keys", d.ActionID, MaxActionParamOverrides)
	}
	for paramKey, valMap := range d.ParamTierOverrides {
		if len(paramKey) > MaxActionOverrideKeyLen || !actionParamKeyPattern.MatchString(paramKey) || isForbiddenActionParamKey(paramKey) {
			return fmt.Errorf("protocol: action %q has invalid param_tier_overrides key %q", d.ActionID, paramKey)
		}
		if len(valMap) > MaxActionParamOverrideValues {
			return fmt.Errorf("protocol: action %q param_tier_overrides[%q] exceeds %d values", d.ActionID, paramKey, MaxActionParamOverrideValues)
		}
		for paramVal, tierRaw := range valMap {
			if !isSafeOverrideValue(paramVal) {
				return fmt.Errorf("protocol: action %q param_tier_overrides[%q] has unsafe value %q", d.ActionID, paramKey, paramVal)
			}
			tier := strings.ToUpper(strings.TrimSpace(tierRaw))
			if tier != "A" && tier != "B" && tier != "C" {
				return fmt.Errorf("protocol: action %q param_tier_overrides[%q][%q] invalid tier %q", d.ActionID, paramKey, paramVal, tierRaw)
			}
			if actionTierRank(tier) < actionTierRank(baseTier) {
				return fmt.Errorf("protocol: action %q param_tier_overrides[%q][%q] cannot downgrade base_tier %s to %s", d.ActionID, paramKey, paramVal, baseTier, tier)
			}
		}
	}
	return nil
}

// SanitizeActionDescriptor normalizes, bounds, and fail-closed hardens a single ActionDescriptor.
// Returns (zero, false) when ActionID is invalid.
func SanitizeActionDescriptor(raw ActionDescriptor) (ActionDescriptor, bool) {
	actionID := strings.ToLower(strings.TrimSpace(raw.ActionID))
	if !actionIDPattern.MatchString(actionID) {
		return ActionDescriptor{}, false
	}
	cat := strings.ToLower(strings.TrimSpace(raw.Category))
	if !validActionCategories[cat] {
		cat = ""
	}
	src := strings.ToLower(strings.TrimSpace(raw.Source))
	if !validActionSources[src] {
		src = ""
	}
	baseTier := NormalizeActionRiskTier(raw.BaseTier)
	if raw.Destructive {
		baseTier = "C"
	}

	var overrides map[string]map[string]string
	if len(raw.ParamTierOverrides) > 0 {
		paramKeys := make([]string, 0, len(raw.ParamTierOverrides))
		for k := range raw.ParamTierOverrides {
			paramKeys = append(paramKeys, k)
		}
		sort.Strings(paramKeys)
		for _, rawKey := range paramKeys {
			if len(overrides) >= MaxActionParamOverrides {
				break
			}
			k := strings.TrimSpace(rawKey)
			if len(k) > MaxActionOverrideKeyLen || !actionParamKeyPattern.MatchString(k) || isForbiddenActionParamKey(k) {
				continue
			}
			rawValMap := raw.ParamTierOverrides[rawKey]
			if len(rawValMap) == 0 {
				continue
			}
			valKeys := make([]string, 0, len(rawValMap))
			for vk := range rawValMap {
				valKeys = append(valKeys, vk)
			}
			sort.Strings(valKeys)
			cleanVals := make(map[string]string, min(len(valKeys), MaxActionParamOverrideValues))
			for _, rawVal := range valKeys {
				if len(cleanVals) >= MaxActionParamOverrideValues {
					break
				}
				v := strings.TrimSpace(StripANSI(rawVal))
				if !isSafeOverrideValue(v) {
					continue
				}
				// Monotonic risk escalation: never allow an override to lower baseTier.
				cleanVals[v] = maxActionTier(baseTier, rawValMap[rawVal])
			}
			if len(cleanVals) > 0 {
				if overrides == nil {
					overrides = make(map[string]map[string]string, min(len(paramKeys), MaxActionParamOverrides))
				}
				overrides[k] = cleanVals
			}
		}
	}

	return ActionDescriptor{
		ActionID:           actionID,
		Category:           cat,
		BaseTier:           baseTier,
		ParamTierOverrides: overrides,
		Destructive:        raw.Destructive,
		DefaultDryRun:      raw.DefaultDryRun,
		Source:             src,
	}, true
}

// SanitizeActionDescriptors filters, deduplicates, hardens, and bounds action descriptors
// to at most MaxActionDescriptorsPerAgent entries for safe heartbeat transport and storage.
func SanitizeActionDescriptors(in []ActionDescriptor) []ActionDescriptor {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, min(len(in), MaxActionDescriptorsPerAgent))
	out := make([]ActionDescriptor, 0, min(len(in), MaxActionDescriptorsPerAgent))
	for _, raw := range in {
		if len(out) >= MaxActionDescriptorsPerAgent {
			break
		}
		clean, ok := SanitizeActionDescriptor(raw)
		if !ok {
			continue
		}
		if _, dup := seen[clean.ActionID]; dup {
			continue
		}
		seen[clean.ActionID] = struct{}{}
		out = append(out, clean)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// EffectiveTier computes the monotonically escalated risk tier ("A", "B", or "C") for d
// given candidate run_action params. It fails closed to "C" for destructive or unknown tiers.
func (d ActionDescriptor) EffectiveTier(params map[string]any) string {
	tier := NormalizeActionRiskTier(d.BaseTier)
	if d.Destructive || tier == "C" {
		return "C"
	}
	for paramName, valMap := range d.ParamTierOverrides {
		rawVal, exists := params[paramName]
		if !exists || rawVal == nil {
			continue
		}
		strVal, ok := scalarParamString(rawVal)
		if !ok {
			continue
		}
		if overrideTier, matched := valMap[strVal]; matched {
			tier = maxActionTier(tier, overrideTier)
			if tier == "C" {
				return "C"
			}
		}
	}
	return tier
}

func scalarParamString(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case bool:
		return strconv.FormatBool(x), true
	case int:
		return strconv.Itoa(x), true
	case int64:
		return strconv.FormatInt(x, 10), true
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64), true
	case json.Number:
		return x.String(), true
	default:
		return "", false
	}
}

// SanitizeUpdateStatusSummary normalizes and bounds an optional heartbeat UpdateStatusSummary.
// Returns nil when in is nil or contains no valid fields after sanitization.
func SanitizeUpdateStatusSummary(in *UpdateStatusSummary) *UpdateStatusSummary {
	if in == nil {
		return nil
	}
	phase := strings.ToLower(strings.TrimSpace(StripANSI(in.Phase)))
	if len(phase) > maxUpdatePhaseLen || !updatePhasePattern.MatchString(phase) {
		phase = ""
	}
	targetVer := strings.TrimSpace(StripANSI(in.TargetVersion))
	if len(targetVer) > maxUpdateVersionLen || !updateVersionPattern.MatchString(targetVer) {
		targetVer = ""
	}
	errCode := strings.TrimSpace(StripANSI(in.LastErrorCode))
	if len(errCode) > maxUpdateErrCodeLen || !updateErrorCodePattern.MatchString(errCode) {
		errCode = ""
	}
	failedCount := max(0, in.FailedCount)
	if phase == "" && targetVer == "" && errCode == "" && failedCount == 0 {
		return nil
	}
	return &UpdateStatusSummary{
		Phase:         phase,
		TargetVersion: targetVer,
		LastErrorCode: errCode,
		FailedCount:   failedCount,
	}
}
