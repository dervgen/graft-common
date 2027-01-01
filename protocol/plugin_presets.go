package protocol

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
)

//go:embed curated_presets.json
var embeddedCuratedPresetsJSON []byte

// Canonical capability bundle tags assigned to curated MCP plugin presets.
const (
	PresetBundle3DStudio     = "3d_studio"
	PresetBundleVibeCoding   = "vibe_coding"
	PresetBundleCloudCompute = "cloud_compute"
)

// ValidPresetBundleTags returns the canonical set of capability bundle tags in deterministic order.
func ValidPresetBundleTags() []string {
	return []string{
		PresetBundle3DStudio,
		PresetBundleVibeCoding,
		PresetBundleCloudCompute,
	}
}

// IsValidPresetBundleTag reports whether tag (case- and whitespace-normalized) is a canonical preset bundle tag.
func IsValidPresetBundleTag(tag string) bool {
	switch strings.ToLower(strings.TrimSpace(tag)) {
	case PresetBundle3DStudio, PresetBundleVibeCoding, PresetBundleCloudCompute:
		return true
	default:
		return false
	}
}

// CuratedPluginPresetSummary describes the canonical cross-repo metadata for one
// curated MCP plugin preset shared across control-plane and agent plugin catalogs.
type CuratedPluginPresetSummary struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Category       string   `json:"category"`
	DefaultMaxTier string   `json:"default_max_tier"`
	Bundles        []string `json:"bundles,omitempty"`
}

func cloneCuratedPresetSummary(in CuratedPluginPresetSummary) CuratedPluginPresetSummary {
	out := in
	if len(in.Bundles) > 0 {
		out.Bundles = slices.Clone(in.Bundles)
	}
	return out
}

type curatedPresetsFile struct {
	SchemaVersion string                       `json:"schema_version"`
	Presets       []CuratedPluginPresetSummary `json:"presets"`
}

var (
	curatedPresetsOnce sync.Once
	curatedPresetsList []CuratedPluginPresetSummary
	curatedPresetsByID map[string]CuratedPluginPresetSummary
	curatedPresetsErr  error
)

func parseCuratedPluginPresets(raw []byte) ([]CuratedPluginPresetSummary, map[string]CuratedPluginPresetSummary, error) {
	var doc curatedPresetsFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, nil, fmt.Errorf("protocol: decode curated_presets.json: %w", err)
	}
	if strings.TrimSpace(doc.SchemaVersion) == "" {
		return nil, nil, fmt.Errorf("protocol: curated_presets.json missing schema_version")
	}
	if len(doc.Presets) == 0 {
		return nil, nil, fmt.Errorf("protocol: curated_presets.json has empty presets list")
	}
	byID := make(map[string]CuratedPluginPresetSummary, len(doc.Presets))
	list := make([]CuratedPluginPresetSummary, 0, len(doc.Presets))
	for i, p := range doc.Presets {
		id := strings.TrimSpace(p.ID)
		if id == "" || id != strings.ToLower(id) {
			return nil, nil, fmt.Errorf("protocol: preset[%d] has invalid id %q", i, p.ID)
		}
		if strings.TrimSpace(p.Name) == "" || strings.TrimSpace(p.Category) == "" {
			return nil, nil, fmt.Errorf("protocol: preset %q missing required name or category", id)
		}
		switch p.DefaultMaxTier {
		case "A", "B", "C":
		default:
			return nil, nil, fmt.Errorf("protocol: preset %q has invalid default_max_tier %q", id, p.DefaultMaxTier)
		}
		if _, dup := byID[id]; dup {
			return nil, nil, fmt.Errorf("protocol: duplicate curated preset id %q", id)
		}
		if len(p.Bundles) == 0 {
			return nil, nil, fmt.Errorf("protocol: preset %q missing required bundles tags", id)
		}
		seenBundles := make(map[string]struct{}, len(p.Bundles))
		normBundles := make([]string, 0, len(p.Bundles))
		for _, rawBundle := range p.Bundles {
			norm := strings.ToLower(strings.TrimSpace(rawBundle))
			if norm == "" || norm != rawBundle || !IsValidPresetBundleTag(norm) {
				return nil, nil, fmt.Errorf("protocol: preset %q has invalid bundle tag %q", id, rawBundle)
			}
			if _, dup := seenBundles[norm]; dup {
				return nil, nil, fmt.Errorf("protocol: preset %q has duplicate bundle tag %q", id, norm)
			}
			seenBundles[norm] = struct{}{}
			normBundles = append(normBundles, norm)
		}
		entry := CuratedPluginPresetSummary{
			ID:             id,
			Name:           p.Name,
			Category:       p.Category,
			DefaultMaxTier: p.DefaultMaxTier,
			Bundles:        normBundles,
		}
		byID[id] = entry
		list = append(list, entry)
	}
	return list, byID, nil
}

func loadCuratedPluginPresets() ([]CuratedPluginPresetSummary, map[string]CuratedPluginPresetSummary, error) {
	curatedPresetsOnce.Do(func() {
		curatedPresetsList, curatedPresetsByID, curatedPresetsErr = parseCuratedPluginPresets(embeddedCuratedPresetsJSON)
	})
	if curatedPresetsErr != nil {
		return nil, nil, curatedPresetsErr
	}
	out := make([]CuratedPluginPresetSummary, len(curatedPresetsList))
	for i, p := range curatedPresetsList {
		out[i] = cloneCuratedPresetSummary(p)
	}
	return out, curatedPresetsByID, nil
}

// CuratedPluginPresets returns a defensive copy of all canonical curated MCP plugin presets.
func CuratedPluginPresets() []CuratedPluginPresetSummary {
	presets, _, err := loadCuratedPluginPresets()
	if err != nil {
		panic(err)
	}
	return presets
}

// CuratedPluginPresetIDs returns the canonical curated plugin preset IDs in catalog order.
func CuratedPluginPresetIDs() []string {
	presets := CuratedPluginPresets()
	ids := make([]string, len(presets))
	for i, p := range presets {
		ids[i] = p.ID
	}
	return ids
}

// CuratedPluginPresetByID looks up a canonical curated MCP plugin preset by case-normalized ID
// and returns a defensive copy when found.
func CuratedPluginPresetByID(id string) (CuratedPluginPresetSummary, bool) {
	_, byID, err := loadCuratedPluginPresets()
	if err != nil {
		panic(err)
	}
	norm := strings.ToLower(strings.TrimSpace(id))
	if norm == "" {
		return CuratedPluginPresetSummary{}, false
	}
	p, ok := byID[norm]
	if !ok {
		return CuratedPluginPresetSummary{}, false
	}
	return cloneCuratedPresetSummary(p), true
}

// PresetsForBundle returns sorted canonical preset IDs assigned to bundleTag.
// Returns nil when bundleTag is empty or not a recognized canonical preset bundle tag.
func PresetsForBundle(bundleTag string) []string {
	norm := strings.ToLower(strings.TrimSpace(bundleTag))
	if !IsValidPresetBundleTag(norm) {
		return nil
	}
	presets, _, err := loadCuratedPluginPresets()
	if err != nil {
		panic(err)
	}
	out := make([]string, 0, len(presets))
	for _, p := range presets {
		if slices.Contains(p.Bundles, norm) {
			out = append(out, p.ID)
		}
	}
	slices.Sort(out)
	return out
}

// ExclusivePresetsOutsideBundle returns sorted canonical preset IDs that are NOT assigned to bundleTag
// (for example, ExclusivePresetsOutsideBundle(PresetBundleVibeCoding) derives the 3D-exclusive preset denylist).
// Returns nil when bundleTag is empty or not a recognized canonical preset bundle tag.
func ExclusivePresetsOutsideBundle(bundleTag string) []string {
	norm := strings.ToLower(strings.TrimSpace(bundleTag))
	if !IsValidPresetBundleTag(norm) {
		return nil
	}
	presets, _, err := loadCuratedPluginPresets()
	if err != nil {
		panic(err)
	}
	out := make([]string, 0, len(presets))
	for _, p := range presets {
		if !slices.Contains(p.Bundles, norm) {
			out = append(out, p.ID)
		}
	}
	slices.Sort(out)
	return out
}
