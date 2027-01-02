package workspace

import (
	"net/url"
	"sort"
	"strings"
	"time"
)

// BaselineDedupGroup describes a set of duplicate baseline workspaces sharing
// the same normalized repository identity and branch/ref key.
type BaselineDedupGroup struct {
	MergedExpiresAt    time.Time      `json:"merged_expires_at,omitzero"`
	RepoKey            string         `json:"repo_key"`
	Branch             string         `json:"branch"`
	CanonicalID        string         `json:"canonical_id"`
	MergedMode         PermissionMode `json:"merged_mode"`
	MergedForkCeiling  PermissionMode `json:"merged_fork_ceiling"`
	RedundantIDs       []string       `json:"redundant_ids,omitempty"`
	ProtectedPinned    []string       `json:"protected_pinned,omitempty"`
	SkippedActiveRefs  []string       `json:"skipped_active_refs,omitempty"`
	MergedNeverExpires bool           `json:"merged_never_expires,omitempty"`
}

// BaselineDedupPlan is the deterministic, zero-I/O deduplication plan produced
// by PlanBaselineDeduplication.
type BaselineDedupPlan struct {
	Groups            []BaselineDedupGroup `json:"groups,omitempty"`
	RedundantIDs      []string             `json:"redundant_ids,omitempty"`
	ProtectedPinned   []string             `json:"protected_pinned,omitempty"`
	SkippedActiveRefs []string             `json:"skipped_active_refs,omitempty"`
}

// NormalizeBaselineRepoKey derives a canonical lowercase repository key from
// RepoURL or an owner/repo shorthand. Returns "" when neither carries a
// canonical remote/owner repository identity.
func NormalizeBaselineRepoKey(repoURL, repo string) string {
	rawURL := strings.TrimSpace(repoURL)
	if rawURL != "" {
		if key := canonicalizeRepoURL(rawURL); key != "" {
			return key
		}
	}
	rawRepo := strings.TrimSpace(repo)
	if rawRepo == "" {
		return ""
	}
	if strings.Contains(rawRepo, "://") {
		return canonicalizeRepoURL(rawRepo)
	}
	trimmed := strings.TrimSuffix(strings.Trim(strings.ToLower(rawRepo), "/"), ".git")
	parts := strings.Split(trimmed, "/")
	if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
		return "github.com/" + parts[0] + "/" + parts[1]
	}
	if len(parts) >= 3 && parts[0] != "" && parts[1] != "" && parts[2] != "" && strings.Contains(parts[0], ".") {
		return strings.Join(parts, "/")
	}
	return ""
}

func canonicalizeRepoURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	// Handle SCP-style git@host:owner/repo.git
	if !strings.Contains(trimmed, "://") && strings.Contains(trimmed, ":") && strings.Contains(trimmed, "@") {
		at := strings.IndexByte(trimmed, '@')
		colon := strings.IndexByte(trimmed[at+1:], ':')
		if colon > 0 {
			host := strings.ToLower(strings.TrimSpace(trimmed[at+1 : at+1+colon]))
			pathPart := strings.TrimSuffix(strings.Trim(strings.ToLower(trimmed[at+1+colon+1:]), "/"), ".git")
			if host != "" && pathPart != "" {
				return host + "/" + pathPart
			}
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return ""
	}
	host := strings.ToLower(strings.TrimSpace(u.Host))
	pathPart := strings.TrimSuffix(strings.Trim(strings.ToLower(u.Path), "/"), ".git")
	if pathPart == "" || !strings.Contains(pathPart, "/") {
		return ""
	}
	return host + "/" + pathPart
}

func isHexCommitSHA(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

func baselineEffectiveBranchKey(ws Workspace) (branchLabel, groupSuffix string) {
	branch := strings.TrimSpace(ws.Branch)
	if ws.BaseRefSource == BaseRefSourceExplicitSHA || isHexCommitSHA(branch) {
		sha := strings.ToLower(strings.TrimSpace(ws.BaseSHA))
		if sha == "" {
			sha = strings.ToLower(branch)
		}
		if sha == "" {
			sha = ws.ID
		}
		return branch, "sha:" + sha
	}
	return branch, "branch:" + branch
}

func higherPermissionMode(a, b PermissionMode) PermissionMode {
	if b.rank() > a.rank() {
		return b
	}
	if a.Valid() {
		return a
	}
	return b
}

// baselineBetterCanonical reports whether a should outrank b as the canonical
// baseline within a duplicate group.
func baselineBetterCanonical(a, b Workspace) bool {
	if a.Pinned != b.Pinned {
		return a.Pinned
	}
	aCeil := a.EffectiveForkCeiling().rank()
	bCeil := b.EffectiveForkCeiling().rank()
	if aCeil != bCeil {
		return aCeil > bCeil
	}
	aMode := a.Mode.rank()
	bMode := b.Mode.rank()
	if aMode != bMode {
		return aMode > bMode
	}
	if !a.SyncedAt.Equal(b.SyncedAt) {
		return a.SyncedAt.After(b.SyncedAt)
	}
	aAct := a.ActivityTime()
	bAct := b.ActivityTime()
	if !aAct.Equal(bAct) {
		return aAct.After(bAct)
	}
	return a.ID < b.ID
}

// PlanBaselineDeduplication computes a deterministic, zero-I/O deduplication plan
// for duplicate baseline workspaces sharing the same normalized repository and
// branch key.
//
// Invariants:
//   - Only KindBaseline workspaces with a non-empty normalized repository key participate.
//   - Baselines on different branches or locked to an explicit commit SHA are never merged.
//   - Pinned baselines are never placed into RedundantIDs; if multiple baselines in a group
//     are Pinned, the highest-ranked Pinned baseline is elected CanonicalID and the other
//     Pinned entries are recorded in ProtectedPinned.
//   - Non-pinned duplicates present in referencedIDs are recorded in SkippedActiveRefs and
//     never placed into RedundantIDs.
//   - Canonical monotonic upper bounds (MergedMode, MergedForkCeiling, MergedExpiresAt) are
//     computed so retiring redundant siblings never downgrades permissions or shortens TTL.
func PlanBaselineDeduplication(all []Workspace, referencedIDs map[string]bool) BaselineDedupPlan {
	type dedupKey struct {
		repoKey     string
		branchGroup string
	}
	grouped := make(map[dedupKey][]Workspace)
	branchLabels := make(map[dedupKey]string)

	for _, ws := range all {
		if ws.Kind.Normalized() != KindBaseline {
			continue
		}
		repoKey := NormalizeBaselineRepoKey(ws.RepoURL, ws.Repo)
		if repoKey == "" {
			continue
		}
		label, suffix := baselineEffectiveBranchKey(ws)
		k := dedupKey{repoKey: repoKey, branchGroup: suffix}
		grouped[k] = append(grouped[k], ws)
		if _, ok := branchLabels[k]; !ok {
			branchLabels[k] = label
		}
	}

	plan := BaselineDedupPlan{}
	for k, members := range grouped {
		if len(members) < 2 {
			continue
		}
		sorted := make([]Workspace, len(members))
		copy(sorted, members)
		sort.Slice(sorted, func(i, j int) bool {
			return baselineBetterCanonical(sorted[i], sorted[j])
		})
		canonical := sorted[0]
		mergedMode := canonical.Mode
		mergedCeiling := canonical.EffectiveForkCeiling()
		mergedExpiresAt := canonical.ExpiresAt
		mergedNeverExpires := canonical.ExpiresAt.IsZero()

		group := BaselineDedupGroup{
			RepoKey:     k.repoKey,
			Branch:      branchLabels[k],
			CanonicalID: canonical.ID,
		}

		for _, dup := range sorted[1:] {
			mergedMode = higherPermissionMode(mergedMode, dup.Mode)
			mergedCeiling = higherPermissionMode(mergedCeiling, dup.EffectiveForkCeiling())
			if dup.ExpiresAt.IsZero() {
				mergedNeverExpires = true
				mergedExpiresAt = time.Time{}
			} else if !mergedNeverExpires && !mergedExpiresAt.IsZero() && dup.ExpiresAt.After(mergedExpiresAt) {
				mergedExpiresAt = dup.ExpiresAt
			}
			switch {
			case dup.Pinned:
				group.ProtectedPinned = append(group.ProtectedPinned, dup.ID)
			case referencedIDs != nil && referencedIDs[dup.ID]:
				group.SkippedActiveRefs = append(group.SkippedActiveRefs, dup.ID)
			default:
				group.RedundantIDs = append(group.RedundantIDs, dup.ID)
			}
		}

		group.MergedMode = mergedMode
		group.MergedForkCeiling = mergedCeiling
		group.MergedExpiresAt = mergedExpiresAt
		group.MergedNeverExpires = mergedNeverExpires
		sort.Strings(group.ProtectedPinned)
		sort.Strings(group.SkippedActiveRefs)
		sort.Strings(group.RedundantIDs)

		plan.Groups = append(plan.Groups, group)
		plan.RedundantIDs = append(plan.RedundantIDs, group.RedundantIDs...)
		plan.ProtectedPinned = append(plan.ProtectedPinned, group.ProtectedPinned...)
		plan.SkippedActiveRefs = append(plan.SkippedActiveRefs, group.SkippedActiveRefs...)
	}

	sort.Slice(plan.Groups, func(i, j int) bool {
		if plan.Groups[i].RepoKey != plan.Groups[j].RepoKey {
			return plan.Groups[i].RepoKey < plan.Groups[j].RepoKey
		}
		if plan.Groups[i].Branch != plan.Groups[j].Branch {
			return plan.Groups[i].Branch < plan.Groups[j].Branch
		}
		return plan.Groups[i].CanonicalID < plan.Groups[j].CanonicalID
	})
	sort.Strings(plan.RedundantIDs)
	sort.Strings(plan.ProtectedPinned)
	sort.Strings(plan.SkippedActiveRefs)
	return plan
}
