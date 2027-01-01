package protocol

import (
	"slices"
	"strings"
	"testing"
)

func TestCuratedPluginPresetsContract(t *testing.T) {
	presets := CuratedPluginPresets()
	if len(presets) != 24 {
		t.Fatalf("len(CuratedPluginPresets()) = %d, want 24", len(presets))
	}
	seen := make(map[string]bool, len(presets))
	validTiers := []string{"A", "B", "C"}
	for i, p := range presets {
		if p.ID == "" || p.Name == "" || p.Category == "" {
			t.Fatalf("preset[%d] has empty required metadata: %+v", i, p)
		}
		if !slices.Contains(validTiers, p.DefaultMaxTier) {
			t.Fatalf("preset %q has invalid default_max_tier %q", p.ID, p.DefaultMaxTier)
		}
		if len(p.Bundles) == 0 {
			t.Fatalf("preset %q has empty bundles slice", p.ID)
		}
		for _, b := range p.Bundles {
			if !IsValidPresetBundleTag(b) {
				t.Fatalf("preset %q has invalid bundle tag %q", p.ID, b)
			}
		}
		if seen[p.ID] {
			t.Fatalf("duplicate preset id %q", p.ID)
		}
		seen[p.ID] = true
	}
	for _, want := range []string{"playwright", "stitch", "gdrive", "gcp", "colab", "castra"} {
		if !seen[want] {
			t.Fatalf("expected curated preset %q in SSOT", want)
		}
	}
	// Defensive copy: mutating returned struct or inner Bundles slice must not affect subsequent calls.
	origFirstBundle := presets[0].Bundles[0]
	presets[0].ID = "mutated"
	presets[0].Bundles[0] = "mutated_bundle"
	fresh := CuratedPluginPresets()
	if fresh[0].ID == "mutated" {
		t.Fatal("CuratedPluginPresets did not return a defensive struct copy")
	}
	if fresh[0].Bundles[0] != origFirstBundle {
		t.Fatalf("CuratedPluginPresets did not deep-copy Bundles slice: got %q, want %q", fresh[0].Bundles[0], origFirstBundle)
	}
	if ids := CuratedPluginPresetIDs(); len(ids) != 24 {
		t.Fatalf("len(CuratedPluginPresetIDs()) = %d, want 24", len(ids))
	}
}

func TestCuratedPluginPresetBundlePartitions(t *testing.T) {
	want3DAllowlist := []string{
		"blender",
		"comfyui",
		"forgekit",
		"gdrive",
		"godot",
		"houdini",
		"meshy",
		"tripo",
		"unity",
		"unreal",
	}
	got3D := PresetsForBundle("  3D_STUDIO ")
	if !slices.Equal(got3D, want3DAllowlist) {
		t.Fatalf("PresetsForBundle(3d_studio) = %v, want %v", got3D, want3DAllowlist)
	}

	wantVibeCodingDenylist := []string{
		"blender",
		"forgekit",
		"houdini",
		"meshy",
		"tripo",
	}
	gotVibeDenylist := ExclusivePresetsOutsideBundle(PresetBundleVibeCoding)
	if !slices.Equal(gotVibeDenylist, wantVibeCodingDenylist) {
		t.Fatalf("ExclusivePresetsOutsideBundle(vibe_coding) = %v, want %v", gotVibeDenylist, wantVibeCodingDenylist)
	}

	// RFC-0043 §3.2 invariant: every preset excluded from Vibe Coding must be unlocked by 3D Studio
	// so bundle_3d ∪ bundle_coding collapses D \ A to the empty set (mode = "all").
	for _, excluded := range gotVibeDenylist {
		if !slices.Contains(got3D, excluded) {
			t.Fatalf("excluded vibe_coding preset %q missing from 3d_studio allowlist %v", excluded, got3D)
		}
	}

	wantCloud := []string{"castra", "colab", "gcp"}
	if gotCloud := PresetsForBundle(PresetBundleCloudCompute); !slices.Equal(gotCloud, wantCloud) {
		t.Fatalf("PresetsForBundle(cloud_compute) = %v, want %v", gotCloud, wantCloud)
	}

	// Partition complement check across all canonical bundle tags.
	allSorted := slices.Clone(CuratedPluginPresetIDs())
	slices.Sort(allSorted)
	for _, tag := range ValidPresetBundleTags() {
		inside := PresetsForBundle(tag)
		outside := ExclusivePresetsOutsideBundle(tag)
		for _, id := range inside {
			if slices.Contains(outside, id) {
				t.Fatalf("preset %q present in both PresetsForBundle(%q) and ExclusivePresetsOutsideBundle(%q)", id, tag, tag)
			}
		}
		combined := append(slices.Clone(inside), outside...)
		slices.Sort(combined)
		if !slices.Equal(combined, allSorted) {
			t.Fatalf("bundle %q partition union = %v, want all 24 presets %v", tag, combined, allSorted)
		}
	}

	// Unknown or empty bundle tags fail safe to nil.
	for _, bad := range []string{"", "   ", "unknown_bundle"} {
		if got := PresetsForBundle(bad); got != nil {
			t.Fatalf("PresetsForBundle(%q) = %v, want nil", bad, got)
		}
		if got := ExclusivePresetsOutsideBundle(bad); got != nil {
			t.Fatalf("ExclusivePresetsOutsideBundle(%q) = %v, want nil", bad, got)
		}
	}

	// Lookup by ID returns a defensive copy and normalizes case/whitespace.
	blender, ok := CuratedPluginPresetByID("  BLENDER ")
	if !ok || blender.ID != "blender" || !slices.Equal(blender.Bundles, []string{PresetBundle3DStudio}) {
		t.Fatalf("CuratedPluginPresetByID(BLENDER) = (%+v, %v), want blender with [3d_studio]", blender, ok)
	}
	blender.Bundles[0] = "tampered"
	blenderAgain, ok := CuratedPluginPresetByID("blender")
	if !ok || blenderAgain.Bundles[0] != PresetBundle3DStudio {
		t.Fatalf("CuratedPluginPresetByID did not defensive-copy Bundles: %+v", blenderAgain)
	}
	if _, ok := CuratedPluginPresetByID("nonexistent"); ok {
		t.Fatal("CuratedPluginPresetByID(nonexistent) = true, want false")
	}
}

func TestNEG057_01_RejectMissingOrInvalidPresetBundles(t *testing.T) {
	cases := []struct {
		name    string
		payload string
		wantErr string
	}{
		{
			name: "missing_bundles_field",
			payload: `{
				"schema_version": "1",
				"presets": [
					{"id": "new-tool", "name": "New Tool", "category": "dev", "default_max_tier": "A"}
				]
			}`,
			wantErr: `preset "new-tool" missing required bundles tags`,
		},
		{
			name: "empty_bundles_array",
			payload: `{
				"schema_version": "1",
				"presets": [
					{"id": "new-tool", "name": "New Tool", "category": "dev", "default_max_tier": "A", "bundles": []}
				]
			}`,
			wantErr: `preset "new-tool" missing required bundles tags`,
		},
		{
			name: "unknown_bundle_tag",
			payload: `{
				"schema_version": "1",
				"presets": [
					{"id": "new-tool", "name": "New Tool", "category": "dev", "default_max_tier": "A", "bundles": ["enterprise_only"]}
				]
			}`,
			wantErr: `preset "new-tool" has invalid bundle tag "enterprise_only"`,
		},
		{
			name: "non_canonical_uppercase_bundle_tag",
			payload: `{
				"schema_version": "1",
				"presets": [
					{"id": "new-tool", "name": "New Tool", "category": "dev", "default_max_tier": "A", "bundles": ["Vibe_Coding"]}
				]
			}`,
			wantErr: `preset "new-tool" has invalid bundle tag "Vibe_Coding"`,
		},
		{
			name: "duplicate_bundle_tag",
			payload: `{
				"schema_version": "1",
				"presets": [
					{"id": "new-tool", "name": "New Tool", "category": "dev", "default_max_tier": "A", "bundles": ["vibe_coding", "vibe_coding"]}
				]
			}`,
			wantErr: `preset "new-tool" has duplicate bundle tag "vibe_coding"`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := parseCuratedPluginPresets([]byte(tc.payload))
			if err == nil {
				t.Fatalf("parseCuratedPluginPresets succeeded unexpectedly; want error containing %q", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("parseCuratedPluginPresets error = %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}
}
