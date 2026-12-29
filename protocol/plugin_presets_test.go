package protocol

import (
	"slices"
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
	// Defensive copy: mutating returned slice must not affect subsequent calls.
	presets[0].ID = "mutated"
	if CuratedPluginPresets()[0].ID == "mutated" {
		t.Fatal("CuratedPluginPresets did not return a defensive copy")
	}
	if ids := CuratedPluginPresetIDs(); len(ids) != 24 {
		t.Fatalf("len(CuratedPluginPresetIDs()) = %d, want 24", len(ids))
	}
}
