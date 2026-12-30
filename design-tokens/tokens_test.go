package designtokens

import (
	"encoding/json"
	"math"
	"os"
	"strconv"
	"strings"
	"testing"
)

type tokenFile struct {
	SchemaVersion   int                         `json:"schema_version"`
	Name            string                      `json:"name"`
	TectonReference map[string]string           `json:"tecton_reference"`
	Brands          map[string]brandTokenConfig `json:"brands"`
}

type brandTokenConfig struct {
	DisplayName string            `json:"display_name"`
	PaletteID   string            `json:"palette_id"`
	Light       map[string]string `json:"light"`
	Dark        map[string]string `json:"dark"`
}

func relLum(t *testing.T, hex string) float64 {
	t.Helper()
	h := strings.TrimPrefix(hex, "#")
	if len(h) != 6 {
		t.Fatalf("expected 6-digit hex color, got %q", hex)
	}
	ch := func(offset int) float64 {
		v, err := strconv.ParseUint(h[offset:offset+2], 16, 8)
		if err != nil {
			t.Fatalf("invalid hex %q: %v", hex, err)
		}
		c := float64(v) / 255.0
		if c <= 0.03928 {
			return c / 12.92
		}
		return math.Pow((c+0.055)/1.055, 2.4)
	}
	return 0.2126*ch(0) + 0.7152*ch(2) + 0.0722*ch(4)
}

func contrastRatio(t *testing.T, fg, bg string) float64 {
	t.Helper()
	l1 := relLum(t, fg)
	l2 := relLum(t, bg)
	if l1 < l2 {
		l1, l2 = l2, l1
	}
	return (l1 + 0.05) / (l2 + 0.05)
}

func assertContrast(t *testing.T, label, fg, bg string, minRatio float64) {
	t.Helper()
	ratio := contrastRatio(t, fg, bg)
	if ratio < minRatio {
		t.Errorf("%s: contrast %.2f:1 < %.1f:1 (%s vs %s)", label, ratio, minRatio, fg, bg)
	}
}

func TestDesignTokensSchemaAndWCAGContrast(t *testing.T) {
	raw, err := os.ReadFile("tokens.json")
	if err != nil {
		t.Fatalf("read tokens.json: %v", err)
	}
	var tf tokenFile
	if err := json.Unmarshal(raw, &tf); err != nil {
		t.Fatalf("unmarshal tokens.json: %v", err)
	}
	if tf.SchemaVersion != 1 {
		t.Fatalf("expected schema_version=1, got %d", tf.SchemaVersion)
	}
	graft, ok := tf.Brands["graft"]
	if !ok {
		t.Fatalf("missing brands.graft")
	}
	somlab, ok := tf.Brands["somlab"]
	if !ok {
		t.Fatalf("missing brands.somlab")
	}

	// Graft must match all 12 Tecton reference accent hexes (light + dark).
	accentPairs := [][3]string{
		{"light", "accent", "light_accent"},
		{"light", "accent_hover", "light_accent_hover"},
		{"light", "accent_pressed", "light_accent_pressed"},
		{"light", "accent_subtle", "light_accent_subtle"},
		{"light", "accent_on", "light_accent_text"},
		{"light", "accent_ink", "light_accent_ink"},
		{"dark", "accent", "dark_accent"},
		{"dark", "accent_hover", "dark_accent_hover"},
		{"dark", "accent_pressed", "dark_accent_pressed"},
		{"dark", "accent_subtle", "dark_accent_subtle"},
		{"dark", "accent_on", "dark_accent_text"},
		{"dark", "accent_ink", "dark_accent_ink"},
	}
	for _, pair := range accentPairs {
		pal := graft.Light
		if pair[0] == "dark" {
			pal = graft.Dark
		}
		if got, want := pal[pair[1]], tf.TectonReference[pair[2]]; got != want {
			t.Errorf("graft %s.%s %q != tecton_reference.%s %q", pair[0], pair[1], got, pair[2], want)
		}
	}
	if graft.Light["surface_active"] == "" || graft.Dark["surface_active"] == "" {
		t.Fatalf("missing graft surface_active tokens")
	}
	_ = relLum(t, graft.Light["surface_active"])
	_ = relLum(t, graft.Dark["surface_active"])

	for name, b := range map[string]brandTokenConfig{"graft": graft, "somlab": somlab} {
		for mode, pal := range map[string]map[string]string{"light": b.Light, "dark": b.Dark} {
			p := name + "/" + mode
			assertContrast(t, p+" text/bg", pal["text"], pal["bg"], 4.5)
			assertContrast(t, p+" text/surface", pal["text"], pal["surface"], 4.5)
			assertContrast(t, p+" text_secondary/surface", pal["text_secondary"], pal["surface"], 4.5)
			assertContrast(t, p+" text_muted/bg", pal["text_muted"], pal["bg"], 4.5)
			assertContrast(t, p+" text_muted/surface", pal["text_muted"], pal["surface"], 4.5)
			assertContrast(t, p+" accent_on/accent", pal["accent_on"], pal["accent"], 4.5)
			assertContrast(t, p+" accent_on/accent_hover", pal["accent_on"], pal["accent_hover"], 4.5)
			assertContrast(t, p+" accent_ink/bg", pal["accent_ink"], pal["bg"], 4.5)
			assertContrast(t, p+" accent_ink/surface", pal["accent_ink"], pal["surface"], 4.5)
			assertContrast(t, p+" accent_ink/accent_subtle", pal["accent_ink"], pal["accent_subtle"], 4.5)
			assertContrast(t, p+" border_control/surface", pal["border_control"], pal["surface"], 3.0)
			if okInk, has := pal["ok_ink"]; has {
				assertContrast(t, p+" ok_ink/bg", okInk, pal["bg"], 4.5)
				assertContrast(t, p+" ok_ink/surface", okInk, pal["surface"], 4.5)
				assertContrast(t, p+" ok_ink/ok_bg", okInk, pal["ok_bg"], 4.5)
				assertContrast(t, p+" warn_ink/warn_bg", pal["warn_ink"], pal["warn_bg"], 4.5)
				assertContrast(t, p+" danger_ink/danger_bg", pal["danger_ink"], pal["danger_bg"], 4.5)
				assertContrast(t, p+" danger_on/danger_solid", pal["danger_on"], pal["danger_solid"], 4.5)
				assertContrast(t, p+" info_ink/info_bg", pal["info_ink"], pal["info_bg"], 4.5)
			}
		}
	}
}

func TestProtocolDesignTokensParity(t *testing.T) {
	src, err := os.ReadFile("tokens.json")
	if err != nil {
		t.Fatalf("read tokens.json: %v", err)
	}
	dst, err := os.ReadFile("../protocol/design-tokens.json")
	if err != nil {
		t.Fatalf("read ../protocol/design-tokens.json: %v", err)
	}
	normSrc := strings.ReplaceAll(string(src), "\r\n", "\n")
	normDst := strings.ReplaceAll(string(dst), "\r\n", "\n")
	if normSrc != normDst {
		t.Fatalf("protocol/design-tokens.json drifted from design-tokens/tokens.json; run: node design-tokens/gen-tokens.mjs --write")
	}
}

func TestGeneratedPluginTokensAccentInkAndOK(t *testing.T) {
	raw, err := os.ReadFile("tokens.json")
	if err != nil {
		t.Fatalf("read tokens.json: %v", err)
	}
	var tf tokenFile
	if err := json.Unmarshal(raw, &tf); err != nil {
		t.Fatalf("unmarshal tokens.json: %v", err)
	}
	g := tf.Brands["graft"]
	cssBytes, err := os.ReadFile("generated/plugin-tokens.css")
	if err != nil {
		t.Fatalf("read generated/plugin-tokens.css: %v", err)
	}
	css := string(cssBytes)
	required := []string{
		"--accent-ink-light: " + g.Light["accent_ink"] + ";",
		"--accent-ink-dark: " + g.Dark["accent_ink"] + ";",
		"--ok-light: " + g.Light["ok_ink"] + ";",
		"--ok-dark: " + g.Dark["ok_ink"] + ";",
		"--ok-bg-light: " + g.Light["ok_bg"] + ";",
		"--ok-bg-dark: " + g.Dark["ok_bg"] + ";",
		"--ok-border-light: " + g.Light["ok_border"] + ";",
		"--ok-border-dark: " + g.Dark["ok_border"] + ";",
	}
	for _, needle := range required {
		if !strings.Contains(css, needle) {
			t.Errorf("generated/plugin-tokens.css missing %q", needle)
		}
	}
}
