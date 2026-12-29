package protocol

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sync"
)

//go:embed curated_presets.json
var embeddedCuratedPresetsJSON []byte

// CuratedPluginPresetSummary describes the canonical cross-repo metadata for one
// curated MCP plugin preset shared by graft-client (plugins/catalog.json) and
// graft-server (/mcp/v1 V1PluginPolicy).
type CuratedPluginPresetSummary struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Category       string `json:"category"`
	DefaultMaxTier string `json:"default_max_tier"`
}

type curatedPresetsFile struct {
	SchemaVersion string                       `json:"schema_version"`
	Presets       []CuratedPluginPresetSummary `json:"presets"`
}

var (
	curatedPresetsOnce sync.Once
	curatedPresetsList []CuratedPluginPresetSummary
	curatedPresetsErr  error
)

func loadCuratedPluginPresets() ([]CuratedPluginPresetSummary, error) {
	curatedPresetsOnce.Do(func() {
		var doc curatedPresetsFile
		if err := json.Unmarshal(embeddedCuratedPresetsJSON, &doc); err != nil {
			curatedPresetsErr = fmt.Errorf("protocol: decode curated_presets.json: %w", err)
			return
		}
		if doc.SchemaVersion == "" {
			curatedPresetsErr = fmt.Errorf("protocol: curated_presets.json missing schema_version")
			return
		}
		curatedPresetsList = doc.Presets
	})
	if curatedPresetsErr != nil {
		return nil, curatedPresetsErr
	}
	out := make([]CuratedPluginPresetSummary, len(curatedPresetsList))
	copy(out, curatedPresetsList)
	return out, nil
}

// CuratedPluginPresets returns a defensive copy of all canonical curated MCP plugin presets.
func CuratedPluginPresets() []CuratedPluginPresetSummary {
	presets, err := loadCuratedPluginPresets()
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
