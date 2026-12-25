package localaudit

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadDatasetSortsEventsByTimestampAndSessionSeq(t *testing.T) {
	dir := t.TempDir()
	t1 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 20, 10, 1, 0, 0, time.UTC)

	lines := []any{
		LLMToolTurn{EventType: EventLLMToolTurn, TS: t2, SessionID: "s1", InteractionID: "ix-3", SessionSeq: 3},
		LLMToolTurn{EventType: EventLLMToolTurn, TS: time.Time{}, SessionID: "s1", InteractionID: "ix-zero", SessionSeq: 1},
		LLMToolTurn{EventType: EventLLMToolTurn, TS: t1, SessionID: "s1", InteractionID: "ix-2", SessionSeq: 2},
		LLMToolTurn{EventType: EventLLMToolTurn, TS: t1, SessionID: "s1", InteractionID: "ix-1", SessionSeq: 1},
	}
	var rawBuf bytes.Buffer
	enc := json.NewEncoder(&rawBuf)
	for _, ev := range lines {
		if err := enc.Encode(ev); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "interactions-2026-12-20.jsonl"), rawBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	rec, err := NewRecorder(RecorderConfig{Enabled: false, Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close(context.Background())

	ds, err := rec.loadDataset(time.Time{})
	if err != nil {
		t.Fatalf("loadDataset: %v", err)
	}
	col := ds.sessions["s1"]
	if col == nil {
		t.Fatal("missing session s1 in loaded dataset")
	}
	wantOrder := []string{"ix-1", "ix-2", "ix-3", "ix-zero"}
	if len(col.events) != len(wantOrder) {
		t.Fatalf("got %d events, want %d", len(col.events), len(wantOrder))
	}
	for i, wantID := range wantOrder {
		var probe struct {
			InteractionID string `json:"interaction_id"`
		}
		if err := json.Unmarshal(col.events[i], &probe); err != nil {
			t.Fatal(err)
		}
		if probe.InteractionID != wantID {
			t.Errorf("event[%d] = %q, want %q", i, probe.InteractionID, wantID)
		}
	}
}
