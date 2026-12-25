package localaudit

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

func TestRecorderFlushPropagatesSyncErrorAndIncrementsCounter(t *testing.T) {
	dir := t.TempDir()
	rec, err := NewRecorder(RecorderConfig{
		Enabled: true,
		Dir:     dir,
	})
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	defer rec.Close(context.Background())

	wantErr := errors.New("simulated fsync EIO")
	rec.mu.Lock()
	rec.syncFileFn = func(*os.File) error {
		return wantErr
	}
	rec.mu.Unlock()

	if _, err := rec.RecordFeedback(context.Background(), FeedbackEvent{
		TargetType: "session",
		TargetID:   "sess_sync_test",
	}); err != nil {
		t.Fatalf("RecordFeedback: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	flushErr := rec.Flush(ctx)
	if !errors.Is(flushErr, wantErr) {
		t.Fatalf("Flush() error = %v, want %v", flushErr, wantErr)
	}
	if got := rec.SyncErrors(); got == 0 {
		t.Fatalf("SyncErrors() = %d, want > 0", got)
	}
}
