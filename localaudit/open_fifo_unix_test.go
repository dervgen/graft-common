//go:build unix

package localaudit

import (
	"path/filepath"
	"syscall"
	"testing"
)

func TestOpenAppendNoFollowRejectsFIFO(t *testing.T) {
	fifoPath := filepath.Join(t.TempDir(), "telemetry.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Skipf("mkfifo unsupported: %v", err)
	}
	f, err := openAppendNoFollow(fifoPath)
	if err == nil {
		_ = f.Close()
		t.Fatal("expected openAppendNoFollow to reject FIFO without blocking")
	}
}
