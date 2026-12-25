package workspace

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCollectSensitiveBwrapMaskArgsOmitTmpfsSize(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "sub", ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	args, err := CollectSensitiveBwrapMaskArgsWithOptions(dir, "/ws", false, BwrapMaskOptions{OmitTmpfsSize: true})
	if err != nil {
		t.Fatalf("CollectSensitiveBwrapMaskArgsWithOptions: %v", err)
	}
	joined := strings.Join(args, " ")
	if strings.Contains(joined, "--size") {
		t.Fatalf("expected --size omitted when OmitTmpfsSize=true, got: %s", joined)
	}
	if !strings.Contains(joined, "--tmpfs /ws/sub/.git") || !strings.Contains(joined, "--tmpfs /ws/.ssh") {
		t.Fatalf("expected --tmpfs masks preserved, got: %s", joined)
	}
}

func TestNormalizeFleetRepoBlocksLocalAndInternalHosts(t *testing.T) {
	for _, raw := range []string{
		"https://metadata.google.internal/org/repo",
		"https://git.local/org/repo",
		"https://0x7f000001/org/repo",
	} {
		if _, err := NormalizeFleetRepo("", FleetRepo{Repo: raw}); err == nil {
			t.Errorf("expected NormalizeFleetRepo to reject %q", raw)
		}
	}
}
