package workspace

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCollectSensitiveBwrapMaskArgsMasksNestedGitUnconditionally(t *testing.T) {
	wsDir := t.TempDir()

	// Nested .git directory (e.g. submodule or embedded repo)
	nestedGitDir := filepath.Join(wsDir, "subrepo", ".git")
	if err := os.MkdirAll(nestedGitDir, 0o755); err != nil {
		t.Fatalf("mkdir nested .git: %v", err)
	}
	if err := os.WriteFile(filepath.Join(nestedGitDir, "config"), []byte("[remote \"origin\"]\n\turl = https://token@example.com/repo.git\n"), 0o600); err != nil {
		t.Fatalf("write nested .git/config: %v", err)
	}

	// Nested .git file (e.g. git worktree pointer)
	nestedWT := filepath.Join(wsDir, "nested-wt")
	if err := os.MkdirAll(nestedWT, 0o755); err != nil {
		t.Fatalf("mkdir nested-wt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(nestedWT, ".git"), []byte("gitdir: /host/secret/path/.git/worktrees/wt1\n"), 0o600); err != nil {
		t.Fatalf("write nested .git file: %v", err)
	}

	// Sensitive file
	if err := os.WriteFile(filepath.Join(wsDir, ".env"), []byte("SECRET=1\n"), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}

	// Source file containing "Secret" in its filename must NOT be masked, whereas a
	// directory named with a source extension (adversarial secret.tsx/) MUST still be masked.
	srcDir := filepath.Join(wsDir, "packages", "ui")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatalf("mkdir srcDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "SecretInput.tsx"), []byte("export const SecretInput = () => null;\n"), 0o644); err != nil {
		t.Fatalf("write SecretInput.tsx: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(wsDir, "secret.tsx"), 0o755); err != nil {
		t.Fatalf("mkdir secret.tsx dir: %v", err)
	}

	for _, readOnly := range []bool{false, true} {
		args, err := CollectSensitiveBwrapMaskArgs(wsDir, "/workspace/repo", readOnly)
		if err != nil {
			t.Fatalf("CollectSensitiveBwrapMaskArgs(readOnly=%v) failed: %v", readOnly, err)
		}
		joined := strings.Join(args, " ")

		if !strings.Contains(joined, "--size 4096 --tmpfs /workspace/repo/subrepo/.git") {
			t.Errorf("readOnly=%v: expected nested .git dir masked with tmpfs, got: %s", readOnly, joined)
		}
		if !strings.Contains(joined, "--ro-bind /dev/null /workspace/repo/nested-wt/.git") {
			t.Errorf("readOnly=%v: expected nested .git file masked with /dev/null, got: %s", readOnly, joined)
		}
		if !strings.Contains(joined, "--ro-bind /dev/null /workspace/repo/.env") {
			t.Errorf("readOnly=%v: expected .env masked with /dev/null, got: %s", readOnly, joined)
		}
		if strings.Contains(joined, "SecretInput.tsx") {
			t.Errorf("readOnly=%v: source file SecretInput.tsx must not be masked, got: %s", readOnly, joined)
		}
		if !strings.Contains(joined, "--size 4096 --tmpfs /workspace/repo/secret.tsx") {
			t.Errorf("readOnly=%v: adversarial secret.tsx directory must be masked with tmpfs, got: %s", readOnly, joined)
		}
		if strings.Contains(joined, wsDir) {
			t.Errorf("readOnly=%v: host workspace path leaked into nested .git ro-bind args: %s", readOnly, joined)
		}
	}
}
