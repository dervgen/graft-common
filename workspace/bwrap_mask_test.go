package workspace

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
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

func TestBwrapSupportsTmpfsSizeCachedPerCanonicalPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell stub test")
	}

	dir := t.TempDir()
	countWith := filepath.Join(dir, "count-with")
	binWith := filepath.Join(dir, "fake-bwrap-with-size")
	scriptWith := "#!/bin/sh\necho x >> '" + countWith + "'\necho 'usage: bwrap --size BYTES --tmpfs DEST'\n"
	if err := os.WriteFile(binWith, []byte(scriptWith), 0o700); err != nil {
		t.Fatalf("write fake bwrap with size: %v", err)
	}
	symWith := filepath.Join(dir, "fake-bwrap-with-size-link")
	if err := os.Symlink(binWith, symWith); err != nil {
		t.Fatalf("symlink fake bwrap: %v", err)
	}

	countWithout := filepath.Join(dir, "count-without")
	binWithout := filepath.Join(dir, "fake-bwrap-no-size")
	scriptWithout := "#!/bin/sh\necho x >> '" + countWithout + "'\necho 'usage: bwrap --tmpfs DEST'\n"
	if err := os.WriteFile(binWithout, []byte(scriptWithout), 0o700); err != nil {
		t.Fatalf("write fake bwrap without size: %v", err)
	}

	// Prime cache and verify symlink + repeated concurrent calls reuse the cached result.
	if !BwrapSupportsTmpfsSize(binWith) {
		t.Fatal("expected binWith to report --size support")
	}
	if !BwrapSupportsTmpfsSize(symWith) {
		t.Fatal("expected symlink to binWith to reuse cached --size support")
	}
	if BwrapSupportsTmpfsSize(binWithout) {
		t.Fatal("expected binWithout to report no --size support")
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !BwrapSupportsTmpfsSize(binWith) || !BwrapSupportsTmpfsSize(symWith) {
				t.Errorf("concurrent cached probe for binWith returned false")
			}
			if BwrapSupportsTmpfsSize(binWithout) {
				t.Errorf("concurrent cached probe for binWithout returned true")
			}
		}()
	}
	wg.Wait()

	for name, counterPath := range map[string]string{
		"binWith":    countWith,
		"binWithout": countWithout,
	} {
		raw, err := os.ReadFile(counterPath)
		if err != nil {
			t.Fatalf("read %s invocation counter: %v", name, err)
		}
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		if len(lines) != 1 {
			t.Fatalf("GL-QUAL-01 violation: expected %s probed exactly once via sync.Map cache, got %d invocations", name, len(lines))
		}
	}
}

func TestNEG41303_BwrapProbeTimeoutDoesNotPolluteCache(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell stub test")
	}

	dir := t.TempDir()
	marker := filepath.Join(dir, "attempt-1-done")
	bin := filepath.Join(dir, "fake-bwrap-timeout-then-ok")
	// First call creates marker and sleeps > 3s (exceeding internal probeCtx timeout);
	// second call sees marker and immediately outputs --size.
	script := "#!/bin/sh\n" +
		"if [ ! -f '" + marker + "' ]; then\n" +
		"  touch '" + marker + "'\n" +
		"  sleep 5\n" +
		"  exit 0\n" +
		"fi\n" +
		"echo 'usage: bwrap --size BYTES --tmpfs DEST'\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatalf("write flaky bwrap stub: %v", err)
	}

	if got := BwrapSupportsTmpfsSize(bin); got {
		t.Fatal("NEG-413-03: expected first timed-out probe to return false")
	}
	if got := BwrapSupportsTmpfsSize(bin); !got {
		t.Fatal("NEG-413-03: timed-out probe polluted bwrapTmpfsSizeCache; second healthy probe returned false")
	}
}
