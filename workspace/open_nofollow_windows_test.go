//go:build windows

package workspace

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenRegularNoFollowInRootWindows(t *testing.T) {
	rootDir := t.TempDir()
	realDir := filepath.Join(rootDir, "realdir")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	targetFile := filepath.Join(realDir, "hello.txt")
	if err := os.WriteFile(targetFile, []byte("safe-content"), 0o600); err != nil {
		t.Fatal(err)
	}

	root, err := os.OpenRoot(rootDir)
	if err != nil {
		t.Fatalf("os.OpenRoot: %v", err)
	}
	defer func() { _ = root.Close() }()

	// Happy path: regular file inside rootDir opens and reads cleanly.
	f, err := openRegularNoFollowInRoot(root, "realdir/hello.txt", "realdir/hello.txt")
	if err != nil {
		t.Fatalf("openRegularNoFollowInRoot regular file failed: %v", err)
	}
	data, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil || string(data) != "safe-content" {
		t.Fatalf("read regular file = %q, err=%v", string(data), err)
	}

	// Directory is rejected with directory error.
	if f, err := openRegularNoFollowInRoot(root, "realdir", "realdir"); err == nil {
		_ = f.Close()
		t.Fatal("expected directory to be rejected")
	} else if !strings.Contains(err.Error(), "is a directory") {
		t.Fatalf("expected directory error, got %v", err)
	}

	// Missing file returns os.ErrNotExist.
	if f, err := openRegularNoFollowInRoot(root, "realdir/missing.txt", "realdir/missing.txt"); !errors.Is(err, os.ErrNotExist) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("expected os.ErrNotExist, got %v", err)
	}

	// Internal directory junction (works without SeCreateSymbolicLinkPrivilege on Windows):
	// calling openRegularNoFollowInRoot directly simulates a TOCTOU swap after OpenReadInRoot's Lstat.
	junctionPath := filepath.Join(rootDir, "linkdir")
	cmd := exec.Command("cmd", "/c", "mklink", "/J", junctionPath, realDir)
	if out, mkErr := cmd.CombinedOutput(); mkErr != nil {
		t.Fatalf("mklink /J failed: %v (%s)", mkErr, string(out))
	}
	t.Run("internal_directory_junction_refused", func(t *testing.T) {
		if f, err := openRegularNoFollowInRoot(root, "linkdir/hello.txt", "linkdir/hello.txt"); !errors.Is(err, ErrPathEscape) {
			if f != nil {
				_ = f.Close()
			}
			t.Fatalf("expected ErrPathEscape for internal junction traversal, got %v", err)
		}
		if f, err := openRegularNoFollowInRoot(root, "linkdir", "linkdir"); !errors.Is(err, ErrPathEscape) {
			if f != nil {
				_ = f.Close()
			}
			t.Fatalf("expected ErrPathEscape for directory junction leaf, got %v", err)
		}
	})

	// Internal file symlink TOCTOU check: opening directly must refuse FILE_ATTRIBUTE_REPARSE_POINT.
	t.Run("internal_file_symlink_refused", func(t *testing.T) {
		linkFile := filepath.Join(rootDir, "internal-link.txt")
		if err := os.Symlink(targetFile, linkFile); err != nil {
			t.Skipf("file symlink creation unavailable without Developer Mode/admin: %v", err)
		}
		if f, err := openRegularNoFollowInRoot(root, "internal-link.txt", "internal-link.txt"); !errors.Is(err, ErrPathEscape) {
			if f != nil {
				_ = f.Close()
			}
			t.Fatalf("expected ErrPathEscape for internal file symlink, got %v", err)
		}
	})
}
