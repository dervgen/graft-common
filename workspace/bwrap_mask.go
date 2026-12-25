package workspace

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// MaxSandboxSensitiveMasks bounds the number of bwrap overlay mount masks per workspace.
const MaxSandboxSensitiveMasks = 256

var bwrapSizeSupportCache sync.Map // map[string]bool

// BwrapSupportsTmpfsSize reports whether the bubblewrap binary at bwrapPath supports
// the --size flag (introduced in bubblewrap 0.7.0; Ubuntu 22.04 LTS ships 0.6.1).
// Results are cached per bwrapPath for the lifetime of the process.
func BwrapSupportsTmpfsSize(bwrapPath string) bool {
	key := strings.TrimSpace(bwrapPath)
	if key == "" {
		key = "bwrap"
	}
	if cached, ok := bwrapSizeSupportCache.Load(key); ok {
		return cached.(bool)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, key, "--help").CombinedOutput()
	supported := strings.Contains(string(out), "--size")
	bwrapSizeSupportCache.Store(key, supported)
	return supported
}

// BwrapMaskOptions configures optional safe projection behavior for bwrap sensitive masks.
type BwrapMaskOptions struct {
	// SanitizedTempDir, when non-empty, enables safe read-only projection of sanitized
	// workspace .npmrc files (strictly stripping auth tokens/credentials while preserving
	// allowlisted project settings like node-linker and shamefully-hoist) as regular files
	// instead of /dev/null character devices. Caller owns cleanup of SanitizedTempDir.
	SanitizedTempDir string
	// OmitTmpfsSize omits "--size 4096" before "--tmpfs" for compatibility with bubblewrap < 0.7.0
	// (such as bubblewrap 0.6.1 on Ubuntu 22.04 LTS).
	OmitTmpfsSize bool
}

func appendTmpfsMaskArgs(args []string, target string, omitSize bool) []string {
	if omitSize {
		return append(args, "--tmpfs", target)
	}
	return append(args, "--size", "4096", "--tmpfs", target)
}

// CollectSensitiveBwrapMaskArgs scans wsRoot via os.OpenRoot and returns bwrap
// mount overlays under mountTarget that mask sensitive files (with /dev/null), sensitive
// directories (with an isolated empty tmpfs), and nested .git metadata (always masked with
// an isolated empty tmpfs or /dev/null per RFC-0026 so .git/config and host worktree/mirror
// paths are never exposed inside the sandbox). It fails closed on unreadable paths or when
// the mask cap is exceeded.
func CollectSensitiveBwrapMaskArgs(wsRoot, mountTarget string, readOnly bool) ([]string, error) {
	return CollectSensitiveBwrapMaskArgsWithOptions(wsRoot, mountTarget, readOnly, BwrapMaskOptions{})
}

// CollectSensitiveBwrapMaskArgsWithOptions extends CollectSensitiveBwrapMaskArgs with
// optional safe projection behavior (such as sanitized read-only .npmrc regular files).
func CollectSensitiveBwrapMaskArgsWithOptions(wsRoot, mountTarget string, readOnly bool, opts BwrapMaskOptions) ([]string, error) {
	root, err := os.OpenRoot(wsRoot)
	if err != nil {
		return nil, fmt.Errorf("open workspace root for sandbox secret masking: %w", err)
	}
	defer func() { _ = root.Close() }()

	var maskArgs []string
	count := 0
	walkErr := fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			if errors.Is(wErr, os.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("scan workspace path %q for sandbox secret masking: %w", p, wErr)
		}
		if p == "." {
			return nil
		}
		// Top-level .git (case-insensitive) is isolated by the caller.
		if strings.EqualFold(p, ".git") {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		// Never bind-mount symlinks (including symlinked nested .git or sensitive filenames)
		// because bwrap follows symlinks on bind destinations/sources in the mount namespace.
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		// Nested .git directories/files (e.g. subrepo/.git): always mask per RFC-0026 so
		// .git/config and host worktree/mirror paths are never exposed inside the sandbox.
		if IsGitInternal(p) {
			if count >= MaxSandboxSensitiveMasks {
				return fmt.Errorf("workspace exceeds %d sandbox isolation mount masks", MaxSandboxSensitiveMasks)
			}
			target := mountTarget + "/" + p
			if d.IsDir() {
				maskArgs = appendTmpfsMaskArgs(maskArgs, target, opts.OmitTmpfsSize)
			} else {
				maskArgs = append(maskArgs, "--ro-bind", "/dev/null", target)
			}
			count++
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if IsSensitivePath(p) {
			if count >= MaxSandboxSensitiveMasks {
				return fmt.Errorf("workspace exceeds %d sensitive path masks required for bwrap sandbox", MaxSandboxSensitiveMasks)
			}
			target := mountTarget + "/" + p
			if d.IsDir() {
				maskArgs = appendTmpfsMaskArgs(maskArgs, target, opts.OmitTmpfsSize)
				count++
				return fs.SkipDir
			}
			if d.Type().IsRegular() {
				bindSrc := "/dev/null"
				if opts.SanitizedTempDir != "" && IsNpmrcFilename(p) {
					sanitizedPath, sErr := materializeSanitizedNpmrc(root, p, opts.SanitizedTempDir, count)
					if sErr != nil {
						return fmt.Errorf("sanitize workspace .npmrc %q for sandbox mount: %w", p, sErr)
					}
					bindSrc = sanitizedPath
				}
				maskArgs = append(maskArgs, "--ro-bind", bindSrc, target)
				count++
			}
			return nil
		}
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}
	return maskArgs, nil
}

func materializeSanitizedNpmrc(root *os.Root, relPath, tempDir string, idx int) (string, error) {
	f, err := root.Open(relPath)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxSanitizedNpmrcBytes+1))
	if err != nil {
		return "", err
	}
	if len(raw) > maxSanitizedNpmrcBytes {
		raw = raw[:maxSanitizedNpmrcBytes]
	}
	sanitized, _ := SanitizeNpmrcContent(raw)
	outPath := filepath.Join(tempDir, fmt.Sprintf("sanitized-npmrc-%d", idx))
	if err := os.WriteFile(outPath, sanitized, 0o444); err != nil {
		return "", err
	}
	return outPath, nil
}
