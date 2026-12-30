package workspace

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

var sensitiveBasePatterns = []string{
	".git",
	".ssh",
	".gnupg",
	".aws",
	".kube",
	".docker",
	".git-credentials",
	".env",
	".env.*",
	"*.pem",
	"*.key",
	"*.p12",
	"*.pfx",
	".npmrc",
	".netrc",
	"*credentials*.json",
	"*credentials*.yaml",
	"*credentials*.yml",
	"*credentials*.toml",
	"*secret*.json",
	"*secret*.yaml",
	"*secret*.yml",
	"*secret*.toml",
	"*secret*.ini",
	"*secret*.conf",
	"*secret*.cfg",
	"*secret*.env",
	"*secret*.properties",
	"*secret*.txt",
	"*secret*.md",
	"*secret*.mdx",
	"*secret*.rst",
	"*secret*.xml",
	"*secret*.plist",
	"*secret*.dat",
	"*secret*.bin",
	"*secret*.db",
	"*secret*.sqlite",
	"*secret*.enc",
	"*secret*.asc",
	"*secret*.gpg",
	"*secret*.age",
	"*secret*.crt",
	"*secret*.cer",
	"*secret*.bak",
	"*.secret",
	"*.secrets",
	".secret",
	".secrets",
	".secret.*",
	"secret",
	"secrets",
	"*_secret",
	"*-secret",
	"*_secrets",
	"*-secrets",
	"master.key",
	"id_rsa",
	"id_dsa",
	"id_ecdsa",
	"id_ed25519",
	".pypirc",
	".pgpass",
	".my.cnf",
	"authorized_keys",
	"known_hosts",
	"kubeconfig",
	"*.kdbx",
	"*.jks",
	"*.keystore",
	"*.token",
}

// SensitiveGitPathspecs returns git pathspec exclude rules covering top-level
// and nested sensitive files/directories case-insensitively.
func SensitiveGitPathspecs() []string {
	specs := make([]string, 0, len(sensitiveBasePatterns)*4+2)
	for _, pat := range sensitiveBasePatterns {
		specs = append(specs,
			":(exclude,icase,glob)"+pat,
			":(exclude,icase,glob)**/"+pat,
			":(exclude,icase,glob)"+pat+"/**",
			":(exclude,icase,glob)**/"+pat+"/**",
		)
	}
	specs = append(specs,
		":(exclude,icase,glob)*secret*/**",
		":(exclude,icase,glob)**/*secret*/**",
	)
	return specs
}

// SensitiveRipgrepGlobs returns ripgrep --iglob exclusion patterns (without leading
// flag) matching sensitive files and directories case-insensitively at any depth.
func SensitiveRipgrepGlobs() []string {
	globs := make([]string, 0, len(sensitiveBasePatterns)*3+2)
	for _, pat := range sensitiveBasePatterns {
		globs = append(globs, "!"+pat, "!"+pat+"/**", "!**/"+pat+"/**")
	}
	globs = append(globs,
		"!*secret*/**",
		"!**/*secret*/**",
	)
	return globs
}

// ValidateRelPath normalizes relPath into a forward-slash relative path for os.Root
// and rejects absolute paths, drive volumes, traversal, .git metadata, and secrets.
func ValidateRelPath(relPath string, allowDot bool) (string, error) {
	if strings.ContainsRune(relPath, '\x00') {
		return "", fmt.Errorf("%w: null byte in path", ErrPathEscape)
	}
	trimmed := strings.TrimSpace(relPath)
	if trimmed == "" {
		if allowDot {
			return ".", nil
		}
		return "", fmt.Errorf("%w: empty relative path", ErrPathEscape)
	}
	if filepath.IsAbs(trimmed) || filepath.VolumeName(trimmed) != "" ||
		strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, `\`) || strings.ContainsRune(trimmed, ':') {
		return "", fmt.Errorf("%w: absolute path or ADS not allowed", ErrPathEscape)
	}

	slash := strings.ReplaceAll(trimmed, `\`, "/")
	cleaned := path.Clean(slash)
	if cleaned == "." {
		if allowDot {
			return ".", nil
		}
		return "", fmt.Errorf("%w: directory reference not allowed", ErrPathEscape)
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("%w: %q", ErrPathEscape, relPath)
	}
	if hasReservedWindowsDeviceSegment(cleaned) {
		return "", fmt.Errorf("%w: reserved device name in %q", ErrPathEscape, relPath)
	}
	if IsGitInternal(cleaned) {
		return "", fmt.Errorf("%w: %q", ErrGitDirProtected, relPath)
	}
	if IsSensitivePath(cleaned) {
		return "", fmt.Errorf("%w: %q", ErrSensitiveFile, relPath)
	}
	return cleaned, nil
}

// CheckNoSymlinkPrefix verifies via Lstat on an *os.Root that neither relPath nor any
// non-root ancestor segment is a symlink, blocking internal symlink traversal to .git or secrets.
func CheckNoSymlinkPrefix(root *os.Root, cleaned string) error {
	if root == nil || cleaned == "" || cleaned == "." {
		return nil
	}
	parts := strings.Split(cleaned, "/")
	cur := ""
	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		if cur == "" {
			cur = seg
		} else {
			cur = cur + "/" + seg
		}
		info, err := root.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return err
			}
			return wrapRootError(err, cleaned)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink component %q is not permitted", ErrPathEscape, cur)
		}
	}
	return nil
}

// OpenRead opens a regular workspace file using kernel-enforced os.OpenRoot containment
// and verifies no path component is an internal symlink or non-regular file (such as a FIFO).
func OpenRead(rootDir, relPath string) (*os.File, error) {
	if rootDir == "" {
		return nil, fmt.Errorf("%w: empty workspace root", ErrPathEscape)
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, fmt.Errorf("workspace: open root: %w", err)
	}
	defer func() { _ = root.Close() }()
	return OpenReadInRoot(root, relPath)
}

// OpenReadInRoot opens a regular workspace file inside an already-open *os.Root.
func OpenReadInRoot(root *os.Root, relPath string) (*os.File, error) {
	if root == nil {
		return nil, fmt.Errorf("%w: empty workspace root", ErrPathEscape)
	}
	cleaned, err := ValidateRelPath(relPath, false)
	if err != nil {
		return nil, err
	}
	if err := CheckNoSymlinkPrefix(root, cleaned); err != nil {
		return nil, err
	}
	info, err := root.Lstat(cleaned)
	if err != nil {
		return nil, wrapRootError(err, relPath)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("workspace: %q is a directory", relPath)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q is not a regular file", ErrPathEscape, relPath)
	}

	return openRegularNoFollowInRoot(root, cleaned, relPath)
}

// ReadFileRoot reads up to limitBytes+1 from a workspace file via os.OpenRoot.
func ReadFileRoot(rootDir, relPath string, limitBytes int64) ([]byte, error) {
	f, err := OpenRead(rootDir, relPath)
	if err != nil {
		return nil, err
	}
	return readBoundedFileAndClose(f, relPath, limitBytes)
}

// ReadFileInRoot reads up to limitBytes+1 from a workspace file inside an already-open *os.Root.
func ReadFileInRoot(root *os.Root, relPath string, limitBytes int64) ([]byte, error) {
	f, err := OpenReadInRoot(root, relPath)
	if err != nil {
		return nil, err
	}
	return readBoundedFileAndClose(f, relPath, limitBytes)
}

func readBoundedFileAndClose(f *os.File, relPath string, limitBytes int64) ([]byte, error) {
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("workspace: %q is a directory", relPath)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q is not a regular file", ErrPathEscape, relPath)
	}
	if limitBytes <= 0 {
		return io.ReadAll(f)
	}
	return io.ReadAll(io.LimitReader(f, limitBytes+1))
}

// AtomicWrite writes data to relPath inside rootDir via os.OpenRoot temp file + fsync + rename.
func AtomicWrite(rootDir, relPath string, data []byte, perm os.FileMode) error {
	if rootDir == "" {
		return fmt.Errorf("%w: empty workspace root", ErrPathEscape)
	}
	cleaned, err := ValidateRelPath(relPath, false)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return fmt.Errorf("workspace: open root: %w", err)
	}
	defer func() { _ = root.Close() }()

	dir := path.Dir(cleaned)
	if dir != "." {
		if err := CheckNoSymlinkPrefix(root, dir); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := root.MkdirAll(dir, 0o755); err != nil {
			return wrapRootError(err, relPath)
		}
		if err := CheckNoSymlinkPrefix(root, dir); err != nil {
			return err
		}
	}

	if info, statErr := root.Lstat(cleaned); statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: refusing write through symlink %q", ErrPathEscape, relPath)
		}
		if info.IsDir() {
			return fmt.Errorf("workspace: %q is a directory", relPath)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: refusing write to non-regular file %q", ErrPathEscape, relPath)
		}
		if perm == 0 {
			perm = info.Mode().Perm()
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return wrapRootError(statErr, relPath)
	}
	if perm == 0 {
		perm = 0o644
	}

	suffix, err := randomHex(6)
	if err != nil {
		return fmt.Errorf("workspace: temp suffix: %w", err)
	}
	tmpName := path.Join(dir, ".graft-tmp-"+suffix)
	if dir == "." {
		tmpName = ".graft-tmp-" + suffix
	}

	f, err := root.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return wrapRootError(err, relPath)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = root.Remove(tmpName)
		}
	}()

	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("workspace: write temp file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("workspace: sync temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("workspace: close temp file: %w", err)
	}
	if err := root.Rename(tmpName, cleaned); err != nil {
		return wrapRootError(err, relPath)
	}
	cleanup = false
	return nil
}

// RemoveRegularRoot deletes a regular non-symlink file at relPath inside rootDir via os.OpenRoot,
// rejecting directories, symlinks, special files, .git paths, and sensitive paths.
func RemoveRegularRoot(rootDir, relPath string) error {
	if rootDir == "" {
		return fmt.Errorf("%w: empty workspace root", ErrPathEscape)
	}
	cleaned, err := ValidateRelPath(relPath, false)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return fmt.Errorf("workspace: open root: %w", err)
	}
	defer func() { _ = root.Close() }()

	if err := CheckNoSymlinkPrefix(root, cleaned); err != nil {
		return err
	}
	info, err := root.Lstat(cleaned)
	if err != nil {
		return wrapRootError(err, relPath)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: refusing delete of symlink %q", ErrPathEscape, relPath)
	}
	if info.IsDir() {
		return fmt.Errorf("workspace: cannot delete directory %q", relPath)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: refusing delete of non-regular file %q", ErrPathEscape, relPath)
	}
	if err := root.Remove(cleaned); err != nil {
		return wrapRootError(err, relPath)
	}
	return nil
}

// RenameRegularRoot atomically moves a regular file from srcRel to dstRel inside rootDir via os.OpenRoot,
// blocking symlinks, directories, overwrite of existing targets, and sensitive/.git paths.
func RenameRegularRoot(rootDir, srcRel, dstRel string) (int64, error) {
	if rootDir == "" {
		return 0, fmt.Errorf("%w: empty workspace root", ErrPathEscape)
	}
	srcCleaned, err := ValidateRelPath(srcRel, false)
	if err != nil {
		return 0, err
	}
	dstCleaned, err := ValidateRelPath(dstRel, false)
	if err != nil {
		return 0, err
	}
	if srcCleaned == dstCleaned {
		return 0, fmt.Errorf("workspace: rename source and destination %q are identical", srcCleaned)
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return 0, fmt.Errorf("workspace: open root: %w", err)
	}
	defer func() { _ = root.Close() }()

	if err := CheckNoSymlinkPrefix(root, srcCleaned); err != nil {
		return 0, err
	}
	srcInfo, err := root.Lstat(srcCleaned)
	if err != nil {
		return 0, wrapRootError(err, srcRel)
	}
	if srcInfo.Mode()&os.ModeSymlink != 0 {
		return 0, fmt.Errorf("%w: refusing rename of symlink %q", ErrPathEscape, srcRel)
	}
	if srcInfo.IsDir() {
		return 0, fmt.Errorf("workspace: cannot rename directory %q", srcRel)
	}
	if !srcInfo.Mode().IsRegular() {
		return 0, fmt.Errorf("%w: refusing rename of non-regular file %q", ErrPathEscape, srcRel)
	}

	dstDir := path.Dir(dstCleaned)
	if dstDir != "." {
		if err := CheckNoSymlinkPrefix(root, dstDir); err != nil && !errors.Is(err, os.ErrNotExist) {
			return 0, err
		}
		if err := root.MkdirAll(dstDir, 0o755); err != nil {
			return 0, wrapRootError(err, dstRel)
		}
		if err := CheckNoSymlinkPrefix(root, dstDir); err != nil {
			return 0, err
		}
	}
	if _, dstErr := root.Lstat(dstCleaned); dstErr == nil {
		return 0, fmt.Errorf("workspace: destination %q already exists", dstCleaned)
	} else if !errors.Is(dstErr, os.ErrNotExist) {
		return 0, wrapRootError(dstErr, dstRel)
	}

	if err := root.Rename(srcCleaned, dstCleaned); err != nil {
		return 0, wrapRootError(err, dstRel)
	}
	return srcInfo.Size(), nil
}

func wrapRootError(err error, relPath string) error {
	if errors.Is(err, os.ErrNotExist) {
		return err
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "escapes from parent") ||
		strings.Contains(msg, "path escapes") ||
		strings.Contains(msg, "invalid") {
		return fmt.Errorf("%w: %w", ErrPathEscape, err)
	}
	return fmt.Errorf("workspace: access %q: %w", relPath, err)
}

func normalizeWinSegment(seg string) string {
	base, _, _ := strings.Cut(seg, ":")
	return strings.TrimRight(base, ". ")
}

func hasReservedWindowsDeviceSegment(cleaned string) bool {
	for _, seg := range strings.Split(cleaned, "/") {
		base := normalizeWinSegment(seg)
		if base == "" {
			continue
		}
		stem, _, _ := strings.Cut(base, ".")
		switch strings.ToUpper(stem) {
		case "CON", "PRN", "AUX", "NUL",
			"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
			"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
			return true
		}
	}
	return false
}

// IsGitInternal reports whether any path segment refers to a .git directory (case-insensitive, stripping NTFS ADS and trailing dots/spaces).
func IsGitInternal(cleaned string) bool {
	slash := strings.ReplaceAll(cleaned, `\`, "/")
	for _, seg := range strings.Split(slash, "/") {
		if strings.EqualFold(normalizeWinSegment(seg), ".git") {
			return true
		}
	}
	return false
}

// IsSensitivePath reports whether any path segment matches blocked credential or secret patterns.
func IsSensitivePath(cleaned string) bool {
	slash := strings.ReplaceAll(cleaned, `\`, "/")
	hasTrailingSlash := strings.HasSuffix(slash, "/")
	segs := strings.Split(slash, "/")
	lastNonEmpty := -1
	for i := len(segs) - 1; i >= 0; i-- {
		if segs[i] != "" && segs[i] != "." {
			lastNonEmpty = i
			break
		}
	}
	for i, seg := range segs {
		if seg == "" || seg == "." {
			continue
		}
		trimmed := normalizeWinSegment(seg)
		if trimmed == "" || trimmed == "." {
			continue
		}
		isLeaf := !hasTrailingSlash && i == lastNonEmpty
		if isSensitiveSegment(strings.ToLower(trimmed), isLeaf) {
			return true
		}
	}
	return false
}

func isSensitiveSegment(seg string, isLeaf bool) bool {
	if seg == ".env" || strings.HasPrefix(seg, ".env.") {
		return true
	}
	switch seg {
	case ".ssh", ".gnupg", ".aws", ".kube", ".docker", ".git-credentials",
		".npmrc", ".netrc", ".pypirc", ".pgpass", ".my.cnf",
		"master.key", "authorized_keys", "known_hosts", "kubeconfig",
		"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519":
		return true
	}
	switch path.Ext(seg) {
	case ".pem", ".key", ".p12", ".pfx", ".kdbx", ".jks", ".keystore", ".token":
		return true
	}
	if strings.Contains(seg, "secret") {
		if !isLeaf || !isNonSecretSourceExt(path.Ext(seg)) {
			return true
		}
	}
	if strings.Contains(seg, "credentials") {
		switch path.Ext(seg) {
		case ".json", ".yaml", ".yml", ".toml":
			return true
		}
	}
	return false
}

// isNonSecretSourceExt reports whether ext is a well-known source code,
// stylesheet, markup, or shader file extension that should not trigger a
// false-positive match on the generic "secret" filename substring (e.g.
// SecretInput.tsx or configspec/secrets.go). Documentation/notes (.md/.mdx/.rst),
// data, config, archive, script, and key/certificate extensions remain fail-closed.
func isNonSecretSourceExt(ext string) bool {
	switch ext {
	case ".go",
		".ts", ".tsx", ".mts", ".cts",
		".js", ".jsx", ".mjs", ".cjs",
		".vue", ".svelte", ".astro",
		".css", ".scss", ".sass", ".less",
		".html", ".htm", ".svg",
		".py", ".rs", ".java", ".kt", ".kts", ".swift", ".cs", ".rb", ".php", ".dart", ".zig",
		".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx",
		".wgsl", ".glsl", ".hlsl", ".metal", ".proto":
		return true
	default:
		return false
	}
}

// DirSizeBytes returns the recursive file byte total inside root, ignoring missing directories.
func DirSizeBytes(root string) int64 {
	total, _ := DirSizeBytesChecked(root)
	return total
}

// DirSizeBytesChecked returns the recursive file byte total inside root and returns an error
// if any non-missing subdirectory cannot be traversed (e.g. chmod 000 EACCES).
func DirSizeBytesChecked(root string) (int64, error) {
	var total int64
	var firstErr error
	_ = filepath.WalkDir(root, func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) && firstErr == nil {
				firstErr = err
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if info, iErr := d.Info(); iErr == nil {
			total += info.Size()
		} else if !errors.Is(iErr, os.ErrNotExist) && firstErr == nil {
			firstErr = iErr
		}
		return nil
	})
	return total, firstErr
}
