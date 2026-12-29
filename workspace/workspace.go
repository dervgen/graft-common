package workspace

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// PermissionMode defines the maximum capability allowed inside a workspace.
type PermissionMode string

// Canonical PermissionMode values.
const (
	ModeRead  PermissionMode = "read"
	ModeWrite PermissionMode = "write"
	ModeExec  PermissionMode = "exec"
)

func (m PermissionMode) rank() int {
	switch m {
	case ModeRead:
		return 1
	case ModeWrite:
		return 2
	case ModeExec:
		return 3
	default:
		return 0
	}
}

// Valid reports whether m is a recognized permission mode.
func (m PermissionMode) Valid() bool {
	return m.rank() > 0
}

// Allows reports whether this workspace mode permits the required mode.
func (m PermissionMode) Allows(required PermissionMode) bool {
	return m.rank() > 0 && required.rank() > 0 && m.rank() >= required.rank()
}

// CapMode returns the stricter permission mode between a and b.
func CapMode(a, b PermissionMode) PermissionMode {
	if a.rank() <= b.rank() {
		return a
	}
	return b
}

// ParseMode parses a string into a PermissionMode.
func ParseMode(s string) (PermissionMode, error) {
	m := PermissionMode(strings.ToLower(strings.TrimSpace(s)))
	if !m.Valid() {
		return "", fmt.Errorf("invalid permission mode %q: expected read, write, or exec", s)
	}
	return m, nil
}

// Kind distinguishes shared baseline workspaces from conversation-scoped session forks.
type Kind string

// Canonical workspace Kind values.
const (
	KindBaseline Kind = "baseline"
	KindSession  Kind = "session"

	maxPurposeRunes = 120
)

// Valid reports whether k is empty (normalized to baseline) or a recognized workspace kind.
func (k Kind) Valid() bool {
	return k == "" || k == KindBaseline || k == KindSession
}

// Normalized returns KindBaseline when k is empty.
func (k Kind) Normalized() Kind {
	if k == "" {
		return KindBaseline
	}
	return k
}

// ParseKind parses a workspace kind string, treating empty as KindBaseline.
func ParseKind(s string) (Kind, error) {
	k := Kind(strings.ToLower(strings.TrimSpace(s)))
	if k == "" {
		return KindBaseline, nil
	}
	if k != KindBaseline && k != KindSession {
		return "", fmt.Errorf("invalid workspace kind %q: expected baseline or session", s)
	}
	return k, nil
}

// SanitizePurpose strips control characters, normalizes whitespace, and bounds purpose text.
func SanitizePurpose(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	lastSpace := true
	for _, r := range raw {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		b.WriteRune(r)
		lastSpace = false
	}
	cleaned := strings.TrimSpace(b.String())
	if utf8.RuneCountInString(cleaned) <= maxPurposeRunes {
		return cleaned
	}
	runes := []rune(cleaned)
	return string(runes[:maxPurposeRunes])
}

var roDepMountNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// RoDepSpec declares an external read-only companion dependency workspace
// mounted at /workspace/<MountName> inside bwrap alongside the primary repo.
type RoDepSpec struct {
	WorkspaceID string `json:"workspace_id"`
	MountName   string `json:"mount_name,omitempty"`
}

// ValidateRoDepMountName validates a single path component used under /workspace/<name>.
func ValidateRoDepMountName(name string) error {
	trimmed := strings.TrimSpace(name)
	if !roDepMountNamePattern.MatchString(trimmed) || trimmed == "." || trimmed == ".." || strings.EqualFold(trimmed, ".git") {
		return fmt.Errorf("invalid ro-dep mount name %q: expected ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$ (excluding .git)", name)
	}
	return nil
}

// ParseRoDepSpec parses "<workspace_id>", "<workspace_id>:<mount_name>", or "<workspace_id>=<mount_name>".
func ParseRoDepSpec(raw string) (RoDepSpec, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return RoDepSpec{}, errors.New("empty ro-dep specification")
	}
	idPart, mountPart, hasSep := strings.Cut(trimmed, ":")
	if !hasSep {
		idPart, mountPart, hasSep = strings.Cut(trimmed, "=")
	}
	wsID := strings.TrimSpace(idPart)
	if err := ValidateID(wsID); err != nil {
		return RoDepSpec{}, fmt.Errorf("invalid ro-dep workspace_id %q: %w", wsID, err)
	}
	var mountName string
	if hasSep {
		mountName = strings.TrimSpace(mountPart)
		if err := ValidateRoDepMountName(mountName); err != nil {
			return RoDepSpec{}, err
		}
	}
	return RoDepSpec{
		WorkspaceID: wsID,
		MountName:   mountName,
	}, nil
}

// PrimaryWorkspaceMountName derives the default directory component under
// /workspace/<name> for the primary workspace when ro-dep companions are attached.
func PrimaryWorkspaceMountName(repo string) string {
	clean := strings.TrimSpace(repo)
	clean = strings.TrimSuffix(clean, ".git")
	clean = strings.ReplaceAll(clean, `\`, "/")
	if idx := strings.LastIndex(clean, "/"); idx >= 0 {
		clean = clean[idx+1:]
	}
	if ValidateRoDepMountName(clean) == nil {
		return clean
	}
	return "main"
}

// BaseRefSource classifies how a worktree or session workspace base commit SHA
// was resolved (RFC-0041). Default creation is offline-first and aligns with
// the local remote-tracking default branch rather than inheriting a temporary
// local checkout HEAD.
type BaseRefSource string

// Canonical BaseRefSource values.
const (
	BaseRefSourceExplicitSHA   BaseRefSource = "explicit_sha"
	BaseRefSourceExplicitRef   BaseRefSource = "explicit_ref"
	BaseRefSourceRemoteHead    BaseRefSource = "remote_head"
	BaseRefSourceRemoteDefault BaseRefSource = "remote_default"
	BaseRefSourceRemoteHint    BaseRefSource = "remote_hint"
	BaseRefSourceLocalDefault  BaseRefSource = "local_default"
	BaseRefSourceLocalHead     BaseRefSource = "local_head"
)

// Valid reports whether s is a recognized BaseRefSource value.
func (s BaseRefSource) Valid() bool {
	switch s {
	case BaseRefSourceExplicitSHA,
		BaseRefSourceExplicitRef,
		BaseRefSourceRemoteHead,
		BaseRefSourceRemoteDefault,
		BaseRefSourceRemoteHint,
		BaseRefSourceLocalDefault,
		BaseRefSourceLocalHead:
		return true
	default:
		return false
	}
}

// Workspace represents one isolated git worktree exposed to Gemini Web via MCP.
// Root is intentionally omitted from JSON so MCP clients never observe host paths.
type Workspace struct {
	ExpiresAt       time.Time      `json:"expires_at,omitzero"`
	CreatedAt       time.Time      `json:"created_at"`
	LastUsedAt      time.Time      `json:"last_used_at,omitzero"`
	SyncedAt        time.Time      `json:"synced_at,omitzero"`
	PRState         string         `json:"pr_state,omitempty"`
	BaseSHA         string         `json:"base_sha,omitempty"`
	BaseRef         string         `json:"base_ref,omitempty"`
	BaseRefSource   BaseRefSource  `json:"base_ref_source,omitempty"`
	ID              string         `json:"id"`
	PRURL           string         `json:"pr_url,omitempty"`
	PRHeadBranch    string         `json:"pr_head_branch,omitempty"`
	PRBaseBranch    string         `json:"pr_base_branch,omitempty"`
	ForkCeiling     PermissionMode `json:"fork_ceiling,omitempty"`
	HeadSnapshotSHA string         `json:"head_snapshot_sha,omitempty"`
	RepoURL         string         `json:"repo_url,omitempty"`
	BoundKeyID      string         `json:"bound_key_id,omitempty"`
	Root            string         `json:"-"`
	Mode            PermissionMode `json:"mode"`
	Kind            Kind           `json:"kind,omitempty"`
	ParentID        string         `json:"parent_id,omitempty"`
	Purpose         string         `json:"purpose,omitempty"`
	Branch          string         `json:"branch"`
	Repo            string         `json:"repo"`
	RoDeps          []RoDepSpec    `json:"ro_deps,omitempty"`
	PRNumber        int            `json:"pr_number,omitempty"`
	SyncGeneration  int64          `json:"sync_generation,omitempty"`
	ReadOnly        bool           `json:"read_only,omitempty"`
	Pinned          bool           `json:"pinned,omitempty"`
	Immutable       bool           `json:"immutable,omitempty"`
}

// IsReadOnly reports whether this workspace must never be mutated directly.
// Baselines (RFC-0026) and read-mode workspaces are always read-only.
func (w Workspace) IsReadOnly() bool {
	return w.ReadOnly || w.Kind.Normalized() == KindBaseline || w.Mode == ModeRead
}

// EffectiveForkCeiling returns the maximum permission mode that derived worktrees
// or session forks created from this workspace may request.
func (w Workspace) EffectiveForkCeiling() PermissionMode {
	if w.ForkCeiling.Valid() {
		return w.ForkCeiling
	}
	return w.Mode
}

// IsExpired reports whether the workspace TTL has elapsed at now.
// Pinned workspaces never expire automatically.
func (w Workspace) IsExpired(now time.Time) bool {
	if w.Pinned {
		return false
	}
	return !w.ExpiresAt.IsZero() && !now.Before(w.ExpiresAt)
}

// ActivityTime returns LastUsedAt when set, or CreatedAt otherwise.
func (w Workspace) ActivityTime() time.Time {
	if !w.LastUsedAt.IsZero() {
		return w.LastUsedAt
	}
	return w.CreatedAt
}

// Sentinel workspace validation and isolation errors.
var (
	idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,31}$`)

	ErrInvalidID        = errors.New("workspace: invalid workspace id")
	ErrNotFound         = errors.New("workspace: not found")
	ErrPathEscape       = errors.New("workspace: path escapes workspace root")
	ErrSensitiveFile    = errors.New("workspace: access to sensitive file is denied")
	ErrGitDirProtected  = errors.New("workspace: direct access to .git metadata is denied")
	ErrPermissionDenied = errors.New("workspace: permission denied for workspace mode")
)

// BuildSessionID generates a readable, high-entropy session workspace ID
// derived from slugHint that satisfies ValidateID (<= 32 chars).
func BuildSessionID(slugHint string) (string, error) {
	var slugBuf strings.Builder
	lastSep := true
	for _, r := range strings.ToLower(strings.TrimSpace(slugHint)) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			slugBuf.WriteRune(r)
			lastSep = false
		case r == '-' || r == '_':
			if !lastSep {
				slugBuf.WriteRune(r)
				lastSep = true
			}
		default:
			if !lastSep {
				slugBuf.WriteByte('_')
				lastSep = true
			}
		}
		if slugBuf.Len() >= 16 {
			break
		}
	}
	slug := strings.Trim(slugBuf.String(), "_-")
	if slug == "" {
		slug = "session"
	}
	suffix, err := randomHex(4)
	if err != nil {
		return "", fmt.Errorf("workspace: generate session id suffix: %w", err)
	}
	id := "ws_" + slug + "_" + suffix
	if err := ValidateID(id); err != nil {
		return "", err
	}
	return id, nil
}

// ValidateID checks that id is a safe, opaque workspace identifier.
func ValidateID(id string) error {
	if !idPattern.MatchString(id) {
		return fmt.Errorf("%w: %q", ErrInvalidID, id)
	}
	return nil
}

func randomHex(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
