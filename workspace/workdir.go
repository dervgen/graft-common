package workspace

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/solum/core/atomicfile"
)

// StorageBackendKind identifies the host-side isolation/materialization strategy
// backing a writable Worktree inside a Workdir (RFC-0026).
type StorageBackendKind string

// Canonical StorageBackendKind values.
const (
	StorageBackendGitWorktree   StorageBackendKind = "git_worktree"
	StorageBackendReflinkShared StorageBackendKind = "reflink_shared"
	StorageBackendBwrapOverlay  StorageBackendKind = "bwrap_overlay"
	StorageBackendSharedClone   StorageBackendKind = "shared_clone"
)

// Valid reports whether k is a supported storage backend kind.
func (k StorageBackendKind) Valid() bool {
	switch k {
	case StorageBackendGitWorktree, StorageBackendReflinkShared, StorageBackendBwrapOverlay, StorageBackendSharedClone:
		return true
	default:
		return false
	}
}

// ParseStorageBackendKind parses a storage backend name into a StorageBackendKind.
func ParseStorageBackendKind(raw string) (StorageBackendKind, error) {
	k := StorageBackendKind(strings.ToLower(strings.TrimSpace(raw)))
	if !k.Valid() {
		return "", fmt.Errorf("workspace: invalid storage backend %q", raw)
	}
	return k, nil
}

// Sentinel workdir and worktree errors.
var (
	workdirIDPattern  = regexp.MustCompile(`^wd_[a-f0-9]{12}$`)
	worktreeIDPattern = regexp.MustCompile(`^wt_[a-f0-9]{12}$`)

	ErrWorkdirNotFound           = errors.New("workspace: workdir not found")
	ErrWorktreeNotFound          = errors.New("workspace: worktree not found")
	ErrWorktreeDirty             = errors.New("workspace: worktree has uncommitted changes")
	ErrWorkdirBusy               = errors.New("workspace: workdir has active running tasks")
	ErrHeadImmutable             = errors.New("workspace: read-only HEAD baseline cannot be mutated directly")
	ErrSandboxDiskLow            = errors.New("workspace: sandbox disk free space below minimum threshold")
	ErrStorageBackendUnavailable = errors.New("workspace: requested storage backend is unavailable")
)

// NewWorkdirID generates a high-entropy opaque workdir identifier (wd_<12hex>).
func NewWorkdirID() (string, error) {
	var raw [6]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("workspace: generate workdir id: %w", err)
	}
	return "wd_" + hex.EncodeToString(raw[:]), nil
}

// ValidateWorkdirID ensures id matches wd_<12hex>.
func ValidateWorkdirID(id string) error {
	if !workdirIDPattern.MatchString(id) {
		return fmt.Errorf("%w: %q", ErrInvalidID, id)
	}
	return nil
}

// NewWorktreeID generates a high-entropy opaque worktree identifier (wt_<12hex>).
func NewWorktreeID() (string, error) {
	var raw [6]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("workspace: generate worktree id: %w", err)
	}
	return "wt_" + hex.EncodeToString(raw[:]), nil
}

// ValidateWorktreeID ensures id matches wt_<12hex>.
func ValidateWorktreeID(id string) error {
	if !worktreeIDPattern.MatchString(id) {
		return fmt.Errorf("%w: %q", ErrInvalidID, id)
	}
	return nil
}

// ValidateMountAlias ensures a workdir mount alias (e.g. "graft-common") is a safe
// single path segment under /workspace/<alias>.
func ValidateMountAlias(alias string) error {
	return ValidateRoDepMountName(alias)
}

// HeadSnapshot represents an immutable SHA-keyed read-only checkout of a repository HEAD.
// Root is omitted from JSON so MCP clients never observe host paths.
type HeadSnapshot struct {
	CreatedAt  time.Time `json:"created_at"`
	LastUsedAt time.Time `json:"last_used_at,omitzero"`
	Repo       string    `json:"repo"`
	SHA        string    `json:"sha"`
	Root       string    `json:"-"`
	SizeBytes  int64     `json:"size_bytes,omitempty"`
	Pinned     bool      `json:"pinned,omitempty"`
}

// RoMountSpec declares a read-only sibling repository mounted under /workspace/<Alias>
// inside a Workdir's sandbox.
type RoMountSpec struct {
	Alias             string        `json:"alias"`
	Repo              string        `json:"repo"`
	SourceWorkspaceID string        `json:"source_workspace_id,omitempty"`
	BaseSHA           string        `json:"base_sha,omitempty"`
	BaseRef           string        `json:"base_ref,omitempty"`
	BaseRefSource     BaseRefSource `json:"base_ref_source,omitempty"`
	Root              string        `json:"-"`
}

// Worktree represents one mutable repository checkout attached to a Workdir.
// Host-side filesystem paths (Root, UpperDir, WorkDir) are omitted from MCP JSON.
type Worktree struct {
	CreatedAt         time.Time          `json:"created_at"`
	LastUsedAt        time.Time          `json:"last_used_at,omitzero"`
	Root              string             `json:"-"`
	UpperDir          string             `json:"-"`
	SourceWorkspaceID string             `json:"source_workspace_id,omitempty"`
	Branch            string             `json:"branch"`
	BaseSHA           string             `json:"base_sha,omitempty"`
	BaseRef           string             `json:"base_ref,omitempty"`
	BaseRefSource     BaseRefSource      `json:"base_ref_source,omitempty"`
	RepoURL           string             `json:"repo_url,omitempty"`
	BoundKeyID        string             `json:"bound_key_id,omitempty"`
	Backend           StorageBackendKind `json:"backend"`
	ID                string             `json:"id"`
	Repo              string             `json:"repo"`
	WorkDir           string             `json:"-"`
	WorkdirID         string             `json:"workdir_id"`
	PRURL             string             `json:"pr_url,omitempty"`
	PRHeadBranch      string             `json:"pr_head_branch,omitempty"`
	PRBaseBranch      string             `json:"pr_base_branch,omitempty"`
	PRState           string             `json:"pr_state,omitempty"`
	Alias             string             `json:"alias"`
	PRNumber          int                `json:"pr_number,omitempty"`
}

// Workdir represents a multi-repository isolated session container (RFC-0026)
// holding zero or more writable Worktrees and read-only companion mounts.
type Workdir struct {
	CreatedAt  time.Time              `json:"created_at"`
	LastUsedAt time.Time              `json:"last_used_at,omitzero"`
	ExpiresAt  time.Time              `json:"expires_at,omitzero"`
	Worktrees  map[string]Worktree    `json:"worktrees,omitempty"`
	RoMounts   map[string]RoMountSpec `json:"ro_mounts,omitempty"`
	ID         string                 `json:"id"`
	Purpose    string                 `json:"purpose,omitempty"`
	Mode       PermissionMode         `json:"mode"`
	Root       string                 `json:"-"`
	SessionID  string                 `json:"session_id,omitempty"`
	Pinned     bool                   `json:"pinned,omitempty"`
}

// IsExpired reports whether the workdir TTL has elapsed at now.
// Pinned workdirs never expire automatically.
func (w Workdir) IsExpired(now time.Time) bool {
	if w.Pinned {
		return false
	}
	return !w.ExpiresAt.IsZero() && !now.Before(w.ExpiresAt)
}

// ActivityTime returns LastUsedAt when set, or CreatedAt otherwise.
func (w Workdir) ActivityTime() time.Time {
	if !w.LastUsedAt.IsZero() {
		return w.LastUsedAt
	}
	return w.CreatedAt
}

type persistedRoMountSpec struct {
	Alias             string        `json:"alias"`
	Repo              string        `json:"repo"`
	SourceWorkspaceID string        `json:"source_workspace_id,omitempty"`
	BaseSHA           string        `json:"base_sha,omitempty"`
	BaseRef           string        `json:"base_ref,omitempty"`
	BaseRefSource     BaseRefSource `json:"base_ref_source,omitempty"`
	Root              string        `json:"root,omitempty"`
}

type persistedWorktree struct {
	CreatedAt         time.Time          `json:"created_at"`
	LastUsedAt        time.Time          `json:"last_used_at,omitzero"`
	Root              string             `json:"root,omitempty"`
	UpperDir          string             `json:"upper_dir,omitempty"`
	SourceWorkspaceID string             `json:"source_workspace_id,omitempty"`
	Branch            string             `json:"branch"`
	BaseSHA           string             `json:"base_sha,omitempty"`
	BaseRef           string             `json:"base_ref,omitempty"`
	BaseRefSource     BaseRefSource      `json:"base_ref_source,omitempty"`
	RepoURL           string             `json:"repo_url,omitempty"`
	BoundKeyID        string             `json:"bound_key_id,omitempty"`
	Backend           StorageBackendKind `json:"backend"`
	ID                string             `json:"id"`
	Repo              string             `json:"repo"`
	WorkDir           string             `json:"work_dir,omitempty"`
	WorkdirID         string             `json:"workdir_id"`
	PRURL             string             `json:"pr_url,omitempty"`
	PRHeadBranch      string             `json:"pr_head_branch,omitempty"`
	PRBaseBranch      string             `json:"pr_base_branch,omitempty"`
	PRState           string             `json:"pr_state,omitempty"`
	Alias             string             `json:"alias"`
	PRNumber          int                `json:"pr_number,omitempty"`
}

type persistedWorkdir struct {
	CreatedAt  time.Time                       `json:"created_at"`
	LastUsedAt time.Time                       `json:"last_used_at,omitzero"`
	ExpiresAt  time.Time                       `json:"expires_at,omitzero"`
	Worktrees  map[string]persistedWorktree    `json:"worktrees,omitempty"`
	RoMounts   map[string]persistedRoMountSpec `json:"ro_mounts,omitempty"`
	ID         string                          `json:"id"`
	Purpose    string                          `json:"purpose,omitempty"`
	Mode       PermissionMode                  `json:"mode"`
	Root       string                          `json:"root"`
	SessionID  string                          `json:"session_id,omitempty"`
	Pinned     bool                            `json:"pinned,omitempty"`
}

type persistedWorkdirState struct {
	Workdirs []persistedWorkdir `json:"workdirs"`
	Version  int                `json:"version"`
}

func toPersistedWorkdir(wd Workdir) persistedWorkdir {
	out := persistedWorkdir{
		ID:         wd.ID,
		Purpose:    wd.Purpose,
		Mode:       wd.Mode,
		Root:       wd.Root,
		Pinned:     wd.Pinned,
		CreatedAt:  wd.CreatedAt,
		LastUsedAt: wd.LastUsedAt,
		ExpiresAt:  wd.ExpiresAt,
		SessionID:  wd.SessionID,
	}
	if len(wd.Worktrees) > 0 {
		out.Worktrees = make(map[string]persistedWorktree, len(wd.Worktrees))
		for k, wt := range wd.Worktrees {
			out.Worktrees[k] = persistedWorktree(wt)
		}
	}
	if len(wd.RoMounts) > 0 {
		out.RoMounts = make(map[string]persistedRoMountSpec, len(wd.RoMounts))
		for k, rm := range wd.RoMounts {
			out.RoMounts[k] = persistedRoMountSpec(rm)
		}
	}
	return out
}

func fromPersistedWorkdir(pw persistedWorkdir) Workdir {
	out := Workdir{
		ID:         pw.ID,
		Purpose:    SanitizePurpose(pw.Purpose),
		Mode:       pw.Mode,
		Root:       pw.Root,
		Pinned:     pw.Pinned,
		CreatedAt:  pw.CreatedAt,
		LastUsedAt: pw.LastUsedAt,
		ExpiresAt:  pw.ExpiresAt,
		SessionID:  pw.SessionID,
	}
	if len(pw.Worktrees) > 0 {
		out.Worktrees = make(map[string]Worktree, len(pw.Worktrees))
		for k, wt := range pw.Worktrees {
			out.Worktrees[k] = Worktree(wt)
		}
	}
	if len(pw.RoMounts) > 0 {
		out.RoMounts = make(map[string]RoMountSpec, len(pw.RoMounts))
		for k, rm := range pw.RoMounts {
			out.RoMounts[k] = RoMountSpec(rm)
		}
	}
	return out
}

func cloneWorkdir(wd Workdir) Workdir {
	if wd.Worktrees != nil {
		wd.Worktrees = maps.Clone(wd.Worktrees)
	}
	if wd.RoMounts != nil {
		wd.RoMounts = maps.Clone(wd.RoMounts)
	}
	return wd
}

// WorkdirRegistry stores active RFC-0026 Workdirs with per-workdir refcounted locks
// and optional atomic JSON persistence.
type WorkdirRegistry struct {
	workdirs         map[string]Workdir
	wdLocks          map[string]*wsLockEntry
	lastTouchFlushed map[string]time.Time
	now              func() time.Time
	statePath        string
	mu               sync.RWMutex
}

// NewWorkdirRegistry creates an in-memory WorkdirRegistry.
func NewWorkdirRegistry() *WorkdirRegistry {
	return &WorkdirRegistry{
		workdirs:         make(map[string]Workdir),
		wdLocks:          make(map[string]*wsLockEntry),
		lastTouchFlushed: make(map[string]time.Time),
		now:              time.Now,
	}
}

// NewPersistentWorkdirRegistry loads existing workdirs from statePath (if present)
// and persists subsequent mutations atomically with 0600 permissions.
func NewPersistentWorkdirRegistry(statePath string) (*WorkdirRegistry, error) {
	r := NewWorkdirRegistry()
	r.statePath = strings.TrimSpace(statePath)
	if r.statePath == "" {
		return r, nil
	}
	data, err := atomicfile.ReadFileNoFollow(r.statePath, 16<<20)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return r, nil
		}
		return nil, fmt.Errorf("workspace: read workdir state %q: %w", r.statePath, err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, fmt.Errorf("workspace: %w", atomicfile.ErrEmptyStateFile(r.statePath))
	}
	var st persistedWorkdirState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("workspace: decode workdir state %q: %w", r.statePath, err)
	}
	if st.Version != 0 && st.Version != 1 {
		return nil, fmt.Errorf("workspace: unsupported workdir state version %d in %q", st.Version, r.statePath)
	}
	for _, pw := range st.Workdirs {
		if ValidateWorkdirID(pw.ID) != nil || !pw.Mode.Valid() || pw.Root == "" {
			continue
		}
		wd := fromPersistedWorkdir(pw)
		r.workdirs[wd.ID] = cloneWorkdir(wd)
		r.wdLocks[wd.ID] = &wsLockEntry{}
	}
	return r, nil
}

// Lock acquires the per-workdir mutex for id and returns an idempotent unlock function.
func (r *WorkdirRegistry) Lock(id string) func() {
	r.mu.Lock()
	entry, ok := r.wdLocks[id]
	if !ok {
		entry = &wsLockEntry{}
		r.wdLocks[id] = entry
	}
	entry.refs++
	r.mu.Unlock()

	entry.mu.Lock()
	var once sync.Once
	return func() {
		once.Do(func() {
			entry.mu.Unlock()
			r.mu.Lock()
			entry.refs--
			if entry.refs == 0 {
				if _, active := r.workdirs[id]; !active && r.wdLocks[id] == entry {
					delete(r.wdLocks, id)
				}
			}
			r.mu.Unlock()
		})
	}
}

func (r *WorkdirRegistry) saveLocked() error {
	if r.statePath == "" {
		return nil
	}
	items := make([]persistedWorkdir, 0, len(r.workdirs))
	for _, wd := range r.workdirs {
		items = append(items, toPersistedWorkdir(wd))
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].ID < items[j].ID
	})
	payload, err := json.MarshalIndent(persistedWorkdirState{
		Version:  1,
		Workdirs: items,
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("workspace: encode workdir state: %w", err)
	}
	payload = append(payload, '\n')
	if err := atomicfile.WriteFile0600(r.statePath, payload); err != nil {
		return fmt.Errorf("workspace: write workdir state %q: %w", r.statePath, err)
	}
	return nil
}

func validateWorktreeEntry(workdirID string, wt *Worktree) error {
	if err := ValidateWorktreeID(wt.ID); err != nil {
		return err
	}
	if wt.WorkdirID == "" {
		wt.WorkdirID = workdirID
	} else if wt.WorkdirID != workdirID {
		return fmt.Errorf("%w: worktree %q belongs to workdir %q, not %q", ErrInvalidID, wt.ID, wt.WorkdirID, workdirID)
	}
	if err := ValidateMountAlias(wt.Alias); err != nil {
		return err
	}
	if wt.Backend == "" {
		wt.Backend = StorageBackendGitWorktree
	}
	if !wt.Backend.Valid() {
		return fmt.Errorf("workspace: invalid storage backend %q", wt.Backend)
	}
	if wt.Root == "" && wt.Backend != StorageBackendBwrapOverlay {
		return fmt.Errorf("%w: empty worktree root for %q", ErrPathEscape, wt.ID)
	}
	return nil
}

// RegisterWorkdir validates and persists a new or updated Workdir.
func (r *WorkdirRegistry) RegisterWorkdir(wd Workdir) error {
	if err := ValidateWorkdirID(wd.ID); err != nil {
		return err
	}
	if !wd.Mode.Valid() {
		return fmt.Errorf("workspace: invalid mode %q", wd.Mode)
	}
	if wd.Root == "" {
		return fmt.Errorf("%w: empty root for workdir %q", ErrPathEscape, wd.ID)
	}
	wd.Purpose = SanitizePurpose(wd.Purpose)
	for alias, rm := range wd.RoMounts {
		if rm.Alias == "" {
			rm.Alias = alias
		}
		if err := ValidateMountAlias(rm.Alias); err != nil {
			return err
		}
		wd.RoMounts[alias] = rm
	}
	for alias, wt := range wd.Worktrees {
		if wt.Alias == "" {
			wt.Alias = alias
		}
		if err := validateWorktreeEntry(wd.ID, &wt); err != nil {
			return err
		}
		wd.Worktrees[alias] = wt
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now().UTC()
	if wd.CreatedAt.IsZero() {
		wd.CreatedAt = now
	}
	if wd.LastUsedAt.IsZero() {
		wd.LastUsedAt = wd.CreatedAt
	}
	wd = cloneWorkdir(wd)
	prev, existed := r.workdirs[wd.ID]
	r.workdirs[wd.ID] = wd
	_, hadLock := r.wdLocks[wd.ID]
	if !hadLock {
		r.wdLocks[wd.ID] = &wsLockEntry{}
	}
	if err := r.saveLocked(); err != nil {
		if existed {
			r.workdirs[wd.ID] = prev
		} else {
			delete(r.workdirs, wd.ID)
			if !hadLock {
				if entry, ok := r.wdLocks[wd.ID]; ok && entry.refs == 0 {
					delete(r.wdLocks, wd.ID)
				}
			}
		}
		return err
	}
	return nil
}

// GetWorkdir retrieves an active, non-expired Workdir by ID.
func (r *WorkdirRegistry) GetWorkdir(id string) (Workdir, error) {
	if err := ValidateWorkdirID(id); err != nil {
		return Workdir{}, err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	now := r.now()
	wd, ok := r.workdirs[id]
	if !ok {
		return Workdir{}, fmt.Errorf("%w: %q", ErrWorkdirNotFound, id)
	}
	if wd.IsExpired(now) {
		return Workdir{}, fmt.Errorf("%w: %q expired", ErrWorkdirNotFound, id)
	}
	return cloneWorkdir(wd), nil
}

// ListWorkdirs returns all active, non-expired Workdirs sorted by ID.
func (r *WorkdirRegistry) ListWorkdirs() []Workdir {
	r.mu.RLock()
	defer r.mu.RUnlock()
	now := r.now()
	out := make([]Workdir, 0, len(r.workdirs))
	for _, wd := range r.workdirs {
		if wd.IsExpired(now) {
			continue
		}
		out = append(out, cloneWorkdir(wd))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out
}

// TouchWorkdir refreshes LastUsedAt for an active workdir and throttles disk flushes.
func (r *WorkdirRegistry) TouchWorkdir(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	wd, ok := r.workdirs[id]
	if !ok {
		return
	}
	now := r.now().UTC()
	wd.LastUsedAt = now
	r.workdirs[id] = wd
	if last, ok := r.lastTouchFlushed[id]; !ok || now.Sub(last) >= time.Minute {
		if err := r.saveLocked(); err == nil {
			r.lastTouchFlushed[id] = now
		}
	}
}

// AddWorktree attaches wt to workdirID. If a read-only mount with the same alias
// exists on the workdir, it is atomically upgraded (removed from RoMounts) to the
// writable Worktree.
func (r *WorkdirRegistry) AddWorktree(workdirID string, wt Worktree) (Workdir, error) {
	if err := ValidateWorkdirID(workdirID); err != nil {
		return Workdir{}, err
	}
	if err := validateWorktreeEntry(workdirID, &wt); err != nil {
		return Workdir{}, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now().UTC()
	wd, ok := r.workdirs[workdirID]
	if !ok || wd.IsExpired(now) {
		return Workdir{}, fmt.Errorf("%w: %q", ErrWorkdirNotFound, workdirID)
	}
	prev := cloneWorkdir(wd)
	wd = cloneWorkdir(wd)
	if wt.CreatedAt.IsZero() {
		wt.CreatedAt = now
	}
	if wt.LastUsedAt.IsZero() {
		wt.LastUsedAt = wt.CreatedAt
	}
	if wd.Worktrees == nil {
		wd.Worktrees = make(map[string]Worktree)
	}
	if wd.RoMounts != nil {
		delete(wd.RoMounts, wt.Alias)
	}
	wd.Worktrees[wt.Alias] = wt
	wd.LastUsedAt = now
	r.workdirs[workdirID] = wd
	if err := r.saveLocked(); err != nil {
		r.workdirs[workdirID] = prev
		return Workdir{}, err
	}
	return cloneWorkdir(wd), nil
}

// RemoveWorktree detaches a worktree identified by either its mount alias or its wt_<12hex> ID.
func (r *WorkdirRegistry) RemoveWorktree(workdirID, aliasOrID string) (Worktree, Workdir, error) {
	if err := ValidateWorkdirID(workdirID); err != nil {
		return Worktree{}, Workdir{}, err
	}
	key := strings.TrimSpace(aliasOrID)
	if key == "" {
		return Worktree{}, Workdir{}, fmt.Errorf("%w: empty worktree identifier", ErrInvalidID)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now().UTC()
	wd, ok := r.workdirs[workdirID]
	if !ok || wd.IsExpired(now) {
		return Worktree{}, Workdir{}, fmt.Errorf("%w: %q", ErrWorkdirNotFound, workdirID)
	}
	targetAlias := ""
	var removed Worktree
	if wt, exists := wd.Worktrees[key]; exists {
		targetAlias = key
		removed = wt
	} else {
		for alias, wt := range wd.Worktrees {
			if wt.ID == key {
				targetAlias = alias
				removed = wt
				break
			}
		}
	}
	if targetAlias == "" {
		return Worktree{}, Workdir{}, fmt.Errorf("%w: %q in workdir %q", ErrWorktreeNotFound, key, workdirID)
	}

	prev := cloneWorkdir(wd)
	wd = cloneWorkdir(wd)
	delete(wd.Worktrees, targetAlias)
	wd.LastUsedAt = now
	r.workdirs[workdirID] = wd
	if err := r.saveLocked(); err != nil {
		r.workdirs[workdirID] = prev
		return Worktree{}, Workdir{}, err
	}
	return removed, cloneWorkdir(wd), nil
}

// DeleteWorkdir removes a workdir from the registry and persists the state atomically.
func (r *WorkdirRegistry) DeleteWorkdir(workdirID string) (Workdir, error) {
	if err := ValidateWorkdirID(workdirID); err != nil {
		return Workdir{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	wd, ok := r.workdirs[workdirID]
	if !ok {
		return Workdir{}, fmt.Errorf("%w: %q", ErrWorkdirNotFound, workdirID)
	}
	delete(r.workdirs, workdirID)
	delete(r.lastTouchFlushed, workdirID)
	if err := r.saveLocked(); err != nil {
		r.workdirs[workdirID] = wd
		return Workdir{}, err
	}
	if entry, ok := r.wdLocks[workdirID]; ok && entry.refs == 0 {
		delete(r.wdLocks, workdirID)
	}
	return cloneWorkdir(wd), nil
}

// EvictionCandidates returns non-pinned, non-expired workdirs ordered LRU-first by ActivityTime.
func (r *WorkdirRegistry) EvictionCandidates(now time.Time) []Workdir {
	return r.EvictionCandidatesWithGrace(now, 0)
}

// EvictionCandidatesWithGrace behaves like EvictionCandidates, and when activeGrace > 0
// excludes workdirs whose ActivityTime is newer than activeGrace relative to now.
func (r *WorkdirRegistry) EvictionCandidatesWithGrace(now time.Time, activeGrace time.Duration) []Workdir {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	out := make([]Workdir, 0, len(r.workdirs))
	for _, wd := range r.workdirs {
		if wd.Pinned || wd.IsExpired(now) {
			continue
		}
		if activeGrace > 0 && now.Sub(wd.ActivityTime()) < activeGrace {
			continue
		}
		out = append(out, cloneWorkdir(wd))
	}
	r.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		at, bt := out[i].ActivityTime(), out[j].ActivityTime()
		if !at.Equal(bt) {
			return at.Before(bt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}
