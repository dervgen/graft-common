package workspace

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/solum/core/atomicfile"
)

type persistedWorkspace struct {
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
	Root            string         `json:"root"`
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

type persistedState struct {
	Workspaces []persistedWorkspace `json:"workspaces"`
	Version    int                  `json:"version"`
}

type wsLockEntry struct {
	mu   sync.Mutex
	refs int
}

// Registry stores active isolated workspaces with per-workspace write/exec locks
// and optional atomic JSON persistence.
type Registry struct {
	workspaces       map[string]Workspace
	wsLocks          map[string]*wsLockEntry
	lastTouchFlushed map[string]time.Time
	now              func() time.Time
	statePath        string
	evictHooks       []func(string)
	mu               sync.RWMutex
}

// NewRegistry creates an in-memory workspace Registry.
func NewRegistry() *Registry {
	return &Registry{
		workspaces:       make(map[string]Workspace),
		wsLocks:          make(map[string]*wsLockEntry),
		lastTouchFlushed: make(map[string]time.Time),
		now:              func() time.Time { return time.Now().UTC() },
	}
}

// SetClock overrides the clock function used for TTL evaluation.
func (r *Registry) SetClock(fn func() time.Time) {
	if fn == nil {
		return
	}
	r.mu.Lock()
	r.now = fn
	r.mu.Unlock()
}

// RegisterEvictHook registers a callback invoked (outside registry locks) when a
// workspace is deleted, expired via PurgeExpired, or explicitly notified via NotifyEvict.
func (r *Registry) RegisterEvictHook(fn func(string)) {
	if fn == nil {
		return
	}
	r.mu.Lock()
	r.evictHooks = append(r.evictHooks, fn)
	r.mu.Unlock()
}

// NotifyEvict triggers registered eviction hooks for id outside registry locks.
func (r *Registry) NotifyEvict(id string) {
	r.mu.RLock()
	hooks := slices.Clone(r.evictHooks)
	r.mu.RUnlock()
	for _, fn := range hooks {
		fn(id)
	}
}

// NewPersistentRegistry loads workspace state from statePath if present
// and persists subsequent mutations atomically.
func NewPersistentRegistry(statePath string) (*Registry, error) {
	r := NewRegistry()
	r.statePath = statePath
	if statePath == "" {
		return r, nil
	}
	data, err := atomicfile.ReadFileNoFollow(statePath, 16<<20)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return r, nil
		}
		return nil, fmt.Errorf("workspace: read state %q: %w", statePath, err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, fmt.Errorf("workspace: %w", atomicfile.ErrEmptyStateFile(statePath))
	}
	var st persistedState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("workspace: decode state %q: %w", statePath, err)
	}
	if st.Version != 0 && st.Version != 1 {
		return nil, fmt.Errorf("workspace: unsupported state version %d in %q", st.Version, statePath)
	}
	for _, pw := range st.Workspaces {
		if ValidateID(pw.ID) != nil || !pw.Mode.Valid() || pw.Root == "" || !pw.Kind.Valid() {
			continue
		}
		pw.Kind = pw.Kind.Normalized()
		if pw.ForkCeiling != "" && !pw.ForkCeiling.Valid() {
			pw.ForkCeiling = ""
		}
		if pw.Kind == KindBaseline {
			pw.ReadOnly = true
			if pw.ForkCeiling == "" {
				pw.ForkCeiling = pw.Mode
			}
		}
		pw.Purpose = SanitizePurpose(pw.Purpose)
		r.workspaces[pw.ID] = cloneWorkspace(Workspace(pw))
		r.wsLocks[pw.ID] = &wsLockEntry{}
	}
	return r, nil
}

func cloneWorkspace(ws Workspace) Workspace {
	if ws.RoDeps != nil {
		ws.RoDeps = slices.Clone(ws.RoDeps)
	}
	return ws
}

// Lock acquires the per-workspace mutex for id and returns an idempotent unlock function.
// Active lock entries are refcounted so Delete/PurgeExpired never split concurrent waiters
// across distinct mutex instances.
func (r *Registry) Lock(id string) func() {
	r.mu.Lock()
	entry, ok := r.wsLocks[id]
	if !ok {
		entry = &wsLockEntry{}
		r.wsLocks[id] = entry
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
				if _, active := r.workspaces[id]; !active && r.wsLocks[id] == entry {
					delete(r.wsLocks, id)
				}
			}
			r.mu.Unlock()
		})
	}
}

// RegisterCheckedRoDeps validates that every referenced ro_dep workspace currently exists
// and is non-expired under the registry lock before atomically persisting ws.
func (r *Registry) RegisterCheckedRoDeps(ws Workspace) error {
	if len(ws.RoDeps) == 0 {
		return r.Register(ws)
	}
	if err := r.prepareWorkspaceForRegister(&ws); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	for _, dep := range ws.RoDeps {
		if dep.WorkspaceID == "" {
			continue
		}
		target, ok := r.workspaces[dep.WorkspaceID]
		if !ok || target.IsExpired(now) {
			return fmt.Errorf("%w: ro_dep workspace %q no longer exists", ErrNotFound, dep.WorkspaceID)
		}
	}
	return r.registerLocked(ws)
}

func (r *Registry) prepareWorkspaceForRegister(ws *Workspace) error {
	if err := ValidateID(ws.ID); err != nil {
		return err
	}
	if !ws.Mode.Valid() {
		return fmt.Errorf("workspace: invalid mode %q", ws.Mode)
	}
	if !ws.Kind.Valid() {
		return fmt.Errorf("workspace: invalid kind %q", ws.Kind)
	}
	ws.Kind = ws.Kind.Normalized()
	if ws.ForkCeiling != "" && !ws.ForkCeiling.Valid() {
		return fmt.Errorf("workspace: invalid fork_ceiling %q", ws.ForkCeiling)
	}
	if ws.Kind == KindBaseline {
		ws.ReadOnly = true
		if ws.ForkCeiling == "" {
			ws.ForkCeiling = ws.Mode
		}
	}
	if ws.ParentID != "" {
		if err := ValidateID(ws.ParentID); err != nil {
			return fmt.Errorf("workspace: invalid parent_id: %w", err)
		}
	}
	ws.Purpose = SanitizePurpose(ws.Purpose)
	if ws.Root == "" {
		return fmt.Errorf("%w: empty root for %q", ErrPathEscape, ws.ID)
	}
	return nil
}

// Register adds or updates a workspace entry after validating its ID and mode.
func (r *Registry) Register(ws Workspace) error {
	if err := r.prepareWorkspaceForRegister(&ws); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.registerLocked(ws)
}

func (r *Registry) registerLocked(ws Workspace) error {
	if ws.CreatedAt.IsZero() {
		ws.CreatedAt = r.now().UTC()
	}
	if ws.LastUsedAt.IsZero() {
		ws.LastUsedAt = ws.CreatedAt
	}
	ws = cloneWorkspace(ws)
	prev, existed := r.workspaces[ws.ID]
	r.workspaces[ws.ID] = ws
	_, hadLock := r.wsLocks[ws.ID]
	if !hadLock {
		r.wsLocks[ws.ID] = &wsLockEntry{}
	}
	if err := r.saveLocked(); err != nil {
		if existed {
			r.workspaces[ws.ID] = prev
		} else {
			delete(r.workspaces, ws.ID)
			if !hadLock {
				if entry, ok := r.wsLocks[ws.ID]; ok && entry.refs == 0 {
					delete(r.wsLocks, ws.ID)
				}
			}
		}
		return err
	}
	return nil
}

// Get retrieves an active, non-expired workspace by ID.
func (r *Registry) Get(id string) (Workspace, error) {
	if err := ValidateID(id); err != nil {
		return Workspace{}, err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	now := r.now()
	ws, ok := r.workspaces[id]
	if !ok {
		return Workspace{}, fmt.Errorf("%w: %q", ErrNotFound, id)
	}
	if ws.IsExpired(now) {
		return Workspace{}, fmt.Errorf("%w: %q expired", ErrNotFound, id)
	}
	return cloneWorkspace(ws), nil
}

// GetAny retrieves a workspace by ID regardless of expiration (used by maintenance & GC).
func (r *Registry) GetAny(id string) (Workspace, error) {
	if err := ValidateID(id); err != nil {
		return Workspace{}, err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	ws, ok := r.workspaces[id]
	if !ok {
		return Workspace{}, fmt.Errorf("%w: %q", ErrNotFound, id)
	}
	return cloneWorkspace(ws), nil
}

// ListAll returns all registered workspaces sorted by ID, including expired entries
// that have not yet been purged (used by sandbox maintenance and auto-GC).
func (r *Registry) ListAll() []Workspace {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Workspace, 0, len(r.workspaces))
	for _, ws := range r.workspaces {
		out = append(out, cloneWorkspace(ws))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out
}

// SetPinned toggles auto-GC protection for a registered workspace and persists atomically.
func (r *Registry) SetPinned(id string, pinned bool) (Workspace, error) {
	if err := ValidateID(id); err != nil {
		return Workspace{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	ws, ok := r.workspaces[id]
	if !ok {
		return Workspace{}, fmt.Errorf("%w: %q", ErrNotFound, id)
	}
	prev := ws
	ws.Pinned = pinned
	ws.LastUsedAt = r.now().UTC()
	r.workspaces[id] = ws
	if err := r.saveLocked(); err != nil {
		r.workspaces[id] = prev
		return Workspace{}, err
	}
	return cloneWorkspace(ws), nil
}

// ExtendTTL updates ExpiresAt and LastUsedAt for a registered workspace and persists atomically.
func (r *Registry) ExtendTTL(id string, expiresAt time.Time) (Workspace, error) {
	if err := ValidateID(id); err != nil {
		return Workspace{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	ws, ok := r.workspaces[id]
	if !ok {
		return Workspace{}, fmt.Errorf("%w: %q", ErrNotFound, id)
	}
	prev := ws
	ws.ExpiresAt = expiresAt.UTC()
	ws.LastUsedAt = r.now().UTC()
	r.workspaces[id] = ws
	if err := r.saveLocked(); err != nil {
		r.workspaces[id] = prev
		return Workspace{}, err
	}
	return cloneWorkspace(ws), nil
}

// List returns all non-expired registered workspaces sorted by ID.
func (r *Registry) List() []Workspace {
	r.mu.RLock()
	defer r.mu.RUnlock()
	now := r.now()
	out := make([]Workspace, 0, len(r.workspaces))
	for _, ws := range r.workspaces {
		if ws.IsExpired(now) {
			continue
		}
		out = append(out, cloneWorkspace(ws))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out
}

// ListBaselines returns active non-expired baseline workspaces sorted by ID,
// along with the count of active session-scoped workspaces.
func (r *Registry) ListBaselines() ([]Workspace, int) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	now := r.now()
	baselines := make([]Workspace, 0, len(r.workspaces))
	sessionCount := 0
	for _, ws := range r.workspaces {
		if ws.IsExpired(now) {
			continue
		}
		if ws.Kind.Normalized() == KindSession {
			sessionCount++
			continue
		}
		baselines = append(baselines, cloneWorkspace(ws))
	}
	sort.Slice(baselines, func(i, j int) bool {
		return baselines[i].ID < baselines[j].ID
	})
	return baselines, sessionCount
}

// CountActive returns the number of non-expired workspaces in the registry.
func (r *Registry) CountActive() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	now := r.now()
	count := 0
	for _, ws := range r.workspaces {
		if !ws.IsExpired(now) {
			count++
		}
	}
	return count
}

// CountByKind returns the number of non-expired workspaces matching kind.
func (r *Registry) CountByKind(kind Kind) int {
	target := kind.Normalized()
	r.mu.RLock()
	defer r.mu.RUnlock()
	now := r.now()
	count := 0
	for _, ws := range r.workspaces {
		if !ws.IsExpired(now) && ws.Kind.Normalized() == target {
			count++
		}
	}
	return count
}

// HasEntry reports whether id exists in the registry (regardless of expiration).
func (r *Registry) HasEntry(id string) bool {
	if r == nil {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.workspaces[id]
	return ok
}

// ModeCounts returns the active non-expired workspace counts grouped by mode.
func (r *Registry) ModeCounts() map[PermissionMode]int {
	counts := map[PermissionMode]int{
		ModeRead:  0,
		ModeWrite: 0,
		ModeExec:  0,
	}
	if r == nil {
		return counts
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	now := r.now()
	for _, ws := range r.workspaces {
		if !ws.IsExpired(now) {
			counts[ws.Mode]++
		}
	}
	return counts
}

// DeleteIfUnreferenced atomically checks ro_deps references (unless force is true)
// and removes the workspace entry under r.mu so concurrent forks cannot dangle.
func (r *Registry) DeleteIfUnreferenced(id string, now time.Time, force bool) (bool, error) {
	if err := ValidateID(id); err != nil {
		return false, err
	}
	r.mu.Lock()
	prev, ok := r.workspaces[id]
	if !ok {
		r.mu.Unlock()
		return false, fmt.Errorf("%w: %q", ErrNotFound, id)
	}
	if !force {
		for _, ws := range r.workspaces {
			if ws.ID == id || ws.IsExpired(now) {
				continue
			}
			for _, dep := range ws.RoDeps {
				if dep.WorkspaceID == id {
					r.mu.Unlock()
					return true, nil
				}
			}
		}
	}
	delete(r.workspaces, id)
	hooks, err := r.commitRemovalsLocked([]Workspace{prev})
	r.mu.Unlock()
	if err != nil {
		return false, err
	}
	for _, fn := range hooks {
		fn(id)
	}
	return false, nil
}

// Delete removes a workspace entry by ID.
func (r *Registry) Delete(id string) error {
	_, err := r.DeleteIfUnreferenced(id, time.Time{}, true)
	return err
}

// PurgeExpired removes and returns all workspaces expired at now.
func (r *Registry) PurgeExpired(now time.Time) ([]Workspace, error) {
	return r.PurgeExpiredIf(now, nil)
}

// PurgeExpiredIf removes expired workspaces unless skip returns true or another active workspace references them via ro_deps.
func (r *Registry) PurgeExpiredIf(now time.Time, skip func(wsID string) bool) ([]Workspace, error) {
	if r == nil {
		return nil, nil
	}
	return r.purgeMatchingWithProtected(now, func(ws Workspace, protected map[string]bool) bool {
		if !ws.IsExpired(now) || protected[ws.ID] {
			return false
		}
		if skip != nil && skip(ws.ID) {
			return false
		}
		return true
	})
}

func (r *Registry) commitRemovalsLocked(removed []Workspace) ([]func(string), error) {
	if err := r.saveLocked(); err != nil {
		for _, ws := range removed {
			r.workspaces[ws.ID] = ws
		}
		return nil, err
	}
	for _, ws := range removed {
		delete(r.lastTouchFlushed, ws.ID)
		if entry, ok := r.wsLocks[ws.ID]; ok && entry.refs == 0 {
			delete(r.wsLocks, ws.ID)
		}
	}
	return slices.Clone(r.evictHooks), nil
}

func (r *Registry) saveLocked() error {
	if r.statePath == "" {
		return nil
	}
	items := make([]persistedWorkspace, 0, len(r.workspaces))
	for _, ws := range r.workspaces {
		items = append(items, persistedWorkspace(ws))
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].ID < items[j].ID
	})
	payload, err := json.MarshalIndent(persistedState{
		Version:    1,
		Workspaces: items,
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("workspace: marshal state: %w", err)
	}
	payload = append(payload, '\n')
	if err := atomicfile.WriteFile0600(r.statePath, payload); err != nil {
		return fmt.Errorf("workspace: persist state: %w", err)
	}
	return nil
}

// Touch updates LastUsedAt for id and flushes persisted state at most once per 5 minutes.
func (r *Registry) Touch(id string) {
	if r == nil || ValidateID(id) != nil {
		return
	}
	r.mu.Lock()
	now := r.now().UTC()
	ws, ok := r.workspaces[id]
	if !ok || ws.IsExpired(now) {
		r.mu.Unlock()
		return
	}
	if r.lastTouchFlushed == nil {
		r.lastTouchFlushed = make(map[string]time.Time)
	}
	lastFlushed, hasFlushed := r.lastTouchFlushed[id]
	if !hasFlushed {
		lastFlushed = ws.LastUsedAt
		if !lastFlushed.IsZero() {
			r.lastTouchFlushed[id] = lastFlushed
		}
	}
	ws.LastUsedAt = now
	r.workspaces[id] = ws
	if lastFlushed.IsZero() || now.Sub(lastFlushed) >= 5*time.Minute {
		if err := r.saveLocked(); err == nil {
			r.lastTouchFlushed[id] = now
		}
	}
	r.mu.Unlock()
}

// ReferencedRepos returns a lowercase set of all repository names referenced by entries in the registry.
func (r *Registry) ReferencedRepos() map[string]bool {
	out := make(map[string]bool)
	if r == nil {
		return out
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, ws := range r.workspaces {
		if ws.Repo != "" {
			out[strings.ToLower(ws.Repo)] = true
		}
	}
	return out
}

// ReferencedByRoDeps returns the set of workspace IDs currently referenced as ro_deps by any active workspace.
func (r *Registry) ReferencedByRoDeps(now time.Time) map[string]bool {
	out := make(map[string]bool)
	if r == nil {
		return out
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.referencedByRoDepsLocked(now)
}

func (r *Registry) referencedByRoDepsLocked(now time.Time) map[string]bool {
	out := make(map[string]bool)
	for _, ws := range r.workspaces {
		if ws.IsExpired(now) {
			continue
		}
		for _, spec := range ws.RoDeps {
			depID := strings.TrimSpace(spec.WorkspaceID)
			if depID != "" && depID != ws.ID {
				out[depID] = true
			}
		}
	}
	return out
}

// EvictionCandidates returns active workspaces ordered from safest/oldest to evict first
// (session workspaces before baselines, non-immutable before immutable, LRU by ActivityTime).
// Workspaces referenced as ro_deps by another active workspace are excluded.
func (r *Registry) EvictionCandidates(now time.Time) []Workspace {
	return r.EvictionCandidatesWithGrace(now, 0)
}

// EvictionCandidatesWithGrace behaves like EvictionCandidates, and when activeGrace > 0
// excludes KindSession workspaces whose ActivityTime is newer than activeGrace relative to now.
func (r *Registry) EvictionCandidatesWithGrace(now time.Time, activeGrace time.Duration) []Workspace {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	protected := r.referencedByRoDepsLocked(now)
	out := make([]Workspace, 0, len(r.workspaces))
	for _, ws := range r.workspaces {
		if ws.Pinned || ws.IsExpired(now) || protected[ws.ID] {
			continue
		}
		if ws.Kind.Normalized() == KindSession && activeGrace > 0 && now.Sub(ws.ActivityTime()) < activeGrace {
			continue
		}
		out = append(out, cloneWorkspace(ws))
	}
	r.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		aSess := a.Kind.Normalized() == KindSession
		bSess := b.Kind.Normalized() == KindSession
		if aSess != bSess {
			return aSess
		}
		if a.Immutable != b.Immutable {
			return !a.Immutable
		}
		at, bt := a.ActivityTime(), b.ActivityTime()
		if !at.Equal(bt) {
			return at.Before(bt)
		}
		return a.ID < b.ID
	})
	return out
}

// PurgeIdle removes non-immutable workspaces whose ActivityTime has been idle for at least idleTTL.
func (r *Registry) PurgeIdle(now time.Time, idleTTL time.Duration) ([]Workspace, error) {
	return r.PurgeIdleIf(now, idleTTL, nil)
}

// PurgeIdleIf removes non-immutable idle workspaces unless skip returns true or another active workspace references it via ro_deps.
func (r *Registry) PurgeIdleIf(now time.Time, idleTTL time.Duration, skip func(wsID string) bool) ([]Workspace, error) {
	if r == nil || idleTTL <= 0 {
		return nil, nil
	}
	cutoff := now.Add(-idleTTL)
	return r.purgeMatchingWithProtected(now, func(ws Workspace, protected map[string]bool) bool {
		if ws.Pinned || ws.Immutable || ws.IsExpired(now) || protected[ws.ID] {
			return false
		}
		if skip != nil && skip(ws.ID) {
			return false
		}
		return !ws.ActivityTime().After(cutoff)
	})
}

func (r *Registry) purgeMatchingWithProtected(now time.Time, match func(Workspace, map[string]bool) bool) ([]Workspace, error) {
	r.mu.Lock()
	protected := r.referencedByRoDepsLocked(now)
	var removed []Workspace
	for id, ws := range r.workspaces {
		if match(ws, protected) {
			removed = append(removed, ws)
			delete(r.workspaces, id)
		}
	}
	if len(removed) == 0 {
		r.mu.Unlock()
		return nil, nil
	}
	sort.Slice(removed, func(i, j int) bool {
		return removed[i].ID < removed[j].ID
	})
	hooks, err := r.commitRemovalsLocked(removed)
	r.mu.Unlock()
	if err != nil {
		return nil, err
	}
	for _, ws := range removed {
		for _, fn := range hooks {
			fn(ws.ID)
		}
	}
	return removed, nil
}
