package workspace

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/solum/core/atomicfile"
)

const (
	// MaxReviewCampaigns bounds the number of persisted review campaigns.
	MaxReviewCampaigns = 64
	// MaxReviewFindings bounds the number of findings tracked inside one campaign.
	MaxReviewFindings = 500
	// MaxBatchRecordFindings bounds the number of findings upserted in a single BatchRecord call.
	MaxBatchRecordFindings = 50
	// MaxBatchRecordRepos bounds the number of repo entries updated in a single BatchRecord call.
	MaxBatchRecordRepos = 20
	// MaxBatchRecordDeletes bounds the number of findings deleted in a single BatchRecord call.
	MaxBatchRecordDeletes = 50
	maxReviewBytes        = 2 << 20 // 2 MiB
)

var (
	// ErrReviewNotFound indicates the requested review campaign or finding does not exist.
	ErrReviewNotFound = errors.New("workspace: review campaign not found")
	// ErrReviewInvalid indicates malformed review campaign input or quota overflow.
	ErrReviewInvalid = errors.New("workspace: invalid review campaign")

	findingIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// ReviewRepoEntry tracks per-repository audit progress and reviewed commit SHA.
type ReviewRepoEntry struct {
	UpdatedAt    time.Time `json:"updated_at,omitzero"`
	Repo         string    `json:"repo"`
	WorkspaceID  string    `json:"workspace_id,omitempty"`
	Status       string    `json:"status"`
	ReviewedSHA  string    `json:"reviewed_sha,omitempty"`
	LatestSHA    string    `json:"latest_sha,omitempty"`
	Summary      string    `json:"summary,omitempty"`
	ReviewerNote string    `json:"reviewer_note,omitempty"`
	Tags         []string  `json:"tags,omitempty"`
}

// ReviewFinding captures one structured audit finding tied to repository evidence.
type ReviewFinding struct {
	UpdatedAt      time.Time `json:"updated_at"`
	Recommendation string    `json:"recommendation,omitempty"`
	WorkspaceID    string    `json:"workspace_id,omitempty"`
	Severity       string    `json:"severity"`
	Category       string    `json:"category"`
	Path           string    `json:"path,omitempty"`
	Title          string    `json:"title"`
	Evidence       string    `json:"evidence,omitempty"`
	ID             string    `json:"id"`
	Status         string    `json:"status"`
	IssueURL       string    `json:"issue_url,omitempty"`
	Repo           string    `json:"repo"`
	Line           int       `json:"line,omitempty"`
}

// ReviewCampaign persists cross-conversation, cross-repo audit state outside git working trees.
type ReviewCampaign struct {
	CreatedAt time.Time         `json:"created_at"`
	UpdatedAt time.Time         `json:"updated_at"`
	ID        string            `json:"id"`
	Title     string            `json:"title"`
	Goal      string            `json:"goal,omitempty"`
	FleetID   string            `json:"fleet_id,omitempty"`
	Repos     []ReviewRepoEntry `json:"repos,omitempty"`
	Findings  []ReviewFinding   `json:"findings,omitempty"`
}

// ReviewRepoUpdate specifies partial updates for one repository entry in a campaign.
type ReviewRepoUpdate struct {
	WorkspaceID  *string
	Status       *string
	ReviewedSHA  *string
	LatestSHA    *string
	Summary      *string
	ReviewerNote *string
	Tags         *[]string
}

// ReviewRepoBatchUpdate pairs a repository key with its partial update for atomic BatchRecord calls.
type ReviewRepoBatchUpdate struct {
	Update ReviewRepoUpdate
	Repo   string
}

// ReviewBatchRecordResult summarizes the mutations committed atomically by ReviewStore.BatchRecord.
type ReviewBatchRecordResult struct {
	Campaign          ReviewCampaign
	SavedFindings     []ReviewFinding
	UpdatedRepos      []string
	DeletedFindingIDs []string
}

// ReviewBatchItem describes one pending or drifted repository returned by NextBatch.
type ReviewBatchItem struct {
	Repo           string   `json:"repo"`
	WorkspaceID    string   `json:"workspace_id,omitempty"`
	Status         string   `json:"status"`
	ReviewedSHA    string   `json:"reviewed_sha,omitempty"`
	LatestSHA      string   `json:"latest_sha,omitempty"`
	DriftedFromSHA string   `json:"drifted_from_sha,omitempty"`
	Tags           []string `json:"tags,omitempty"`
	Drifted        bool     `json:"drifted,omitempty"`
}

// ReviewSummary provides a compact cross-repo rollup that fits comfortably in one LLM turn.
type ReviewSummary struct {
	UpdatedAt          time.Time                 `json:"updated_at"`
	SeverityCounts     map[string]int            `json:"severity_counts"`
	StatusCounts       map[string]int            `json:"status_counts"`
	SeverityByCategory map[string]map[string]int `json:"severity_by_category,omitempty"`
	CategoryCounts     map[string]int            `json:"category_counts"`
	OpenSeverityCounts map[string]int            `json:"open_severity_counts,omitempty"`
	Title              string                    `json:"title"`
	FleetID            string                    `json:"fleet_id,omitempty"`
	ID                 string                    `json:"id"`
	DriftedRepos       []string                  `json:"drifted_repos,omitempty"`
	OpenP0P1           []ReviewFinding           `json:"open_p0_p1,omitempty"`
	OpenFindings       int                       `json:"open_findings"`
	TotalFindings      int                       `json:"total_findings"`
	DriftedCount       int                       `json:"drifted_count"`
	TotalRepos         int                       `json:"total_repos"`
}

// ReviewStore persists review campaigns atomically under <DataDir>/state/reviews/<id>.json
// (or in memory when dir is empty).
type ReviewStore struct {
	mem   map[string]ReviewCampaign
	nowFn func() time.Time
	dir   string
	mu    sync.Mutex
}

// NewReviewStore initializes a ReviewStore backed by dir (or memory-only if dir == "").
func NewReviewStore(dir string) (*ReviewStore, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed != "" {
		if err := os.MkdirAll(trimmed, 0o700); err != nil {
			return nil, fmt.Errorf("workspace: mkdir reviews dir: %w", err)
		}
	}
	return &ReviewStore{
		dir:   trimmed,
		mem:   make(map[string]ReviewCampaign),
		nowFn: func() time.Time { return time.Now().UTC() },
	}, nil
}

func isValidReviewRepoStatus(s string) bool {
	switch s {
	case "pending", "in_progress", "reviewed", "skipped", "blocked":
		return true
	default:
		return false
	}
}

func isValidFindingSeverity(s string) bool {
	switch s {
	case "P0", "P1", "P2", "P3":
		return true
	default:
		return false
	}
}

func isValidFindingCategory(s string) bool {
	switch s {
	case "arch", "security", "quality", "debt", "docs", "deps", "perf", "test":
		return true
	default:
		return false
	}
}

func isValidFindingStatus(s string) bool {
	switch s {
	case "open", "fixed", "wontfix", "issue_filed":
		return true
	default:
		return false
	}
}

func validateOptionalHTTPURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: invalid issue_url %q", ErrReviewInvalid, raw)
	}
	if !strings.EqualFold(u.Scheme, "https") && !strings.EqualFold(u.Scheme, "http") {
		return "", fmt.Errorf("%w: issue_url must use https or http scheme", ErrReviewInvalid)
	}
	if u.Host == "" || u.User != nil {
		return "", fmt.Errorf("%w: invalid issue_url host/credentials", ErrReviewInvalid)
	}
	return trimmed, nil
}

func (s *ReviewStore) reviewPath(id string) (string, error) {
	if err := ValidateID(id); err != nil {
		return "", fmt.Errorf("%w: %w", ErrReviewInvalid, err)
	}
	if s.dir == "" {
		return "", nil
	}
	return filepath.Join(s.dir, id+".json"), nil
}

func cloneCampaign(c ReviewCampaign) ReviewCampaign {
	cp := c
	if c.Repos != nil {
		cp.Repos = make([]ReviewRepoEntry, len(c.Repos))
		for i, r := range c.Repos {
			rc := r
			if r.Tags != nil {
				rc.Tags = slices.Clone(r.Tags)
			}
			cp.Repos[i] = rc
		}
	}
	if c.Findings != nil {
		cp.Findings = slices.Clone(c.Findings)
	}
	return cp
}

func (s *ReviewStore) readLocked(id string) (ReviewCampaign, bool, error) {
	p := filepath.Join(s.dir, id+".json")
	raw, err := atomicfile.ReadFileNoFollow(p, maxReviewBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ReviewCampaign{}, false, nil
		}
		return ReviewCampaign{}, false, fmt.Errorf("workspace: read review %q: %w", id, err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return ReviewCampaign{}, false, fmt.Errorf("workspace: %w", atomicfile.ErrEmptyStateFile(p))
	}
	var c ReviewCampaign
	if err := json.Unmarshal(raw, &c); err != nil {
		return ReviewCampaign{}, false, fmt.Errorf("workspace: decode review %q: %w", id, err)
	}
	c.ID = id
	return c, true, nil
}

func (s *ReviewStore) saveLocked(p string, c ReviewCampaign) error {
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("workspace: encode review %q: %w", c.ID, err)
	}
	if len(raw) > maxReviewBytes {
		return fmt.Errorf("%w: review campaign exceeds %d byte limit", ErrReviewInvalid, maxReviewBytes)
	}
	if p == "" {
		s.mem[c.ID] = cloneCampaign(c)
		return nil
	}
	return atomicfile.WriteFile0600(p, raw)
}

// Get loads a ReviewCampaign by ID.
func (s *ReviewStore) Get(id string) (ReviewCampaign, error) {
	if s == nil {
		return ReviewCampaign{}, fmt.Errorf("%w: review store is nil", ErrReviewNotFound)
	}
	p, err := s.reviewPath(id)
	if err != nil {
		return ReviewCampaign{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if p == "" {
		c, ok := s.mem[id]
		if !ok {
			return ReviewCampaign{}, fmt.Errorf("%w: %q", ErrReviewNotFound, id)
		}
		return cloneCampaign(c), nil
	}
	c, ok, err := s.readLocked(id)
	if err != nil {
		return ReviewCampaign{}, err
	}
	if !ok {
		return ReviewCampaign{}, fmt.Errorf("%w: %q", ErrReviewNotFound, id)
	}
	return cloneCampaign(c), nil
}

// List returns all review campaigns sorted by ID.
func (s *ReviewStore) List() ([]ReviewCampaign, error) {
	if s == nil {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []ReviewCampaign
	if s.dir == "" {
		out = make([]ReviewCampaign, 0, len(s.mem))
		for _, c := range s.mem {
			out = append(out, cloneCampaign(c))
		}
	} else {
		entries, err := os.ReadDir(s.dir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, nil
			}
			return nil, fmt.Errorf("workspace: list reviews: %w", err)
		}
		for _, ent := range entries {
			if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
				continue
			}
			id := strings.TrimSuffix(ent.Name(), ".json")
			if ValidateID(id) != nil {
				continue
			}
			c, ok, rErr := s.readLocked(id)
			if rErr != nil || !ok {
				continue
			}
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// Count returns the total number of persisted review campaigns with valid IDs without decoding JSON payloads.
func (s *ReviewStore) Count() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dir == "" {
		return len(s.mem)
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return 0
	}
	count := 0
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(ent.Name(), ".json")
		if ValidateID(id) == nil {
			count++
		}
	}
	return count
}

// Create creates a new review campaign, failing if id already exists or quota is reached.
func (s *ReviewStore) Create(in ReviewCampaign) (ReviewCampaign, error) {
	if s == nil {
		return ReviewCampaign{}, errors.New("workspace: review store is nil")
	}
	p, err := s.reviewPath(in.ID)
	if err != nil {
		return ReviewCampaign{}, err
	}
	if in.FleetID != "" {
		if err := ValidateID(in.FleetID); err != nil {
			return ReviewCampaign{}, fmt.Errorf("%w: invalid fleet_id %q", ErrReviewInvalid, in.FleetID)
		}
	}
	title := truncatePlain(in.Title, 120)
	if title == "" {
		title = in.ID
	}

	if len(in.Findings) > 0 {
		return ReviewCampaign{}, fmt.Errorf("%w: initial findings are not accepted on create; use UpsertFinding", ErrReviewInvalid)
	}
	if len(in.Repos) > MaxReposPerFleet {
		return ReviewCampaign{}, fmt.Errorf("%w: repos count %d exceeds maximum %d", ErrReviewInvalid, len(in.Repos), MaxReposPerFleet)
	}

	seen := make(map[string]bool, len(in.Repos))
	repos := make([]ReviewRepoEntry, 0, len(in.Repos))
	for _, r := range in.Repos {
		key := strings.TrimSpace(r.Repo)
		if key == "" {
			continue
		}
		low := strings.ToLower(key)
		if seen[low] {
			continue
		}
		seen[low] = true
		wsID := strings.TrimSpace(r.WorkspaceID)
		if wsID != "" {
			if err := ValidateID(wsID); err != nil {
				return ReviewCampaign{}, fmt.Errorf("%w: invalid workspace_id %q for %s", ErrReviewInvalid, wsID, key)
			}
		}
		status := strings.ToLower(strings.TrimSpace(r.Status))
		if status == "" {
			status = "pending"
		}
		if !isValidReviewRepoStatus(status) {
			return ReviewCampaign{}, fmt.Errorf("%w: invalid repo status %q", ErrReviewInvalid, r.Status)
		}
		repos = append(repos, ReviewRepoEntry{
			Repo:         key,
			WorkspaceID:  wsID,
			Status:       status,
			ReviewedSHA:  strings.TrimSpace(r.ReviewedSHA),
			LatestSHA:    strings.TrimSpace(r.LatestSHA),
			Summary:      truncatePlain(r.Summary, 512),
			ReviewerNote: truncatePlain(r.ReviewerNote, 512),
			Tags:         normalizeFleetTags(r.Tags),
		})
	}
	sort.Slice(repos, func(i, j int) bool {
		return repos[i].Repo < repos[j].Repo
	})

	now := s.nowFn().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	if p == "" {
		if _, exists := s.mem[in.ID]; exists {
			return ReviewCampaign{}, fmt.Errorf("%w: review %q already exists", ErrReviewInvalid, in.ID)
		}
		if len(s.mem) >= MaxReviewCampaigns {
			return ReviewCampaign{}, fmt.Errorf("%w: review campaign limit reached (%d)", ErrReviewInvalid, MaxReviewCampaigns)
		}
	} else {
		_, exists, rErr := s.readLocked(in.ID)
		if rErr != nil {
			return ReviewCampaign{}, rErr
		}
		if exists {
			return ReviewCampaign{}, fmt.Errorf("%w: review %q already exists", ErrReviewInvalid, in.ID)
		}
		entries, err := os.ReadDir(s.dir)
		if err != nil {
			return ReviewCampaign{}, fmt.Errorf("workspace: read reviews dir: %w", err)
		}
		validIDs := make([]string, 0, len(entries))
		for _, ent := range entries {
			if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
				continue
			}
			id := strings.TrimSuffix(ent.Name(), ".json")
			if ValidateID(id) == nil {
				validIDs = append(validIDs, id)
			}
		}
		count := len(validIDs)
		if count >= MaxReviewCampaigns {
			readable := 0
			for _, id := range validIDs {
				if _, ok, rErr := s.readLocked(id); rErr == nil && ok {
					readable++
				}
			}
			count = readable
		}
		if count >= MaxReviewCampaigns {
			return ReviewCampaign{}, fmt.Errorf("%w: review campaign limit reached (%d)", ErrReviewInvalid, MaxReviewCampaigns)
		}
	}

	c := ReviewCampaign{
		ID:        in.ID,
		Title:     title,
		Goal:      truncatePlain(in.Goal, 2048),
		FleetID:   in.FleetID,
		Repos:     repos,
		Findings:  []ReviewFinding{},
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := s.saveLocked(p, c); err != nil {
		return ReviewCampaign{}, err
	}
	return cloneCampaign(c), nil
}

// Delete removes a review campaign.
func (s *ReviewStore) Delete(id string) error {
	if s == nil {
		return fmt.Errorf("%w: review store is nil", ErrReviewNotFound)
	}
	p, err := s.reviewPath(id)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if p == "" {
		if _, ok := s.mem[id]; !ok {
			return fmt.Errorf("%w: %q", ErrReviewNotFound, id)
		}
		delete(s.mem, id)
		return nil
	}
	if err := os.Remove(p); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %q", ErrReviewNotFound, id)
		}
		return fmt.Errorf("workspace: remove review %q: %w", id, err)
	}
	return atomicfile.SyncDir(s.dir)
}
