package workspace

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

func resolveLatestSHA(entry ReviewRepoEntry, latestByKey map[string]string) string {
	if len(latestByKey) > 0 {
		if sha := strings.TrimSpace(latestByKey[strings.ToLower(entry.Repo)]); sha != "" {
			return sha
		}
		if entry.WorkspaceID != "" {
			if sha := strings.TrimSpace(latestByKey[entry.WorkspaceID]); sha != "" {
				return sha
			}
		}
	}
	return strings.TrimSpace(entry.LatestSHA)
}

func isRepoDrifted(entry ReviewRepoEntry, latestSHA string) bool {
	return entry.Status == "reviewed" && entry.ReviewedSHA != "" && latestSHA != "" && !strings.EqualFold(entry.ReviewedSHA, latestSHA)
}

// BuildReviewSummary computes a compact rollup across repositories and findings.
func BuildReviewSummary(c ReviewCampaign, latestByKey map[string]string) ReviewSummary {
	statusCounts := map[string]int{
		"pending":     0,
		"in_progress": 0,
		"reviewed":    0,
		"skipped":     0,
		"blocked":     0,
	}
	sevCounts := map[string]int{"P0": 0, "P1": 0, "P2": 0, "P3": 0}
	openSevCounts := map[string]int{"P0": 0, "P1": 0, "P2": 0, "P3": 0}
	catCounts := make(map[string]int)
	sevByCat := make(map[string]map[string]int)
	var drifted []string

	for _, r := range c.Repos {
		statusCounts[r.Status]++
		latest := resolveLatestSHA(r, latestByKey)
		if isRepoDrifted(r, latest) {
			drifted = append(drifted, r.Repo)
		}
	}
	sort.Strings(drifted)

	openCount := 0
	var openP0P1 []ReviewFinding
	for _, f := range c.Findings {
		sevCounts[f.Severity]++
		catCounts[f.Category]++
		if sevByCat[f.Severity] == nil {
			sevByCat[f.Severity] = make(map[string]int)
		}
		sevByCat[f.Severity][f.Category]++
		if f.Status == "open" {
			openCount++
			openSevCounts[f.Severity]++
			if f.Severity == "P0" || f.Severity == "P1" {
				openP0P1 = append(openP0P1, f)
			}
		}
	}
	sort.Slice(openP0P1, func(i, j int) bool {
		if openP0P1[i].Severity != openP0P1[j].Severity {
			return openP0P1[i].Severity < openP0P1[j].Severity
		}
		if openP0P1[i].Repo != openP0P1[j].Repo {
			return openP0P1[i].Repo < openP0P1[j].Repo
		}
		return openP0P1[i].ID < openP0P1[j].ID
	})
	if len(openP0P1) > 25 {
		openP0P1 = openP0P1[:25]
	}

	return ReviewSummary{
		ID:                 c.ID,
		Title:              c.Title,
		FleetID:            c.FleetID,
		TotalRepos:         len(c.Repos),
		StatusCounts:       statusCounts,
		DriftedCount:       len(drifted),
		DriftedRepos:       drifted,
		TotalFindings:      len(c.Findings),
		OpenFindings:       openCount,
		SeverityCounts:     sevCounts,
		OpenSeverityCounts: openSevCounts,
		CategoryCounts:     catCounts,
		SeverityByCategory: sevByCat,
		OpenP0P1:           openP0P1,
		UpdatedAt:          c.UpdatedAt,
	}
}

// SelectNextReviewBatch returns up to batchSize repositories needing review, prioritizing
// drifted -> in_progress -> pending.
func SelectNextReviewBatch(c ReviewCampaign, batchSize int, latestByKey map[string]string, tagFilter string) []ReviewBatchItem {
	if batchSize <= 0 {
		batchSize = 5
	}
	if batchSize > 10 {
		batchSize = 10
	}
	tagFilter = strings.ToLower(strings.TrimSpace(tagFilter))

	type candidate struct {
		item ReviewBatchItem
		prio int
	}
	var cands []candidate
	for _, r := range c.Repos {
		if tagFilter != "" && !slices.Contains(r.Tags, tagFilter) {
			continue
		}
		latest := resolveLatestSHA(r, latestByKey)
		drifted := isRepoDrifted(r, latest)
		var prio int
		switch {
		case drifted:
			prio = 0
		case r.Status == "in_progress":
			prio = 1
		case r.Status == "pending":
			prio = 2
		default:
			continue
		}
		item := ReviewBatchItem{
			Repo:        r.Repo,
			WorkspaceID: r.WorkspaceID,
			Status:      r.Status,
			ReviewedSHA: r.ReviewedSHA,
			LatestSHA:   latest,
			Drifted:     drifted,
			Tags:        slices.Clone(r.Tags),
		}
		if drifted {
			item.DriftedFromSHA = r.ReviewedSHA
		}
		cands = append(cands, candidate{prio: prio, item: item})
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].prio != cands[j].prio {
			return cands[i].prio < cands[j].prio
		}
		return cands[i].item.Repo < cands[j].item.Repo
	})
	if len(cands) > batchSize {
		cands = cands[:batchSize]
	}
	out := make([]ReviewBatchItem, 0, len(cands))
	for _, cand := range cands {
		out = append(out, cand.item)
	}
	return out
}

// RenderReviewMarkdown renders a full Markdown audit report suitable for export or issues.
func RenderReviewMarkdown(c ReviewCampaign, latestByKey map[string]string) string {
	sum := BuildReviewSummary(c, latestByKey)
	var b strings.Builder
	fmt.Fprintf(&b, "# Review Report: %s (`%s`)\n\n", escapeMDInline(c.Title), escapeMDCode(c.ID))
	if c.FleetID != "" {
		fmt.Fprintf(&b, "- **Fleet**: `%s`\n", escapeMDCode(c.FleetID))
	}
	if c.Goal != "" {
		fmt.Fprintf(&b, "- **Goal**: %s\n", escapeMDInline(c.Goal))
	}
	fmt.Fprintf(&b, "- **Updated**: %s\n", c.UpdatedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "- **Coverage**: %d repos (reviewed=%d, in_progress=%d, pending=%d, skipped=%d, blocked=%d, drifted=%d)\n",
		sum.TotalRepos,
		sum.StatusCounts["reviewed"],
		sum.StatusCounts["in_progress"],
		sum.StatusCounts["pending"],
		sum.StatusCounts["skipped"],
		sum.StatusCounts["blocked"],
		sum.DriftedCount,
	)
	fmt.Fprintf(&b, "- **Findings**: %d total (%d open) — P0=%d, P1=%d, P2=%d, P3=%d\n\n",
		sum.TotalFindings, sum.OpenFindings,
		sum.SeverityCounts["P0"], sum.SeverityCounts["P1"], sum.SeverityCounts["P2"], sum.SeverityCounts["P3"],
	)

	if len(sum.DriftedRepos) > 0 {
		b.WriteString("## Drifted Repositories (Re-review Recommended)\n\n")
		for _, r := range sum.DriftedRepos {
			fmt.Fprintf(&b, "- `%s`\n", escapeMDCode(r))
		}
		b.WriteString("\n")
	}

	b.WriteString("## Repository Matrix\n\n")
	b.WriteString("| Repo | Workspace | Status | Reviewed SHA | Latest SHA | Summary |\n")
	b.WriteString("|---|---|---|---|---|---|\n")
	for _, r := range c.Repos {
		latest := resolveLatestSHA(r, latestByKey)
		st := r.Status
		if isRepoDrifted(r, latest) {
			st += " (drifted)"
		}
		revShort := shortSHA(r.ReviewedSHA)
		latShort := shortSHA(latest)
		summary := escapeMDTableCell(r.Summary)
		fmt.Fprintf(&b, "| `%s` | `%s` | %s | `%s` | `%s` | %s |\n",
			escapeMDCodeTableCell(r.Repo),
			escapeMDCodeTableCell(r.WorkspaceID),
			escapeMDTableCell(st),
			escapeMDCode(revShort),
			escapeMDCode(latShort),
			summary)
	}
	b.WriteString("\n")

	b.WriteString("## Findings\n\n")
	if len(c.Findings) == 0 {
		b.WriteString("_No findings recorded yet._\n")
		return b.String()
	}
	bySev := map[string][]ReviewFinding{}
	for _, f := range c.Findings {
		bySev[f.Severity] = append(bySev[f.Severity], f)
	}
	for _, sev := range []string{"P0", "P1", "P2", "P3"} {
		items := bySev[sev]
		if len(items) == 0 {
			continue
		}
		sort.Slice(items, func(i, j int) bool {
			if items[i].Repo != items[j].Repo {
				return items[i].Repo < items[j].Repo
			}
			return items[i].ID < items[j].ID
		})
		fmt.Fprintf(&b, "### %s (%d)\n\n", sev, len(items))
		for _, f := range items {
			loc := ""
			if f.Path != "" {
				loc = f.Path
				if f.Line > 0 {
					loc = fmt.Sprintf("%s:%d", loc, f.Line)
				}
			}
			fmt.Fprintf(&b, "- **[%s] `%s` (%s / %s)**: %s",
				escapeMDInline(f.ID),
				escapeMDCode(f.Repo),
				escapeMDInline(f.Category),
				escapeMDInline(f.Status),
				escapeMDInline(f.Title))
			if loc != "" {
				fmt.Fprintf(&b, " — `%s`", escapeMDCode(loc))
			}
			b.WriteString("\n")
			if f.Evidence != "" {
				fmt.Fprintf(&b, "  - Evidence: %s\n", escapeMDInline(f.Evidence))
			}
			if f.Recommendation != "" {
				fmt.Fprintf(&b, "  - Recommendation: %s\n", escapeMDInline(f.Recommendation))
			}
			if f.IssueURL != "" {
				fmt.Fprintf(&b, "  - Issue: %s\n", escapeMDIssueURL(f.IssueURL))
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}

func escapeMDInline(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	r := strings.NewReplacer(
		"<", "&lt;",
		">", "&gt;",
		"[", "\\[",
		"]", "\\]",
		"`", "\\`",
	)
	return r.Replace(s)
}

func escapeMDCode(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.ReplaceAll(s, "`", "'")
}

func escapeMDCodeTableCell(s string) string {
	s = escapeMDCode(s)
	s = strings.ReplaceAll(s, "\\", "\\\\")
	return strings.ReplaceAll(s, "|", "\\|")
}

func escapeMDTableCell(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = escapeMDInline(s)
	return strings.ReplaceAll(s, "|", "\\|")
}

func escapeMDIssueURL(raw string) string {
	trimmed := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(raw, "\r", ""), "\n", ""))
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "http://") {
		return escapeMDInline(trimmed)
	}
	return "`" + escapeMDCode(trimmed) + "`"
}

func shortSHA(sha string) string {
	sha = strings.TrimSpace(sha)
	if len(sha) > 10 {
		return sha[:10]
	}
	if sha == "" {
		return "-"
	}
	return sha
}
