package protocol

import (
	"time"

	"github.com/dervgen/solum/core/envelope"
)

// Shared local audit/log retention bounds enforced by both graft-client and graft-server.
const (
	MinLogRetentionDays     = 1
	DefaultLogRetentionDays = 3
	MaxLogRetentionDays     = 3
)

// GitAccountBrief carries non-secret GitHub/GitLab account metadata exposed via MCP/Console.
type GitAccountBrief struct {
	UpdatedAt     time.Time `json:"updated_at,omitzero"`
	ID            string    `json:"id"`
	Provider      string    `json:"provider"`
	Host          string    `json:"host"`
	Label         string    `json:"label"`
	MaskedHint    string    `json:"masked_hint"`
	Username      string    `json:"username,omitempty"`
	Status        string    `json:"status"`
	LastError     string    `json:"last_error,omitempty"`
	RepoAllowlist []string  `json:"repo_allowlist,omitempty"`
	IsDefault     bool      `json:"is_default,omitempty"`
}

// ConfigSnapshot is the redacted point-in-time configuration state advertised by graft-agent.
type ConfigSnapshot struct {
	UpdatedAt             time.Time         `json:"updated_at,omitzero"`
	Config                map[string]any    `json:"config"`
	EnforcementMap        map[string]string `json:"enforcement_map,omitempty"`
	SealingPubkey         string            `json:"sealing_pubkey,omitempty"`
	RestartRequiredFields []string          `json:"restart_required_fields,omitempty"`
	GitAccounts           []GitAccountBrief `json:"git_accounts,omitempty"`
	CommandProfiles       []string          `json:"command_profiles,omitempty"`
	PluginCatalogIDs      []string          `json:"plugin_catalog_ids,omitempty"`
	AppliedRevision       int64             `json:"applied_revision"`
	DesiredRevision       int64             `json:"desired_revision,omitempty"`
}

// ConfigSyncEvent delivers a validated Tier 1 or human-approved Tier 2 configuration revision.
type ConfigSyncEvent struct {
	IssuedAt         time.Time      `json:"issued_at,omitzero"`
	Patch            map[string]any `json:"patch"`
	ProposalID       string         `json:"proposal_id,omitempty"`
	Reason           string         `json:"reason,omitempty"`
	SecretMode       string         `json:"secret_mode,omitempty"`
	Revision         int64          `json:"revision"`
	AutoApproveTier2 bool           `json:"auto_approve_tier2,omitempty"`
}

// ConfigAckRequest reports the outcome of applying a ConfigSyncEvent on graft-agent.
type ConfigAckRequest struct {
	EnforcementMap        map[string]string `json:"enforcement_map,omitempty"`
	Status                string            `json:"status"`
	Error                 string            `json:"error,omitempty"`
	ErrorCode             string            `json:"error_code,omitempty"`
	SnapshotJSON          string            `json:"snapshot_json,omitempty"`
	RestartRequiredFields []string          `json:"restart_required_fields,omitempty"`
	Revision              int64             `json:"revision"`
}

// SecretSealedPushEvent delivers an X25519 E2E-encrypted secret envelope bound to one agent.
type SecretSealedPushEvent struct {
	TicketID   string             `json:"ticket_id"`
	TargetKind string             `json:"target_kind"` // "git_account" | "ssh_key" | "colab_adc" | "plugin_secret"
	TargetMeta map[string]any     `json:"target_meta,omitempty"`
	DomainInfo string             `json:"domain_info"`
	Box        envelope.SealedBox `json:"box"`
}

// ControlActionEvent requests a bounded operational action on graft-agent.
type ControlActionEvent struct {
	ActionID string `json:"action_id"`
	Action   string `json:"action"` // "pause" | "resume" | "reload" | "restart_plugins" | "rotate_token" | "netcheck"
	Reason   string `json:"reason,omitempty"`
}
