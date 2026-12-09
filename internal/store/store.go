// Package store isolates persistence behind interfaces (ADR-001 §5).
// Business code depends only on Store; SQLite is the default
// implementation and PostgreSQL can replace it without touching callers.
package store

import (
	"context"
	"io"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
)

// Store is the full persistence surface. Split into focused interfaces
// below so a caller only depends on what it uses.
type Store interface {
	UserStore
	PlanStore
	ServerStore
	InboundStore
	NodeStore
	ClientStore
	TrafficStore
	SubscriptionStore
	CertificateStore
	SettingStore
	AuditStore
	BackupStore
	ProbeStore
	RoutingStore
	WarpStore
	SessionStore
	TOTPStore
	SubTemplateStore
	// Migrate applies versioned migrations; Close releases the handle.
	Migrate(ctx context.Context) error
	Close() error
}

// SessionStore is the persistent-session surface (v0.2, ADR-021):
// sessions live in SQLite, not in a process-memory map, so a Master
// restart keeps logins alive and every session can be revoked.
type SessionStore interface {
	// CreateSession inserts one session (TokenHash is the SHA-256
	// of the plaintext token; the plaintext is never stored).
	CreateSession(ctx context.Context, s *core.Session) error
	// GetSessionByTokenHash resolves a presented token (already
	// hashed by the caller) or (nil, nil) when unknown.
	GetSessionByTokenHash(ctx context.Context, tokenHash string) (*core.Session, error)
	// ListSessions returns every session, newest last-seen first,
	// with Username joined in for the admin page.
	ListSessions(ctx context.Context) ([]core.Session, error)
	// DeleteSession revokes one session by id.
	DeleteSession(ctx context.Context, id int64) error
	// DeleteSessionsByUserExcept revokes all of one user's sessions
	// except exceptID (0 = all of them).
	DeleteSessionsByUserExcept(ctx context.Context, userID, exceptID int64) (int64, error)
	// DeleteAllSessionsExcept revokes every session except exceptID
	// (0 = all of them) — the admin "revoke all" hammer.
	DeleteAllSessionsExcept(ctx context.Context, exceptID int64) (int64, error)
	// DeleteExpiredSessions removes sessions past expires_at.
	DeleteExpiredSessions(ctx context.Context, now time.Time) (int64, error)
	// TouchSession refreshes last_seen_at (throttled by the caller:
	// the middleware only touches when the last touch is stale).
	TouchSession(ctx context.Context, id int64, at time.Time) error
}

// TOTPStore is the recovery-code surface (v0.2, ADR-021). The TOTP
// secret itself lives on core.User (encrypted) and is written via
// UpdateUser; only the one-time recovery codes need their own
// table: each code is stored as a SHA-256 hash and consumed
// atomically, so a code can never be used twice.
type TOTPStore interface {
	// CreateRecoveryCodes replaces a user's codes with the given
	// hashes (old codes — used or not — are deleted first).
	CreateRecoveryCodes(ctx context.Context, userID int64, hashes []string) error
	// UseRecoveryCode atomically marks one unused code as used and
	// reports whether it matched. The atomic UPDATE is what makes
	// a code single-use under concurrency.
	UseRecoveryCode(ctx context.Context, userID int64, codeHash string, at time.Time) (bool, error)
	// CountUnusedRecoveryCodes reports how many codes are left.
	CountUnusedRecoveryCodes(ctx context.Context, userID int64) (int, error)
}

type UserStore interface {
	CreateUser(ctx context.Context, u *core.User) error
	GetUserByID(ctx context.Context, id int64) (*core.User, error)
	GetUserByUsername(ctx context.Context, username string) (*core.User, error)
	ListUsers(ctx context.Context) ([]core.User, error)
	UpdateUser(ctx context.Context, u *core.User) error
	CountAdmins(ctx context.Context) (int, error)
}

type PlanStore interface {
	CreatePlan(ctx context.Context, p *core.Plan) error
	GetPlanByID(ctx context.Context, id int64) (*core.Plan, error)
	ListPlans(ctx context.Context) ([]core.Plan, error)
	// UpdatePlan writes the mutable plan fields (name, quota,
	// duration, node group, price note). UpdatedAt is refreshed.
	UpdatePlan(ctx context.Context, p *core.Plan) error
	// DeletePlan removes a plan row. The API refuses it while any
	// user still references the plan (409), so the implementation
	// does not need to cascade; the FK on users.plan_id is the
	// backstop.
	DeletePlan(ctx context.Context, id int64) error
}

// SubTemplateStore is the subscription-template surface (v0.3,
// ADR-033): declarative Clash templates bound to plans or set as
// the system default. IsDefault uniqueness is enforced by
// SetDefaultSubTemplate (one transaction clears the others first),
// not by a DB constraint.
type SubTemplateStore interface {
	CreateSubTemplate(ctx context.Context, t *core.SubTemplate) error
	GetSubTemplateByID(ctx context.Context, id int64) (*core.SubTemplate, error)
	// ListSubTemplates returns every template, default first, then
	// by id — the order the admin page shows.
	ListSubTemplates(ctx context.Context) ([]core.SubTemplate, error)
	// GetDefaultSubTemplate returns the is_default template, or
	// (nil, nil) when none is set.
	GetDefaultSubTemplate(ctx context.Context) (*core.SubTemplate, error)
	UpdateSubTemplate(ctx context.Context, t *core.SubTemplate) error
	// DeleteSubTemplate removes a template row. The API refuses it
	// while any plan still references the template (409), so the
	// implementation does not need to cascade; the FK on
	// plans.template_id is the backstop.
	DeleteSubTemplate(ctx context.Context, id int64) error
	// SetDefaultSubTemplate clears is_default on every other row
	// and sets it on id, in one transaction.
	SetDefaultSubTemplate(ctx context.Context, id int64) error
	// CountPlansByTemplateID reports how many plans reference a
	// template (the delete guard).
	CountPlansByTemplateID(ctx context.Context, templateID int64) (int, error)
}

type ServerStore interface {
	CreateServer(ctx context.Context, s *core.Server) error
	GetServerByID(ctx context.Context, id int64) (*core.Server, error)
	// GetServerByTokenHash resolves an Agent token (already hashed by
	// the caller) to its server row, or (nil, nil) when no server
	// matches. Only hashes are stored; the plaintext is shown once
	// at registration (see internal/api/agent.go).
	GetServerByTokenHash(ctx context.Context, tokenHash string) (*core.Server, error)
	ListServers(ctx context.Context) ([]core.Server, error)
	UpdateServer(ctx context.Context, s *core.Server) error
	// DeleteServer removes a server row. The API refuses it for the
	// local server and for servers that still have inbounds, so the
	// implementation does not need to cascade.
	DeleteServer(ctx context.Context, id int64) error
}

type InboundStore interface {
	CreateInbound(ctx context.Context, in *core.Inbound) error
	// CreateInboundWithNode inserts the inbound and its auto-synced node
	// atomically: either both land or neither does (doc §4 — the inbound
	// is the node's single source of truth).
	CreateInboundWithNode(ctx context.Context, in *core.Inbound, n *core.Node) error
	GetInboundByID(ctx context.Context, id int64) (*core.Inbound, error)
	// ListInboundsByServer returns a server's inbounds in display
	// order (sort, id) — the list, the desired-config merge and the
	// subscription order all follow it (migration 018, ADR-023).
	ListInboundsByServer(ctx context.Context, serverID int64) ([]core.Inbound, error)
	UpdateInbound(ctx context.Context, in *core.Inbound) error
	// NextInboundSort is max(sort)+1 on a server (0 when it has no
	// inbounds): the append position for a newly created inbound.
	NextInboundSort(ctx context.Context, serverID int64) (int, error)
	// UpdateInboundSorts rewrites the whole display order of a server
	// in one transaction: ids is the new order (dense 0..n-1). It
	// fails when the ids are not exactly the server's inbound set, so
	// a partial reorder can never silently drop a row's position.
	UpdateInboundSorts(ctx context.Context, serverID int64, ids []int64) error
	// UpdateInboundSyncStatus writes sync_status/sync_detail only when the
	// row still carries expectedVersion, and reports whether it matched.
	// The auto-applier uses it so an apply that started at version N can
	// never overwrite a newer pending version N+1 (see internal/api/sync.go).
	UpdateInboundSyncStatus(ctx context.Context, id, expectedVersion int64, status, detail string) (bool, error)
}

type NodeStore interface {
	CreateNode(ctx context.Context, n *core.Node) error
	GetNodeByID(ctx context.Context, id int64) (*core.Node, error)
	// GetNodeByInboundID returns the node auto-synced from an inbound
	// (one node per inbound in v0.1).
	GetNodeByInboundID(ctx context.Context, inboundID int64) (*core.Node, error)
	// ListNodesByInbound returns every node bound to an inbound (v0.1: one).
	ListNodesByInbound(ctx context.Context, inboundID int64) ([]core.Node, error)
	UpdateNode(ctx context.Context, n *core.Node) error
	// ListNodesForUser returns only nodes the user's plan / node group
	// makes available — subscription filtering lives here, not in renderers.
	ListNodesForUser(ctx context.Context, userID int64) ([]core.Node, error)
}

type ClientStore interface {
	CreateClient(ctx context.Context, c *core.Client) error
	// SetClientPassword writes one client's password credential (v0.2,
	// ADR-009) — the startup backfill for pre-007 rows and the lazy
	// ensure in the desired-config / subscription builders.
	SetClientPassword(ctx context.Context, id int64, password string) error
	// ListClientsWithEmptyPassword returns pre-007 rows that never got
	// a password credential (password IS NULL or '') — the startup
	// backfill's input. A second backfill finds none: idempotent.
	ListClientsWithEmptyPassword(ctx context.Context) ([]core.Client, error)
	GetClientByUUID(ctx context.Context, uuid string) (*core.Client, error)
	// ListAllClients returns every grant, by id — the consistency
	// pre-check's (ADR-030) full scan input.
	ListAllClients(ctx context.Context) ([]core.Client, error)
	ListClientsByUser(ctx context.Context, userID int64) ([]core.Client, error)
	// ListClientsByInbound returns every grant on one inbound — the
	// desired-config builder merges these into settings.clients.
	ListClientsByInbound(ctx context.Context, inboundID int64) ([]core.Client, error)
	// DisableClientsByUser soft-disables all of a user's grants (doc §6:
	// disabling a user invalidates its clients).
	DisableClientsByUser(ctx context.Context, userID int64) error
	// EnableClientsByUser re-enables all of a user's grants — the
	// symmetric counterpart of DisableClientsByUser. Without it, a
	// user disabled once could never be restored: their grants stay
	// disabled and handleCreateClient 409s on the existing grant
	// (ADR-003). Re-enabling a user therefore re-enables its grants.
	EnableClientsByUser(ctx context.Context, userID int64) error
	// MoveClientsToInbound re-points every grant on one inbound to
	// another (v0.2 P2, ADR-017): a cross-server move. The grants
	// keep their user, UUID and password — only the inbound changes,
	// so the users' subscriptions pick the new node up automatically.
	// Returns the number of grants moved.
	MoveClientsToInbound(ctx context.Context, fromInboundID, toInboundID int64) (int64, error)
	// DeleteClient removes one grant row by id (ADR-030): the
	// consistency repair's only delete. The caller re-verifies the
	// row is ownerless before calling it.
	DeleteClient(ctx context.Context, id int64) error
}

type TrafficStore interface {
	// RecordTraffic upserts one daily row (agent reports are raw first,
	// then aggregated by day — see doc §6).
	RecordTraffic(ctx context.Context, t *core.TrafficStat) error
	SumTrafficByUser(ctx context.Context, userID int64, since time.Time) (up, down int64, err error)
	// ListTrafficDailyByUser returns one user's daily rows since the
	// given date (inclusive), oldest first — the user detail page's
	// history. A missing user simply has no rows.
	ListTrafficDailyByUser(ctx context.Context, userID int64, since time.Time) ([]core.TrafficStat, error)
	// SumTrafficAllUsers returns one total (up+down) per user since
	// the given date — the users list's 30-day column, in one query.
	// This is the RAW total, for display; the quota column reads the
	// billed counterpart below.
	SumTrafficAllUsers(ctx context.Context, since time.Time) (map[int64]int64, error)
	// SumBilledTrafficByUser sums one user's folded (billable) bytes
	// since the given date (ADR-025): this is the quota number — the
	// scanner, the desired-config filter and the subscription gate
	// read billed bytes, never the raw up/down sums.
	SumBilledTrafficByUser(ctx context.Context, userID int64, since time.Time) (int64, error)
	// SumBilledTrafficAllUsers returns one folded total per user
	// since the given date — the users list's 30-day column, in one
	// query (the billed counterpart of SumTrafficAllUsers).
	SumBilledTrafficAllUsers(ctx context.Context, since time.Time) (map[int64]int64, error)
	// ResetUserTraffic deletes every traffic_stats row of one user
	// (ADR-025): the admin "重置流量" action. Inbound totals and
	// unattributed rows are untouched — only the user's own quota
	// usage is cleared. It returns how many rows were deleted.
	ResetUserTraffic(ctx context.Context, userID int64) (int64, error)
	// RecordInboundTraffic upserts one daily row of an inbound's
	// whole traffic (ADR-012).
	RecordInboundTraffic(ctx context.Context, t *core.InboundTrafficStat) error
	// SumInboundTraffic sums one inbound's rows since the given date.
	SumInboundTraffic(ctx context.Context, inboundID int64, since time.Time) (up, down int64, err error)
	// ListInboundTrafficDaily returns one inbound's daily rows since
	// the given date (inclusive), oldest first.
	ListInboundTrafficDaily(ctx context.Context, inboundID int64, since time.Time) ([]core.InboundTrafficStat, error)
	// RecordUnattributedTraffic upserts one daily row of bytes whose
	// counter maps to no client (ADR-012): kept, never dropped,
	// never charged to a user.
	RecordUnattributedTraffic(ctx context.Context, t *core.UnattributedTraffic) error
	// ListUnattributedTraffic returns one server's unattributed rows
	// since the given date (inclusive), oldest first — the
	// reconciliation view: bytes that arrived but belong to no
	// client.
	ListUnattributedTraffic(ctx context.Context, serverID int64, since time.Time) ([]core.UnattributedTraffic, error)
	// PruneTrafficBefore deletes traffic rows older than the given
	// date (exclusive) from all three traffic tables and returns
	// how many rows were deleted. The retention window (ADR-012) is
	// enforced by the collector; this is the single delete point.
	PruneTrafficBefore(ctx context.Context, before time.Time) (int64, error)
}

type SubscriptionStore interface {
	CreateSubscription(ctx context.Context, s *core.Subscription) error
	GetSubscriptionByID(ctx context.Context, id int64) (*core.Subscription, error)
	GetSubscriptionByTokenHash(ctx context.Context, tokenHash string) (*core.Subscription, error)
	// ListSubscriptionsByUser lists a user's tokens for the admin UI.
	// TokenHash is never serialized (core.Subscription hides it).
	// RemainingUses / Status are derived at read time (ADR-013).
	ListSubscriptionsByUser(ctx context.Context, userID int64) ([]core.Subscription, error)
	// ConsumeSubscription atomically counts one /sub/ hit: it bumps
	// use_count and refreshes last_access_at / last_user_agent in a
	// single UPDATE whose WHERE clause enforces the limit, so
	// concurrent hits cannot overshoot max_uses (ADR-013). It returns
	// false (no error) when the token's uses are already spent. It
	// replaces TouchSubscription, which could not enforce a limit.
	ConsumeSubscription(ctx context.Context, id int64, userAgent string) (bool, error)
	RevokeSubscription(ctx context.Context, id int64) error
	// RevokeSubscriptionsByUser invalidates all of a user's tokens
	// (doc §6: disabling a user invalidates its subscriptions).
	RevokeSubscriptionsByUser(ctx context.Context, userID int64) error
}

type CertificateStore interface {
	// v0.2 (ACME). Kept in the interface now so v0.2 adds rows, not a redesign.
	CreateCertificate(ctx context.Context, c *core.Certificate) error
	ListCertificates(ctx context.Context) ([]core.Certificate, error)
}

// SettingStore is the key/value settings surface (migration 006).
// ACME operator settings live here: acme.domain, acme.email,
// acme.staging, acme.enabled, acme.directory_url. A setting, when
// present, overrides the corresponding environment variable.
type SettingStore interface {
	// GetSetting returns (value, true, nil) when the key exists,
	// ("", false, nil) when it does not.
	GetSetting(ctx context.Context, key string) (string, bool, error)
	SetSetting(ctx context.Context, key, value string) error
}

// AuditFilter selects audit rows. Empty fields mean "no filter".
// ResourceType matches the action's resource prefix — the part before
// the first '.' (e.g. "inbound" matches "inbound.create" and
// "inbound.auto_apply"; an action with no '.' is its own type).
type AuditFilter struct {
	Limit        int
	Offset       int
	Actor        *int64
	Action       string
	ResourceType string
}

type AuditStore interface {
	AppendAudit(ctx context.Context, a *core.AuditLog) error
	ListAudit(ctx context.Context, limit int) ([]core.AuditLog, error)
	// ListAuditFiltered returns the newest-first page plus the total
	// count of rows matching the filter (for pagination).
	ListAuditFiltered(ctx context.Context, f AuditFilter) ([]core.AuditLog, int, error)
}

// ProbeStore is the probe-history surface (v0.2 P1, ADR-015). The
// prober is the only writer; the probe page reads. Retention is
// enforced by PruneProbeHistory, called by the prober after each
// cycle — the schema itself never deletes.
type ProbeStore interface {
	// RecordProbe appends one probe sample (created_at is the DB
	// default; the caller does not set it).
	RecordProbe(ctx context.Context, p *core.ProbeRecord) error
	// ListProbeHistory returns the newest-first samples for one
	// target, at most limit rows (limit <= 0 means 100).
	ListProbeHistory(ctx context.Context, targetType string, targetID int64, limit int) ([]core.ProbeRecord, error)
	// LatestProbes returns the newest sample per target of one
	// type, keyed by target id. Targets never probed are absent.
	LatestProbes(ctx context.Context, targetType string) (map[int64]core.ProbeRecord, error)
	// PruneProbeHistory deletes rows older than olderThan, then
	// caps each target at maxPerTarget newest rows. It returns the
	// total rows deleted.
	PruneProbeHistory(ctx context.Context, olderThan time.Time, maxPerTarget int) (int64, error)
}

// RoutingStore is the routing / outbound / forwarding-chain surface
// (v0.2 P2, ADR-016). Lists are in match / display order (sort, id).
// ReorderRoutingRules renumbers one server's rules 1..N in the given
// id order; the caller validates the id set first.
type RoutingStore interface {
	CreateOutbound(ctx context.Context, o *core.Outbound) error
	GetOutboundByID(ctx context.Context, id int64) (*core.Outbound, error)
	ListOutboundsByServer(ctx context.Context, serverID int64) ([]core.Outbound, error)
	UpdateOutbound(ctx context.Context, o *core.Outbound) error
	DeleteOutbound(ctx context.Context, id int64) error
	// CountOutboundReferences returns how many routing rules and
	// inbound chains target the outbound — the API refuses to
	// delete or disable a referenced outbound (409).
	CountOutboundReferences(ctx context.Context, id int64) (rules, chains int, err error)

	CreateRoutingRule(ctx context.Context, r *core.RoutingRule) error
	GetRoutingRuleByID(ctx context.Context, id int64) (*core.RoutingRule, error)
	ListRoutingRulesByServer(ctx context.Context, serverID int64) ([]core.RoutingRule, error)
	UpdateRoutingRule(ctx context.Context, r *core.RoutingRule) error
	DeleteRoutingRule(ctx context.Context, id int64) error
	ReorderRoutingRules(ctx context.Context, serverID int64, ruleIDs []int64) error

	// UpsertInboundChain creates the chain for an inbound or
	// replaces the existing one (at most one chain per inbound).
	UpsertInboundChain(ctx context.Context, c *core.InboundChain) error
	GetInboundChain(ctx context.Context, inboundID int64) (*core.InboundChain, error)
	ListInboundChainsByServer(ctx context.Context, serverID int64) ([]core.InboundChain, error)
	DeleteInboundChain(ctx context.Context, inboundID int64) error
}

// WarpStore is the WARP account surface (v0.2 P2, ADR-018). One
// account per server at most (UNIQUE server_id); the API refuses
// to register a second one while one exists.
type WarpStore interface {
	CreateWarpAccount(ctx context.Context, a *core.WarpAccount) error
	GetWarpAccountByServer(ctx context.Context, serverID int64) (*core.WarpAccount, error)
	DeleteWarpAccount(ctx context.Context, serverID int64) error
}

// BackupStore is the database backup / restore surface (v0.2 P0).
// Backup snapshots the live database; ReplaceDatabase swaps the
// database file for a validated upload. Both are implemented on the
// SQLite file, never on an in-memory database.
type BackupStore interface {
	// Backup writes a consistent snapshot of the database to w
	// (VACUUM INTO a temp file, then streamed — no partial output
	// on failure).
	Backup(ctx context.Context, w io.Writer) error
	// DBPath returns the filesystem path of the database file, or
	// "" when the database is not file-backed (":memory:").
	DBPath() string
	// ReplaceDatabase backs the current database up into
	// <dbdir>/backups/ and then replaces the database file with
	// srcPath (already validated by the caller). It returns the
	// backup file path. The running process keeps serving the old
	// file (its open handle) until restart — the caller must tell
	// the operator to restart the Master.
	ReplaceDatabase(ctx context.Context, srcPath string) (backupPath string, err error)
}
