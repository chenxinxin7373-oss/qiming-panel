package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	_ "github.com/mattn/go-sqlite3"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// SQLiteStore is the default Store implementation (ADR-001 §5).
// PostgreSQL is a future Store implementation behind the same interface;
// no business code may import this package's concrete type.
type SQLiteStore struct {
	db  *sql.DB
	dsn string // file path passed to OpenSQLite ("" for :memory:)
}

// OpenSQLite opens (creating if needed) the SQLite file at dsn and runs
// versioned migrations. dsn is a file path; ":memory:" works for tests.
func OpenSQLite(dsn string) (*SQLiteStore, error) {
	db, err := sql.Open("sqlite3", dsn+"?_foreign_keys=on&_journal_mode=WAL")
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1) // SQLite WAL + single writer keeps this simple.
	s := &SQLiteStore{db: db}
	if dsn != ":memory:" {
		s.dsn = dsn
	}
	if err := s.Migrate(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *SQLiteStore) Close() error { return s.db.Close() }

// Migrate applies embedded migrations in filename order, recording each
// in schema_migrations so a shipped migration is never re-run or edited.
func (s *SQLiteStore) Migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version TEXT PRIMARY KEY, applied_at DATETIME NOT NULL DEFAULT (datetime('now')))`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}
	entries, err := migrationsFS.ReadDir("migrations")
	if err != nil {
		return err
	}
	for _, e := range entries {
		var applied int
		err := s.db.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, e.Name()).Scan(&applied)
		if err != nil {
			return err
		}
		if applied > 0 {
			continue
		}
		raw, err := migrationsFS.ReadFile("migrations/" + e.Name())
		if err != nil {
			return err
		}
		// A migration must apply atomically: failure aborts startup and
		// leaves the old schema (and old binary) usable (doc §9).
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, string(raw)); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %s: %w", e.Name(), err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO schema_migrations (version) VALUES (?)`, e.Name()); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	// 008 / 011 are not .sql files: widening the inbounds protocol
	// CHECK needs a table rebuild, and a rebuild cannot run as a .sql
	// migration here — the runner executes files inside a transaction
	// on a pooled connection, PRAGMA foreign_keys is a no-op inside
	// a transaction, and ALTER TABLE RENAME with foreign_keys ON
	// rewrites the child tables' REFERENCES to the dropped name
	// (the failure 004 deliberately avoided). The rebuilds below run
	// on one dedicated connection with foreign_keys OFF, exactly the
	// procedure SQLite documents for this change.
	if err := s.widenInboundProtocolCheck(ctx,
		"008_inbound_protocol_check", "('vless','trojan','shadowsocks')"); err != nil {
		return err
	}
	if err := s.widenInboundProtocolCheck(ctx,
		"011_inbound_protocol_check", "('vless','trojan','shadowsocks','vmess','hysteria2')"); err != nil {
		return err
	}
	if err := s.widenInboundProtocolCheck(ctx,
		"019_inbound_protocol_check", "('vless','trojan','shadowsocks','vmess','hysteria2','socks5')"); err != nil {
		return err
	}
	// 020 (v0.2, ADR-024): the Tunnel inbound — protocol "tunnel"
	// (Xray dokodemo-door). A tunnel row has no node and no clients,
	// but it lives in the same table so port conflicts, sort order,
	// the multi-inbound merge and the apply pipeline all cover it.
	if err := s.widenInboundProtocolCheck(ctx,
		"020_inbound_protocol_check", "('vless','trojan','shadowsocks','vmess','hysteria2','socks5','tunnel')"); err != nil {
		return err
	}
	return s.widenOutboundKindCheck(ctx,
		"015_outbound_kind_check", "('vless','trojan','shadowsocks','vmess','warp')")
}

// widenInboundProtocolCheck (008, v0.2, ADR-009; 011, v0.2 P1,
// ADR-014) widens the inbounds protocol CHECK to targetCheck via the
// documented table-rebuild procedure: new table -> copy -> drop ->
// rename, on a single connection with foreign_keys OFF (so the RENAME
// does not rewrite nodes/clients REFERENCES), with PRAGMA
// foreign_key_check run inside the transaction before commit. It is
// a no-op once the version is recorded, and a no-op on a schema that
// already has the target CHECK. The version is recorded in
// schema_migrations like any .sql migration.
func (s *SQLiteStore) widenInboundProtocolCheck(ctx context.Context, version, targetCheck string) error {
	var applied int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, version).Scan(&applied); err != nil {
		return err
	}
	if applied > 0 {
		return nil
	}
	var ddl string
	if err := s.db.QueryRowContext(ctx,
		`SELECT sql FROM sqlite_master WHERE type='table' AND name='inbounds'`).Scan(&ddl); err != nil {
		return err
	}
	if strings.Contains(ddl, "protocol IN "+targetCheck) {
		// Already widened by another path: record and move on.
		_, err := s.db.ExecContext(ctx,
			`INSERT INTO schema_migrations (version) VALUES (?)`, version)
		return err
	}
	if !strings.Contains(ddl, "protocol IN (") {
		return fmt.Errorf("migration %s: unexpected inbounds schema: %s", version, ddl)
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	// The connection returns to the pool afterwards: always restore
	// the DSN's foreign_keys=ON before giving it back.
	defer conn.ExecContext(context.Background(), `PRAGMA foreign_keys=ON`)
	if _, err := conn.ExecContext(ctx, `PRAGMA foreign_keys=OFF`); err != nil {
		return err
	}
	rollback := func() { _, _ = conn.ExecContext(ctx, `ROLLBACK`) }
	if _, err := conn.ExecContext(ctx, `BEGIN`); err != nil {
		return err
	}
	// Column order matches the live schema (001 columns, then the
	// ADD COLUMNs from 002/004/012 in order); only the protocol CHECK
	// changes. The copy uses explicit column lists either way.
	// group_name (012, ADR-015) must be listed here: the rebuild
	// runs after the .sql migrations, so a fresh database already
	// has the column, and omitting it would silently drop every
	// inbound's group on first boot. sort (018, ADR-023) is the
	// same: omit it and a fresh install loses the display order
	// (and the index below with it — DROP TABLE drops indexes).
	create := `CREATE TABLE inbounds_new (
	    id              INTEGER PRIMARY KEY AUTOINCREMENT,
	    server_id       INTEGER NOT NULL REFERENCES servers(id),
	    protocol        TEXT NOT NULL DEFAULT 'vless' CHECK (protocol IN ` + targetCheck + `),
	    port            INTEGER NOT NULL,
	    settings        TEXT NOT NULL DEFAULT '{}',
	    stream_settings TEXT NOT NULL DEFAULT '{}',
	    config_version  INTEGER NOT NULL DEFAULT 1,
	    sync_status     TEXT NOT NULL DEFAULT 'pending' CHECK (sync_status IN ('pending','synced','failed')),
	    created_at      DATETIME NOT NULL DEFAULT (datetime('now')),
	    updated_at      DATETIME NOT NULL DEFAULT (datetime('now')),
	    enabled         INTEGER NOT NULL DEFAULT 1,
	    sync_detail     TEXT NOT NULL DEFAULT '',
	    group_name      TEXT NOT NULL DEFAULT '',
	    sort            INTEGER NOT NULL DEFAULT 0,
	    billing_multiplier REAL NOT NULL DEFAULT 1,
	    UNIQUE (server_id, port)
	)`
	cols := "id,server_id,protocol,port,settings,stream_settings,config_version,sync_status,created_at,updated_at,enabled,sync_detail,group_name,sort,billing_multiplier"
	steps := []string{
		create,
		`INSERT INTO inbounds_new (` + cols + `) SELECT ` + cols + ` FROM inbounds`,
		`DROP TABLE inbounds`,
		`ALTER TABLE inbounds_new RENAME TO inbounds`,
		`CREATE INDEX IF NOT EXISTS idx_inbounds_server_sort ON inbounds(server_id, sort, id)`,
	}
	for _, step := range steps {
		if _, err := conn.ExecContext(ctx, step); err != nil {
			rollback()
			return fmt.Errorf("migration %s: %w", version, err)
		}
	}
	// Verify referential integrity before committing: any violation
	// rolls the whole rebuild back, leaving the old schema intact.
	rows, err := conn.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		rollback()
		return fmt.Errorf("migration %s: foreign_key_check: %w", version, err)
	}
	violations := 0
	for rows.Next() {
		violations++
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		rollback()
		return fmt.Errorf("migration %s: foreign_key_check: %w", version, err)
	}
	if violations > 0 {
		rollback()
		return fmt.Errorf("migration %s: foreign_key_check found %d violations, rolled back", version, violations)
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return fmt.Errorf("migration %s: %w", version, err)
	}
	// Must use the same dedicated connection: the pool allows only
	// one open connection and it is still checked out here, so
	// s.db.ExecContext would block forever waiting for itself.
	if _, err := conn.ExecContext(ctx,
		`INSERT INTO schema_migrations (version) VALUES (?)`, version); err != nil {
		return err
	}
	return nil
}

// --- helpers ---

func nullTime(t *time.Time) sql.NullTime {
	if t == nil {
		return sql.NullTime{}
	}
	return sql.NullTime{Time: *t, Valid: true}
}

func nullInt64(v *int64) sql.NullInt64 {
	if v == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: *v, Valid: true}
}

func ptrTime(nt sql.NullTime) *time.Time {
	if !nt.Valid {
		return nil
	}
	return &nt.Time
}

func ptrInt64(n sql.NullInt64) *int64 {
	if !n.Valid {
		return nil
	}
	return &n.Int64
}

// nullFloat64 / ptrFloat64 are the *float64 versions of nullInt64 /
// ptrInt64, for the servers + probe_history host-metric columns
// (migration 017, ADR-022): a NULL metric means "never measured",
// never zero.
func nullFloat64(v *float64) sql.NullFloat64 {
	if v == nil {
		return sql.NullFloat64{}
	}
	return sql.NullFloat64{Float64: *v, Valid: true}
}

func ptrFloat64(n sql.NullFloat64) *float64 {
	if !n.Valid {
		return nil
	}
	return &n.Float64
}

// nullInt / ptrInt are the *int versions of nullInt64 / ptrInt64,
// for subscriptions.max_uses (ADR-013).
func nullInt(v *int) sql.NullInt64 {
	if v == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: int64(*v), Valid: true}
}

func ptrInt(n sql.NullInt64) *int {
	if !n.Valid {
		return nil
	}
	v := int(n.Int64)
	return &v
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// widenOutboundKindCheck (015, v0.2 P2, ADR-018) widens the
// outbounds kind CHECK to targetCheck — the same documented
// table-rebuild procedure as widenInboundProtocolCheck, for the
// same reason: a CHECK widening cannot run as a .sql migration
// here. routing_rules and inbound_chains reference outbounds, so
// the rebuild runs with foreign_keys OFF on one dedicated
// connection; the server-sort index is re-created after the
// rename (DROP TABLE drops it with the old table).
func (s *SQLiteStore) widenOutboundKindCheck(ctx context.Context, version, targetCheck string) error {
	var applied int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, version).Scan(&applied); err != nil {
		return err
	}
	if applied > 0 {
		return nil
	}
	var ddl string
	if err := s.db.QueryRowContext(ctx,
		`SELECT sql FROM sqlite_master WHERE type='table' AND name='outbounds'`).Scan(&ddl); err != nil {
		return err
	}
	if strings.Contains(ddl, "kind IN "+targetCheck) {
		_, err := s.db.ExecContext(ctx,
			`INSERT INTO schema_migrations (version) VALUES (?)`, version)
		return err
	}
	if !strings.Contains(ddl, "kind IN (") {
		return fmt.Errorf("migration %s: unexpected outbounds schema: %s", version, ddl)
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	defer conn.ExecContext(context.Background(), `PRAGMA foreign_keys=ON`)
	if _, err := conn.ExecContext(ctx, `PRAGMA foreign_keys=OFF`); err != nil {
		return err
	}
	rollback := func() { _, _ = conn.ExecContext(ctx, `ROLLBACK`) }
	if _, err := conn.ExecContext(ctx, `BEGIN`); err != nil {
		return err
	}
	// Column order matches the live schema (013); only the kind
	// CHECK changes. The copy uses explicit column lists either way.
	create := `CREATE TABLE outbounds_new (
	    id          INTEGER PRIMARY KEY AUTOINCREMENT,
	    server_id   INTEGER NOT NULL REFERENCES servers(id),
	    name        TEXT NOT NULL,
	    kind        TEXT NOT NULL CHECK (kind IN ` + targetCheck + `),
	    settings    TEXT NOT NULL DEFAULT '{}',
	    enabled     INTEGER NOT NULL DEFAULT 1,
	    sort        INTEGER NOT NULL DEFAULT 0,
	    created_at  DATETIME NOT NULL DEFAULT (datetime('now')),
	    updated_at  DATETIME NOT NULL DEFAULT (datetime('now')),
	    UNIQUE (server_id, name)
	)`
	cols := "id,server_id,name,kind,settings,enabled,sort,created_at,updated_at"
	steps := []string{
		create,
		`INSERT INTO outbounds_new (` + cols + `) SELECT ` + cols + ` FROM outbounds`,
		`DROP TABLE outbounds`,
		`ALTER TABLE outbounds_new RENAME TO outbounds`,
		`CREATE INDEX IF NOT EXISTS idx_outbounds_server_sort ON outbounds(server_id, sort, id)`,
	}
	for _, step := range steps {
		if _, err := conn.ExecContext(ctx, step); err != nil {
			rollback()
			return fmt.Errorf("migration %s: %w", version, err)
		}
	}
	rows, err := conn.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		rollback()
		return fmt.Errorf("migration %s: foreign_key_check: %w", version, err)
	}
	violations := 0
	for rows.Next() {
		violations++
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		rollback()
		return fmt.Errorf("migration %s: foreign_key_check: %w", version, err)
	}
	if violations > 0 {
		rollback()
		return fmt.Errorf("migration %s: foreign_key_check found %d violations, rolled back", version, violations)
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return fmt.Errorf("migration %s: %w", version, err)
	}
	if _, err := conn.ExecContext(ctx,
		`INSERT INTO schema_migrations (version) VALUES (?)`, version); err != nil {
		return err
	}
	return nil
}

// --- users ---

func (s *SQLiteStore) CreateUser(ctx context.Context, u *core.User) error {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO users (username,password_hash,role,status,plan_id,expires_at,traffic_limit_bytes,traffic_reset_day,original_plan_id,downgraded_at,grace_expires_at)
		 VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		u.Username, u.PasswordHash, u.Role, u.Status, nullInt64(u.PlanID), nullTime(u.ExpiresAt),
		u.TrafficLimitBytes, u.TrafficResetDay, nullInt64(u.OriginalPlanID), nullTime(u.DowngradedAt), nullTime(u.GraceExpiresAt))
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	u.ID = id
	// The DB fills created_at/updated_at with defaults; re-read them so
	// the API response carries real timestamps instead of zero values.
	_ = s.db.QueryRowContext(ctx,
		`SELECT created_at, updated_at FROM users WHERE id=?`, id).Scan(&u.CreatedAt, &u.UpdatedAt)
	return nil
}

func scanUser(row *sql.Row) (*core.User, error) {
	var u core.User
	var planID, origPlanID sql.NullInt64
	var expires, totpEnabledAt, downgradedAt, graceExpiresAt sql.NullTime
	var totpEnabled int
	// Telegram 绑定 (v0.3, ADR-035): 全是 NULL 列，旧行读出为 nil/""。
	var tgChatID sql.NullInt64
	var tgHash sql.NullString
	var tgExpires sql.NullTime
	err := row.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.Status,
		&planID, &expires, &u.TrafficLimitBytes, &u.TrafficResetDay,
		&origPlanID, &downgradedAt, &graceExpiresAt,
		&u.TOTPSecretEnc, &u.TOTPPendingSecretEnc, &totpEnabled, &totpEnabledAt,
		&tgChatID, &tgHash, &tgExpires,
		&u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return nil, err
	}
	u.PlanID = ptrInt64(planID)
	u.ExpiresAt = ptrTime(expires)
	u.OriginalPlanID = ptrInt64(origPlanID)
	u.DowngradedAt = ptrTime(downgradedAt)
	u.GraceExpiresAt = ptrTime(graceExpiresAt)
	u.TOTPEnabled = totpEnabled != 0
	u.TOTPEnabledAt = ptrTime(totpEnabledAt)
	u.TelegramChatID = ptrInt64(tgChatID)
	if tgHash.Valid {
		u.TelegramBindCodeHash = tgHash.String
	}
	u.TelegramBindExpiresAt = ptrTime(tgExpires)
	return &u, nil
}

const userCols = `id,username,password_hash,role,status,plan_id,expires_at,traffic_limit_bytes,traffic_reset_day,original_plan_id,downgraded_at,grace_expires_at,totp_secret_enc,totp_pending_secret_enc,totp_enabled,totp_enabled_at,telegram_chat_id,telegram_bind_code_hash,telegram_bind_expires_at,created_at,updated_at`

func (s *SQLiteStore) GetUserByID(ctx context.Context, id int64) (*core.User, error) {
	return scanUser(s.db.QueryRowContext(ctx,
		`SELECT `+userCols+` FROM users WHERE id = ?`, id))
}

func (s *SQLiteStore) GetUserByUsername(ctx context.Context, username string) (*core.User, error) {
	return scanUser(s.db.QueryRowContext(ctx,
		`SELECT `+userCols+` FROM users WHERE username = ?`, username))
}

func (s *SQLiteStore) ListUsers(ctx context.Context) ([]core.User, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+userCols+` FROM users ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.User{}
	for rows.Next() {
		var u core.User
		var planID, origPlanID sql.NullInt64
		var expires, totpEnabledAt, downgradedAt, graceExpiresAt sql.NullTime
		var totpEnabled int
		var tgChatID sql.NullInt64
		var tgHash sql.NullString
		var tgExpires sql.NullTime
		if err := rows.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.Status,
			&planID, &expires, &u.TrafficLimitBytes, &u.TrafficResetDay,
			&origPlanID, &downgradedAt, &graceExpiresAt,
			&u.TOTPSecretEnc, &u.TOTPPendingSecretEnc, &totpEnabled, &totpEnabledAt,
			&tgChatID, &tgHash, &tgExpires,
			&u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, err
		}
		u.PlanID = ptrInt64(planID)
		u.ExpiresAt = ptrTime(expires)
		u.OriginalPlanID = ptrInt64(origPlanID)
		u.DowngradedAt = ptrTime(downgradedAt)
		u.GraceExpiresAt = ptrTime(graceExpiresAt)
		u.TOTPEnabled = totpEnabled != 0
		u.TOTPEnabledAt = ptrTime(totpEnabledAt)
		u.TelegramChatID = ptrInt64(tgChatID)
		if tgHash.Valid {
			u.TelegramBindCodeHash = tgHash.String
		}
		u.TelegramBindExpiresAt = ptrTime(tgExpires)
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) UpdateUser(ctx context.Context, u *core.User) error {
	// Telegram 绑定列 (v0.3, ADR-035) 随用户行一起写回：调用方都先
	// 读出完整用户再改（GetUserByID / ListUsers），所以这里写回的
	// 是读出的原值，不会清掉别人的绑定。
	tgHash := sql.NullString{}
	if u.TelegramBindCodeHash != "" {
		tgHash = sql.NullString{String: u.TelegramBindCodeHash, Valid: true}
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE users SET username=?,password_hash=?,role=?,status=?,plan_id=?,expires_at=?,traffic_limit_bytes=?,traffic_reset_day=?,original_plan_id=?,downgraded_at=?,grace_expires_at=?,totp_secret_enc=?,totp_pending_secret_enc=?,totp_enabled=?,totp_enabled_at=?,telegram_chat_id=?,telegram_bind_code_hash=?,telegram_bind_expires_at=?,updated_at=datetime('now') WHERE id=?`,
		u.Username, u.PasswordHash, u.Role, u.Status, nullInt64(u.PlanID), nullTime(u.ExpiresAt),
		u.TrafficLimitBytes, u.TrafficResetDay, nullInt64(u.OriginalPlanID), nullTime(u.DowngradedAt), nullTime(u.GraceExpiresAt), u.TOTPSecretEnc, u.TOTPPendingSecretEnc,
		boolToInt(u.TOTPEnabled), nullTime(u.TOTPEnabledAt),
		nullInt64(u.TelegramChatID), tgHash, nullTime(u.TelegramBindExpiresAt), u.ID)
	return err
}

func (s *SQLiteStore) CountAdmins(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role='admin'`).Scan(&n)
	return n, err
}

// --- plans ---

func (s *SQLiteStore) CreatePlan(ctx context.Context, p *core.Plan) error {
	// A 0 direction rate means "unset" (pre-021 callers): fold as 1.
	if p.DirectionMultiplier == 0 {
		p.DirectionMultiplier = 1
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO plans (name,traffic_limit_bytes,duration_days,node_group_id,price_note,direction_multiplier,fallback_plan_id,grace_days) VALUES (?,?,?,?,?,?,?,?)`,
		p.Name, p.TrafficLimitBytes, p.DurationDays, nullInt64(p.NodeGroupID), p.PriceNote, p.DirectionMultiplier, nullInt64(p.FallbackPlanID), p.GraceDays)
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	p.ID = id
	_ = s.db.QueryRowContext(ctx,
		`SELECT created_at, updated_at FROM plans WHERE id=?`, id).Scan(&p.CreatedAt, &p.UpdatedAt)
	return nil
}

func (s *SQLiteStore) GetPlanByID(ctx context.Context, id int64) (*core.Plan, error) {
	var p core.Plan
	var gid, fallbackID, templateID sql.NullInt64
	err := s.db.QueryRowContext(ctx,
		`SELECT id,name,traffic_limit_bytes,duration_days,node_group_id,price_note,direction_multiplier,fallback_plan_id,template_id,grace_days,created_at,updated_at FROM plans WHERE id=?`, id).
		Scan(&p.ID, &p.Name, &p.TrafficLimitBytes, &p.DurationDays, &gid, &p.PriceNote, &p.DirectionMultiplier, &fallbackID, &templateID, &p.GraceDays, &p.CreatedAt, &p.UpdatedAt)
	if err != nil {
		return nil, err
	}
	p.NodeGroupID = ptrInt64(gid)
	p.FallbackPlanID = ptrInt64(fallbackID)
	p.TemplateID = ptrInt64(templateID)
	return &p, nil
}

func (s *SQLiteStore) ListPlans(ctx context.Context) ([]core.Plan, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id,name,traffic_limit_bytes,duration_days,node_group_id,price_note,direction_multiplier,fallback_plan_id,template_id,grace_days,created_at,updated_at FROM plans ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.Plan{}
	for rows.Next() {
		var p core.Plan
		var gid, fallbackID, templateID sql.NullInt64
		if err := rows.Scan(&p.ID, &p.Name, &p.TrafficLimitBytes, &p.DurationDays, &gid, &p.PriceNote, &p.DirectionMultiplier, &fallbackID, &templateID, &p.GraceDays, &p.CreatedAt, &p.UpdatedAt); err != nil {
			return nil, err
		}
		p.NodeGroupID = ptrInt64(gid)
		p.FallbackPlanID = ptrInt64(fallbackID)
		p.TemplateID = ptrInt64(templateID)
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) UpdatePlan(ctx context.Context, p *core.Plan) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE plans SET name=?,traffic_limit_bytes=?,duration_days=?,node_group_id=?,price_note=?,direction_multiplier=?,fallback_plan_id=?,template_id=?,grace_days=?,updated_at=datetime('now') WHERE id=?`,
		p.Name, p.TrafficLimitBytes, p.DurationDays, nullInt64(p.NodeGroupID), p.PriceNote, p.DirectionMultiplier, nullInt64(p.FallbackPlanID), nullInt64(p.TemplateID), p.GraceDays, p.ID)
	return err
}

func (s *SQLiteStore) DeletePlan(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM plans WHERE id=?`, id)
	return err
}

// --- subscription templates (v0.3, ADR-033) ---

func scanSubTemplate(row interface {
	Scan(dest ...any) error
}, t *core.SubTemplate) error {
	var isDefault int
	if err := row.Scan(&t.ID, &t.Name, &t.Format, &t.Content, &isDefault, &t.CreatedAt, &t.UpdatedAt); err != nil {
		return err
	}
	t.IsDefault = isDefault != 0
	return nil
}

const subTemplateCols = `id,name,format,content,is_default,created_at,updated_at`

func (s *SQLiteStore) CreateSubTemplate(ctx context.Context, t *core.SubTemplate) error {
	if t.Format == "" {
		t.Format = "clash"
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO templates (name,format,content,is_default) VALUES (?,?,?,?)`,
		t.Name, t.Format, t.Content, boolToInt(t.IsDefault))
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	t.ID = id
	return scanSubTemplate(s.db.QueryRowContext(ctx,
		`SELECT `+subTemplateCols+` FROM templates WHERE id=?`, id), t)
}

func (s *SQLiteStore) GetSubTemplateByID(ctx context.Context, id int64) (*core.SubTemplate, error) {
	var t core.SubTemplate
	if err := scanSubTemplate(s.db.QueryRowContext(ctx,
		`SELECT `+subTemplateCols+` FROM templates WHERE id=?`, id), &t); err != nil {
		return nil, err
	}
	return &t, nil
}

func (s *SQLiteStore) ListSubTemplates(ctx context.Context) ([]core.SubTemplate, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+subTemplateCols+` FROM templates ORDER BY is_default DESC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.SubTemplate{}
	for rows.Next() {
		var t core.SubTemplate
		if err := scanSubTemplate(rows, &t); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetDefaultSubTemplate(ctx context.Context) (*core.SubTemplate, error) {
	var t core.SubTemplate
	err := scanSubTemplate(s.db.QueryRowContext(ctx,
		`SELECT `+subTemplateCols+` FROM templates WHERE is_default=1 ORDER BY id LIMIT 1`), &t)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return &t, nil
}

func (s *SQLiteStore) UpdateSubTemplate(ctx context.Context, t *core.SubTemplate) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE templates SET name=?,content=?,is_default=?,updated_at=datetime('now') WHERE id=?`,
		t.Name, t.Content, boolToInt(t.IsDefault), t.ID)
	return err
}

func (s *SQLiteStore) DeleteSubTemplate(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM templates WHERE id=?`, id)
	return err
}

func (s *SQLiteStore) SetDefaultSubTemplate(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE templates SET is_default=0`); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `UPDATE templates SET is_default=1,updated_at=datetime('now') WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return tx.Commit()
}

func (s *SQLiteStore) CountPlansByTemplateID(ctx context.Context, templateID int64) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM plans WHERE template_id=?`, templateID).Scan(&n)
	return n, err
}

// --- servers ---

func (s *SQLiteStore) CreateServer(ctx context.Context, sv *core.Server) error {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO servers (name,address,agent_token_hash,agent_version,status,is_local,xray_running,cpu_percent,mem_percent,disk_percent,metrics_at,rtt_ms,agent_platform,upgrade_status,upgrade_target_version,upgrade_error) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		sv.Name, sv.Address, sv.AgentTokenHash, sv.AgentVersion, sv.Status, boolToInt(sv.IsLocal), boolToInt(sv.XrayRunning),
		nullFloat64(sv.CPUPercent), nullFloat64(sv.MemPercent), nullFloat64(sv.DiskPercent), nullTime(sv.MetricsAt), nullInt64(sv.RTTMs),
		sv.AgentPlatform, sv.UpgradeStatus, sv.UpgradeTargetVersion, sv.UpgradeError)
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	sv.ID = id
	return nil
}

// GetServerByTokenHash resolves an Agent token to its server row. The
// caller hashes the presented token first; only hashes are stored.
// It scans all servers because the token hash is not indexed — the
// server count is small and agent auth happens once per connection,
// not per request. Returns (nil, nil) when no server matches.
func (s *SQLiteStore) GetServerByTokenHash(ctx context.Context, tokenHash string) (*core.Server, error) {
	servers, err := s.ListServers(ctx)
	if err != nil {
		return nil, err
	}
	for i := range servers {
		if subtle.ConstantTimeCompare([]byte(servers[i].AgentTokenHash), []byte(tokenHash)) == 1 {
			return &servers[i], nil
		}
	}
	return nil, nil
}

func scanServer(row *sql.Row) (*core.Server, error) {
	var sv core.Server
	var lastSeen, metricsAt sql.NullTime
	var address sql.NullString
	var cpu, mem, disk sql.NullFloat64
	var rtt sql.NullInt64
	var isLocal, xrayRunning int
	err := row.Scan(&sv.ID, &sv.Name, &address, &sv.AgentTokenHash, &sv.AgentVersion, &lastSeen, &sv.Status, &isLocal, &xrayRunning,
		&cpu, &mem, &disk, &metricsAt, &rtt,
		&sv.AgentPlatform, &sv.UpgradeStatus, &sv.UpgradeTargetVersion, &sv.UpgradeError, &sv.CreatedAt, &sv.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if address.Valid {
		sv.Address = address.String
	}
	sv.LastSeenAt = ptrTime(lastSeen)
	sv.IsLocal = isLocal != 0
	sv.XrayRunning = xrayRunning != 0
	sv.CPUPercent = ptrFloat64(cpu)
	sv.MemPercent = ptrFloat64(mem)
	sv.DiskPercent = ptrFloat64(disk)
	sv.MetricsAt = ptrTime(metricsAt)
	sv.RTTMs = ptrInt64(rtt)
	return &sv, nil
}

func (s *SQLiteStore) GetServerByID(ctx context.Context, id int64) (*core.Server, error) {
	return scanServer(s.db.QueryRowContext(ctx,
		`SELECT id,name,address,agent_token_hash,agent_version,last_seen_at,status,is_local,xray_running,cpu_percent,mem_percent,disk_percent,metrics_at,rtt_ms,agent_platform,upgrade_status,upgrade_target_version,upgrade_error,created_at,updated_at FROM servers WHERE id=?`, id))
}

func (s *SQLiteStore) ListServers(ctx context.Context) ([]core.Server, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id,name,address,agent_token_hash,agent_version,last_seen_at,status,is_local,xray_running,cpu_percent,mem_percent,disk_percent,metrics_at,rtt_ms,agent_platform,upgrade_status,upgrade_target_version,upgrade_error,created_at,updated_at FROM servers ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.Server{}
	for rows.Next() {
		var sv core.Server
		var lastSeen, metricsAt sql.NullTime
		var address sql.NullString
		var cpu, mem, disk sql.NullFloat64
		var rtt sql.NullInt64
		var isLocal, xrayRunning int
		if err := rows.Scan(&sv.ID, &sv.Name, &address, &sv.AgentTokenHash, &sv.AgentVersion, &lastSeen, &sv.Status, &isLocal, &xrayRunning,
			&cpu, &mem, &disk, &metricsAt, &rtt,
			&sv.AgentPlatform, &sv.UpgradeStatus, &sv.UpgradeTargetVersion, &sv.UpgradeError, &sv.CreatedAt, &sv.UpdatedAt); err != nil {
			return nil, err
		}
		if address.Valid {
			sv.Address = address.String
		}
		sv.LastSeenAt = ptrTime(lastSeen)
		sv.IsLocal = isLocal != 0
		sv.XrayRunning = xrayRunning != 0
		sv.CPUPercent = ptrFloat64(cpu)
		sv.MemPercent = ptrFloat64(mem)
		sv.DiskPercent = ptrFloat64(disk)
		sv.MetricsAt = ptrTime(metricsAt)
		sv.RTTMs = ptrInt64(rtt)
		out = append(out, sv)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) UpdateServer(ctx context.Context, sv *core.Server) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE servers SET name=?,address=?,agent_token_hash=?,agent_version=?,last_seen_at=?,status=?,is_local=?,xray_running=?,cpu_percent=?,mem_percent=?,disk_percent=?,metrics_at=?,rtt_ms=?,agent_platform=?,upgrade_status=?,upgrade_target_version=?,upgrade_error=?,updated_at=datetime('now') WHERE id=?`,
		sv.Name, sv.Address, sv.AgentTokenHash, sv.AgentVersion, nullTime(sv.LastSeenAt), sv.Status, boolToInt(sv.IsLocal), boolToInt(sv.XrayRunning),
		nullFloat64(sv.CPUPercent), nullFloat64(sv.MemPercent), nullFloat64(sv.DiskPercent), nullTime(sv.MetricsAt), nullInt64(sv.RTTMs),
		sv.AgentPlatform, sv.UpgradeStatus, sv.UpgradeTargetVersion, sv.UpgradeError, sv.ID)
	return err
}

func (s *SQLiteStore) DeleteServer(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM servers WHERE id=?`, id)
	return err
}

// --- inbounds ---

func (s *SQLiteStore) CreateInbound(ctx context.Context, in *core.Inbound) error {
	// A 0 node rate means "unset" (pre-021 callers): fold as 1.0.
	if in.BillingMultiplier == 0 {
		in.BillingMultiplier = 1
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO inbounds (server_id,protocol,port,settings,stream_settings,config_version,sync_status,enabled,group_name,sort,billing_multiplier) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		in.ServerID, in.Protocol, in.Port, in.Settings, in.StreamSettings, in.ConfigVersion, in.SyncStatus, boolToInt(in.Enabled), in.Group, in.Sort, in.BillingMultiplier)
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	in.ID = id
	return nil
}

// CreateInboundWithNode inserts the inbound and its auto-synced node in
// one transaction: a failed node insert must not leave a bare inbound
// behind, and a failed inbound insert must not leave a bare node.
func (s *SQLiteStore) CreateInboundWithNode(ctx context.Context, in *core.Inbound, n *core.Node) error {
	if in.BillingMultiplier == 0 {
		in.BillingMultiplier = 1
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx,
		`INSERT INTO inbounds (server_id,protocol,port,settings,stream_settings,config_version,sync_status,enabled,group_name,sort,billing_multiplier) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		in.ServerID, in.Protocol, in.Port, in.Settings, in.StreamSettings, in.ConfigVersion, in.SyncStatus, boolToInt(in.Enabled), in.Group, in.Sort, in.BillingMultiplier)
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	in.ID = id
	n.InboundID = id
	res, err = tx.ExecContext(ctx,
		`INSERT INTO nodes (inbound_id,name,group_id,enabled,sort) VALUES (?,?,?,?,?)`,
		n.InboundID, n.Name, nullInt64(n.GroupID), boolToInt(n.Enabled), n.Sort)
	if err != nil {
		return err
	}
	nid, _ := res.LastInsertId()
	n.ID = nid
	// Re-read DB-default timestamps (see CreateUser) before committing.
	if err := tx.QueryRowContext(ctx,
		`SELECT created_at, updated_at FROM inbounds WHERE id=?`, in.ID).Scan(&in.CreatedAt, &in.UpdatedAt); err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx,
		`SELECT created_at, updated_at FROM nodes WHERE id=?`, n.ID).Scan(&n.CreatedAt, &n.UpdatedAt); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLiteStore) GetInboundByID(ctx context.Context, id int64) (*core.Inbound, error) {
	var in core.Inbound
	var enabled int
	var detail string
	err := s.db.QueryRowContext(ctx,
		`SELECT id,server_id,protocol,port,settings,stream_settings,config_version,sync_status,sync_detail,enabled,group_name,sort,billing_multiplier,created_at,updated_at FROM inbounds WHERE id=?`, id).
		Scan(&in.ID, &in.ServerID, &in.Protocol, &in.Port, &in.Settings, &in.StreamSettings, &in.ConfigVersion, &in.SyncStatus, &detail, &enabled, &in.Group, &in.Sort, &in.BillingMultiplier, &in.CreatedAt, &in.UpdatedAt)
	if err != nil {
		return nil, err
	}
	in.SyncDetail = detail
	in.Enabled = enabled != 0
	return &in, nil
}

func (s *SQLiteStore) ListInboundsByServer(ctx context.Context, serverID int64) ([]core.Inbound, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id,server_id,protocol,port,settings,stream_settings,config_version,sync_status,sync_detail,enabled,group_name,sort,billing_multiplier,created_at,updated_at FROM inbounds WHERE server_id=? ORDER BY sort, id`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.Inbound{}
	for rows.Next() {
		var in core.Inbound
		var enabled int
		var detail string
		if err := rows.Scan(&in.ID, &in.ServerID, &in.Protocol, &in.Port, &in.Settings, &in.StreamSettings, &in.ConfigVersion, &in.SyncStatus, &detail, &enabled, &in.Group, &in.Sort, &in.BillingMultiplier, &in.CreatedAt, &in.UpdatedAt); err != nil {
			return nil, err
		}
		in.SyncDetail = detail
		in.Enabled = enabled != 0
		out = append(out, in)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) NextInboundSort(ctx context.Context, serverID int64) (int, error) {
	var maxSort sql.NullInt64
	if err := s.db.QueryRowContext(ctx,
		`SELECT MAX(sort) FROM inbounds WHERE server_id=?`, serverID).Scan(&maxSort); err != nil {
		return 0, err
	}
	if !maxSort.Valid {
		return 0, nil
	}
	return int(maxSort.Int64) + 1, nil
}

// UpdateInboundSorts rewrites one server's whole inbound order in a
// single transaction (migration 018, ADR-023): ids is the new order,
// written dense 0..n-1. The ids must be exactly the server's inbound
// set — a partial list is rejected, so a filtered drag can never
// silently drop a row's position.
func (s *SQLiteStore) UpdateInboundSorts(ctx context.Context, serverID int64, ids []int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT id FROM inbounds WHERE server_id=?`, serverID)
	if err != nil {
		return err
	}
	have := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		have[id] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if len(ids) != len(have) {
		return fmt.Errorf("reorder ids (%d) do not match the server's inbound count (%d)", len(ids), len(have))
	}
	seen := map[int64]bool{}
	for _, id := range ids {
		if !have[id] {
			return fmt.Errorf("reorder id %d is not an inbound on this server", id)
		}
		if seen[id] {
			return fmt.Errorf("reorder id %d is duplicated", id)
		}
		seen[id] = true
	}
	for i, id := range ids {
		if _, err := tx.ExecContext(ctx,
			`UPDATE inbounds SET sort=?,updated_at=datetime('now') WHERE id=? AND server_id=?`, i, id, serverID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *SQLiteStore) UpdateInbound(ctx context.Context, in *core.Inbound) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE inbounds SET server_id=?,protocol=?,port=?,settings=?,stream_settings=?,config_version=?,sync_status=?,sync_detail=?,enabled=?,group_name=?,sort=?,billing_multiplier=?,updated_at=datetime('now') WHERE id=?`,
		in.ServerID, in.Protocol, in.Port, in.Settings, in.StreamSettings, in.ConfigVersion, in.SyncStatus, in.SyncDetail, boolToInt(in.Enabled), in.Group, in.Sort, in.BillingMultiplier, in.ID)
	return err
}

// UpdateInboundSyncStatus is the version-guarded status write for the
// auto-applier: it only lands when the row still carries
// expectedVersion, so a slow apply can never mark a newer pending
// version as synced. The bool reports whether the row matched.
func (s *SQLiteStore) UpdateInboundSyncStatus(ctx context.Context, id, expectedVersion int64, status, detail string) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE inbounds SET sync_status=?,sync_detail=?,updated_at=datetime('now') WHERE id=? AND config_version=?`,
		status, detail, id, expectedVersion)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// --- nodes ---

func (s *SQLiteStore) CreateNode(ctx context.Context, n *core.Node) error {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO nodes (inbound_id,name,group_id,enabled,sort) VALUES (?,?,?,?,?)`,
		n.InboundID, n.Name, nullInt64(n.GroupID), boolToInt(n.Enabled), n.Sort)
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	n.ID = id
	return nil
}

func (s *SQLiteStore) GetNodeByID(ctx context.Context, id int64) (*core.Node, error) {
	var n core.Node
	var gid sql.NullInt64
	var enabled int
	err := s.db.QueryRowContext(ctx,
		`SELECT id,inbound_id,name,group_id,enabled,sort,created_at,updated_at FROM nodes WHERE id=?`, id).
		Scan(&n.ID, &n.InboundID, &n.Name, &gid, &enabled, &n.Sort, &n.CreatedAt, &n.UpdatedAt)
	if err != nil {
		return nil, err
	}
	n.GroupID = ptrInt64(gid)
	n.Enabled = enabled != 0
	return &n, nil
}

func scanNode(rows *sql.Rows) (core.Node, error) {
	var n core.Node
	var gid sql.NullInt64
	var enabled int
	err := rows.Scan(&n.ID, &n.InboundID, &n.Name, &gid, &enabled, &n.Sort, &n.CreatedAt, &n.UpdatedAt)
	if err != nil {
		return n, err
	}
	n.GroupID = ptrInt64(gid)
	n.Enabled = enabled != 0
	return n, nil
}

func (s *SQLiteStore) GetNodeByInboundID(ctx context.Context, inboundID int64) (*core.Node, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id,inbound_id,name,group_id,enabled,sort,created_at,updated_at FROM nodes WHERE inbound_id=? ORDER BY id LIMIT 1`, inboundID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, sql.ErrNoRows
	}
	n, err := scanNode(rows)
	if err != nil {
		return nil, err
	}
	return &n, rows.Err()
}

func (s *SQLiteStore) ListNodesByInbound(ctx context.Context, inboundID int64) ([]core.Node, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id,inbound_id,name,group_id,enabled,sort,created_at,updated_at FROM nodes WHERE inbound_id=? ORDER BY sort, id`, inboundID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.Node{}
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) UpdateNode(ctx context.Context, n *core.Node) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE nodes SET inbound_id=?,name=?,group_id=?,enabled=?,sort=?,updated_at=datetime('now') WHERE id=?`,
		n.InboundID, n.Name, nullInt64(n.GroupID), boolToInt(n.Enabled), n.Sort, n.ID)
	return err
}

// ListNodesForUser returns enabled nodes, ordered for subscription output.
// v0.1: plan / node-group filtering is a TODO at the service layer —
// the renderer must never do the filtering itself (doc §7).
func (s *SQLiteStore) ListNodesForUser(ctx context.Context, userID int64) ([]core.Node, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id,inbound_id,name,group_id,enabled,sort,created_at,updated_at FROM nodes WHERE enabled=1 ORDER BY sort, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.Node{}
	for rows.Next() {
		var n core.Node
		var gid sql.NullInt64
		var enabled int
		if err := rows.Scan(&n.ID, &n.InboundID, &n.Name, &gid, &enabled, &n.Sort, &n.CreatedAt, &n.UpdatedAt); err != nil {
			return nil, err
		}
		n.GroupID = ptrInt64(gid)
		n.Enabled = enabled != 0
		out = append(out, n)
	}
	return out, rows.Err()
}

// --- clients ---

func (s *SQLiteStore) CreateClient(ctx context.Context, c *core.Client) error {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO clients (user_id,inbound_id,uuid,password,enabled) VALUES (?,?,?,?,?)`,
		c.UserID, c.InboundID, c.UUID, c.Password, boolToInt(c.Enabled))
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	c.ID = id
	_ = s.db.QueryRowContext(ctx,
		`SELECT created_at, updated_at FROM clients WHERE id=?`, id).Scan(&c.CreatedAt, &c.UpdatedAt)
	return nil
}

// SetClientPassword writes one client's password credential (v0.2,
// ADR-009): the startup backfill for pre-007 rows and the lazy ensure
// in the desired-config / subscription builders. The password is a
// credential like the uuid — it is set, never read back by an API.
func (s *SQLiteStore) SetClientPassword(ctx context.Context, id int64, password string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE clients SET password=?,updated_at=datetime('now') WHERE id=?`, password, id)
	return err
}

// ListClientsWithEmptyPassword returns pre-007 rows (password IS NULL
// or ”) for the startup backfill (ADR-009). The uuid is never used
// here — only the row id matters.
func (s *SQLiteStore) ListClientsWithEmptyPassword(ctx context.Context) ([]core.Client, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id,user_id,inbound_id,uuid,COALESCE(password,''),enabled,created_at,updated_at FROM clients WHERE password IS NULL OR password='' ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.Client{}
	for rows.Next() {
		var c core.Client
		var enabled int
		if err := rows.Scan(&c.ID, &c.UserID, &c.InboundID, &c.UUID, &c.Password, &enabled, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		c.Enabled = enabled != 0
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetClientByUUID(ctx context.Context, uuid string) (*core.Client, error) {
	var c core.Client
	var enabled int
	err := s.db.QueryRowContext(ctx,
		`SELECT id,user_id,inbound_id,uuid,COALESCE(password,''),enabled,created_at,updated_at FROM clients WHERE uuid=?`, uuid).
		Scan(&c.ID, &c.UserID, &c.InboundID, &c.UUID, &c.Password, &enabled, &c.CreatedAt, &c.UpdatedAt)
	if err != nil {
		return nil, err
	}
	c.Enabled = enabled != 0
	return &c, nil
}

func (s *SQLiteStore) ListClientsByUser(ctx context.Context, userID int64) ([]core.Client, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id,user_id,inbound_id,uuid,COALESCE(password,''),enabled,created_at,updated_at FROM clients WHERE user_id=? ORDER BY id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.Client{}
	for rows.Next() {
		var c core.Client
		var enabled int
		if err := rows.Scan(&c.ID, &c.UserID, &c.InboundID, &c.UUID, &c.Password, &enabled, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		c.Enabled = enabled != 0
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) ListClientsByInbound(ctx context.Context, inboundID int64) ([]core.Client, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id,user_id,inbound_id,uuid,COALESCE(password,''),enabled,created_at,updated_at FROM clients WHERE inbound_id=? ORDER BY id`, inboundID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.Client{}
	for rows.Next() {
		var c core.Client
		var enabled int
		if err := rows.Scan(&c.ID, &c.UserID, &c.InboundID, &c.UUID, &c.Password, &enabled, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		c.Enabled = enabled != 0
		out = append(out, c)
	}
	return out, rows.Err()
}

// ListAllClients returns every grant on every inbound, by id — the
// consistency pre-check's (ADR-030) input: only a full scan can
// find a grant whose user or inbound row is gone.
func (s *SQLiteStore) ListAllClients(ctx context.Context) ([]core.Client, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id,user_id,inbound_id,uuid,COALESCE(password,''),enabled,created_at,updated_at FROM clients ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.Client{}
	for rows.Next() {
		var c core.Client
		var enabled int
		if err := rows.Scan(&c.ID, &c.UserID, &c.InboundID, &c.UUID, &c.Password, &enabled, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		c.Enabled = enabled != 0
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) DisableClientsByUser(ctx context.Context, userID int64) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE clients SET enabled=0,updated_at=datetime('now') WHERE user_id=?`, userID)
	return err
}

func (s *SQLiteStore) EnableClientsByUser(ctx context.Context, userID int64) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE clients SET enabled=1,updated_at=datetime('now') WHERE user_id=?`, userID)
	return err
}

// DeleteClient removes one grant row by id (ADR-030): the
// consistency repair's only delete. It removes no user, inbound,
// rule or outbound — the caller re-verifies the row is ownerless
// before calling it.
func (s *SQLiteStore) DeleteClient(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM clients WHERE id=?`, id)
	return err
}

// MoveClientsToInbound re-points every grant on fromInboundID to
// toInboundID (v0.2 P2, ADR-017): the cross-server move. One UPDATE,
// so the move is atomic at the grant level — either every grant
// follows the inbound or none does. Credentials (UUID / password)
// are untouched: the same user keeps the same credential bundle on
// the new node.
func (s *SQLiteStore) MoveClientsToInbound(ctx context.Context, fromInboundID, toInboundID int64) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE clients SET inbound_id=?,updated_at=datetime('now') WHERE inbound_id=?`, toInboundID, fromInboundID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// --- traffic ---

func (s *SQLiteStore) RecordTraffic(ctx context.Context, t *core.TrafficStat) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO traffic_stats (user_id,node_id,date,up_bytes,down_bytes,billed_bytes) VALUES (?,?,?,?,?,?)
		 ON CONFLICT(user_id,node_id,date) DO UPDATE SET
		 up_bytes=up_bytes+excluded.up_bytes, down_bytes=down_bytes+excluded.down_bytes,
		 billed_bytes=billed_bytes+excluded.billed_bytes,
		 updated_at=datetime('now')`,
		t.UserID, t.NodeID, t.Date, t.UpBytes, t.DownBytes, t.BilledBytes)
	return err
}

func (s *SQLiteStore) SumTrafficByUser(ctx context.Context, userID int64, since time.Time) (int64, int64, error) {
	var up, down sql.NullInt64
	err := s.db.QueryRowContext(ctx,
		`SELECT SUM(up_bytes), SUM(down_bytes) FROM traffic_stats WHERE user_id=? AND date>=?`,
		userID, since.Format("2006-01-02")).Scan(&up, &down)
	if err != nil {
		return 0, 0, err
	}
	return up.Int64, down.Int64, nil
}

func (s *SQLiteStore) ListTrafficDailyByUser(ctx context.Context, userID int64, since time.Time) ([]core.TrafficStat, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id,user_id,node_id,date,up_bytes,down_bytes,billed_bytes,created_at,updated_at FROM traffic_stats
		 WHERE user_id=? AND date>=? ORDER BY date`, userID, since.Format("2006-01-02"))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.TrafficStat{}
	for rows.Next() {
		var t core.TrafficStat
		if err := rows.Scan(&t.ID, &t.UserID, &t.NodeID, &t.Date, &t.UpBytes, &t.DownBytes, &t.BilledBytes, &t.CreatedAt, &t.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// SumBilledTrafficByUser sums one user's folded bytes since the given
// date (ADR-025) — the quota number.
func (s *SQLiteStore) SumBilledTrafficByUser(ctx context.Context, userID int64, since time.Time) (int64, error) {
	var total sql.NullInt64
	err := s.db.QueryRowContext(ctx,
		`SELECT SUM(billed_bytes) FROM traffic_stats WHERE user_id=? AND date>=?`,
		userID, since.Format("2006-01-02")).Scan(&total)
	if err != nil {
		return 0, err
	}
	return total.Int64, nil
}

// SumBilledTrafficAllUsers returns one folded total per user since
// the given date (ADR-025) — the users list's 30-day column.
func (s *SQLiteStore) SumBilledTrafficAllUsers(ctx context.Context, since time.Time) (map[int64]int64, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT user_id, SUM(billed_bytes) FROM traffic_stats WHERE date>=? GROUP BY user_id`,
		since.Format("2006-01-02"))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int64{}
	for rows.Next() {
		var userID, total int64
		if err := rows.Scan(&userID, &total); err != nil {
			return nil, err
		}
		out[userID] = total
	}
	return out, rows.Err()
}

// ResetUserTraffic deletes every traffic_stats row of one user
// (ADR-025): the admin "重置流量" action. It returns how many rows
// were deleted. Inbound totals and unattributed rows are untouched.
func (s *SQLiteStore) ResetUserTraffic(ctx context.Context, userID int64) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM traffic_stats WHERE user_id=?`, userID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *SQLiteStore) SumTrafficAllUsers(ctx context.Context, since time.Time) (map[int64]int64, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT user_id, SUM(up_bytes+down_bytes) FROM traffic_stats WHERE date>=? GROUP BY user_id`,
		since.Format("2006-01-02"))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int64{}
	for rows.Next() {
		var userID, total int64
		if err := rows.Scan(&userID, &total); err != nil {
			return nil, err
		}
		out[userID] = total
	}
	return out, rows.Err()
}

func (s *SQLiteStore) RecordInboundTraffic(ctx context.Context, t *core.InboundTrafficStat) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO inbound_traffic_stats (inbound_id,date,up_bytes,down_bytes) VALUES (?,?,?,?)
		 ON CONFLICT(inbound_id,date) DO UPDATE SET
		 up_bytes=up_bytes+excluded.up_bytes, down_bytes=down_bytes+excluded.down_bytes,
		 updated_at=datetime('now')`,
		t.InboundID, t.Date, t.UpBytes, t.DownBytes)
	return err
}

func (s *SQLiteStore) SumInboundTraffic(ctx context.Context, inboundID int64, since time.Time) (int64, int64, error) {
	var up, down sql.NullInt64
	err := s.db.QueryRowContext(ctx,
		`SELECT SUM(up_bytes), SUM(down_bytes) FROM inbound_traffic_stats WHERE inbound_id=? AND date>=?`,
		inboundID, since.Format("2006-01-02")).Scan(&up, &down)
	if err != nil {
		return 0, 0, err
	}
	return up.Int64, down.Int64, nil
}

func (s *SQLiteStore) ListInboundTrafficDaily(ctx context.Context, inboundID int64, since time.Time) ([]core.InboundTrafficStat, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id,inbound_id,date,up_bytes,down_bytes,created_at,updated_at FROM inbound_traffic_stats
		 WHERE inbound_id=? AND date>=? ORDER BY date`, inboundID, since.Format("2006-01-02"))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.InboundTrafficStat{}
	for rows.Next() {
		var t core.InboundTrafficStat
		if err := rows.Scan(&t.ID, &t.InboundID, &t.Date, &t.UpBytes, &t.DownBytes, &t.CreatedAt, &t.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) RecordUnattributedTraffic(ctx context.Context, t *core.UnattributedTraffic) error {
	var inboundID any
	if t.InboundID != nil {
		inboundID = *t.InboundID
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO unattributed_traffic (server_id,inbound_id,counter,date,up_bytes,down_bytes) VALUES (?,?,?,?,?,?)
		 ON CONFLICT(server_id,counter,date) DO UPDATE SET
		 up_bytes=up_bytes+excluded.up_bytes, down_bytes=down_bytes+excluded.down_bytes,
		 updated_at=datetime('now')`,
		t.ServerID, inboundID, t.Counter, t.Date, t.UpBytes, t.DownBytes)
	return err
}

func (s *SQLiteStore) ListUnattributedTraffic(ctx context.Context, serverID int64, since time.Time) ([]core.UnattributedTraffic, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id,server_id,inbound_id,counter,date,up_bytes,down_bytes,created_at,updated_at FROM unattributed_traffic
		 WHERE server_id=? AND date>=? ORDER BY date`, serverID, since.Format("2006-01-02"))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.UnattributedTraffic{}
	for rows.Next() {
		var t core.UnattributedTraffic
		var inboundID sql.NullInt64
		if err := rows.Scan(&t.ID, &t.ServerID, &inboundID, &t.Counter, &t.Date, &t.UpBytes, &t.DownBytes, &t.CreatedAt, &t.UpdatedAt); err != nil {
			return nil, err
		}
		if inboundID.Valid {
			t.InboundID = &inboundID.Int64
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// PruneTrafficBefore deletes traffic rows older than before (the
// date is exclusive: a row dated exactly `before` is kept) from all
// three traffic tables. Retention is a window, not a per-table age:
// the same cutoff applies to user, inbound and unattributed rows so
// the three views of one day disappear together.
func (s *SQLiteStore) PruneTrafficBefore(ctx context.Context, before time.Time) (int64, error) {
	cutoff := before.Format("2006-01-02")
	var total int64
	for _, table := range []string{"traffic_stats", "inbound_traffic_stats", "unattributed_traffic"} {
		res, err := s.db.ExecContext(ctx, `DELETE FROM `+table+` WHERE date<?`, cutoff)
		if err != nil {
			return total, err
		}
		n, _ := res.RowsAffected()
		total += n
	}
	return total, nil
}

// --- probe history (v0.2 P1, ADR-015) ---

func scanProbeRecord(rows *sql.Rows) (core.ProbeRecord, error) {
	var p core.ProbeRecord
	var ok int
	var cpu, mem, disk sql.NullFloat64
	err := rows.Scan(&p.ID, &p.TargetType, &p.TargetID, &ok, &p.LatencyMs, &p.Error, &cpu, &mem, &disk, &p.CreatedAt)
	if err != nil {
		return p, err
	}
	p.OK = ok != 0
	p.CPUPercent = ptrFloat64(cpu)
	p.MemPercent = ptrFloat64(mem)
	p.DiskPercent = ptrFloat64(disk)
	return p, nil
}

func (s *SQLiteStore) RecordProbe(ctx context.Context, p *core.ProbeRecord) error {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO probe_history (target_type,target_id,ok,latency_ms,error,cpu_percent,mem_percent,disk_percent) VALUES (?,?,?,?,?,?,?,?)`,
		p.TargetType, p.TargetID, boolToInt(p.OK), p.LatencyMs, p.Error,
		nullFloat64(p.CPUPercent), nullFloat64(p.MemPercent), nullFloat64(p.DiskPercent))
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	p.ID = id
	return nil
}

func (s *SQLiteStore) ListProbeHistory(ctx context.Context, targetType string, targetID int64, limit int) ([]core.ProbeRecord, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id,target_type,target_id,ok,latency_ms,error,cpu_percent,mem_percent,disk_percent,created_at FROM probe_history WHERE target_type=? AND target_id=? ORDER BY created_at DESC, id DESC LIMIT ?`,
		targetType, targetID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.ProbeRecord{}
	for rows.Next() {
		p, err := scanProbeRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) LatestProbes(ctx context.Context, targetType string) (map[int64]core.ProbeRecord, error) {
	// id is monotonic, so MAX(id) per target is its newest sample.
	rows, err := s.db.QueryContext(ctx,
		`SELECT id,target_type,target_id,ok,latency_ms,error,cpu_percent,mem_percent,disk_percent,created_at FROM probe_history WHERE target_type=? AND id IN (SELECT MAX(id) FROM probe_history WHERE target_type=? GROUP BY target_id)`,
		targetType, targetType)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]core.ProbeRecord{}
	for rows.Next() {
		p, err := scanProbeRecord(rows)
		if err != nil {
			return nil, err
		}
		out[p.TargetID] = p
	}
	return out, rows.Err()
}

// PruneProbeHistory deletes rows older than olderThan, then caps
// each target at maxPerTarget newest rows (maxPerTarget <= 0 means
// "no per-target cap"). The age cut uses SQLite's own clock
// (datetime('now') is UTC, same as the created_at default), so no
// timezone conversion is involved: olderThan is rounded down to
// whole hours for the modifier.
func (s *SQLiteStore) PruneProbeHistory(ctx context.Context, olderThan time.Time, maxPerTarget int) (int64, error) {
	var total int64
	ageHours := int(time.Since(olderThan).Hours())
	if ageHours < 0 {
		ageHours = 0
	}
	modifier := fmt.Sprintf("-%d hours", ageHours)
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM probe_history WHERE created_at < datetime('now', ?)`, modifier)
	if err != nil {
		return total, err
	}
	n, _ := res.RowsAffected()
	total += n
	if maxPerTarget > 0 {
		rows, err := s.db.QueryContext(ctx,
			`SELECT DISTINCT target_type, target_id FROM probe_history`)
		if err != nil {
			return total, err
		}
		type target struct {
			typ string
			id  int64
		}
		var targets []target
		for rows.Next() {
			var t target
			if err := rows.Scan(&t.typ, &t.id); err != nil {
				rows.Close()
				return total, err
			}
			targets = append(targets, t)
		}
		_ = rows.Close()
		for _, t := range targets {
			res, err := s.db.ExecContext(ctx,
				`DELETE FROM probe_history WHERE target_type=? AND target_id=? AND id NOT IN (SELECT id FROM probe_history WHERE target_type=? AND target_id=? ORDER BY created_at DESC, id DESC LIMIT ?)`,
				t.typ, t.id, t.typ, t.id, maxPerTarget)
			if err != nil {
				return total, err
			}
			n, _ := res.RowsAffected()
			total += n
		}
	}
	return total, nil
}

// --- routing / outbounds / chains (v0.2 P2, ADR-016) ---

func scanOutbound(row *sql.Row) (*core.Outbound, error) {
	var o core.Outbound
	var enabled int
	err := row.Scan(&o.ID, &o.ServerID, &o.Name, &o.Kind, &o.Settings, &enabled, &o.Sort, &o.CreatedAt, &o.UpdatedAt)
	if err != nil {
		return nil, err
	}
	o.Enabled = enabled != 0
	return &o, nil
}

func scanOutboundRows(rows *sql.Rows) (core.Outbound, error) {
	var o core.Outbound
	var enabled int
	err := rows.Scan(&o.ID, &o.ServerID, &o.Name, &o.Kind, &o.Settings, &enabled, &o.Sort, &o.CreatedAt, &o.UpdatedAt)
	if err != nil {
		return o, err
	}
	o.Enabled = enabled != 0
	return o, nil
}

const outboundCols = `id,server_id,name,kind,settings,enabled,sort,created_at,updated_at`

func (s *SQLiteStore) CreateOutbound(ctx context.Context, o *core.Outbound) error {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO outbounds (server_id,name,kind,settings,enabled,sort) VALUES (?,?,?,?,?,?)`,
		o.ServerID, o.Name, o.Kind, o.Settings, boolToInt(o.Enabled), o.Sort)
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	o.ID = id
	_ = s.db.QueryRowContext(ctx,
		`SELECT created_at, updated_at FROM outbounds WHERE id=?`, id).Scan(&o.CreatedAt, &o.UpdatedAt)
	return nil
}

func (s *SQLiteStore) GetOutboundByID(ctx context.Context, id int64) (*core.Outbound, error) {
	return scanOutbound(s.db.QueryRowContext(ctx,
		`SELECT `+outboundCols+` FROM outbounds WHERE id=?`, id))
}

func (s *SQLiteStore) ListOutboundsByServer(ctx context.Context, serverID int64) ([]core.Outbound, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+outboundCols+` FROM outbounds WHERE server_id=? ORDER BY sort, id`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.Outbound{}
	for rows.Next() {
		o, err := scanOutboundRows(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) UpdateOutbound(ctx context.Context, o *core.Outbound) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE outbounds SET server_id=?,name=?,kind=?,settings=?,enabled=?,sort=?,updated_at=datetime('now') WHERE id=?`,
		o.ServerID, o.Name, o.Kind, o.Settings, boolToInt(o.Enabled), o.Sort, o.ID)
	return err
}

func (s *SQLiteStore) DeleteOutbound(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM outbounds WHERE id=?`, id)
	return err
}

// CountOutboundReferences counts the routing rules and inbound
// chains targeting one outbound. The API refuses to delete or
// disable a referenced outbound — a live config referencing a
// missing outbound tag fails `xray -test` and takes the whole
// server dark, so the reference must be removed first.
func (s *SQLiteStore) CountOutboundReferences(ctx context.Context, id int64) (rules, chains int, err error) {
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM routing_rules WHERE target_outbound_id=?`, id).Scan(&rules); err != nil {
		return 0, 0, err
	}
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM inbound_chains WHERE target_outbound_id=?`, id).Scan(&chains); err != nil {
		return 0, 0, err
	}
	return rules, chains, nil
}

// --- WARP accounts (v0.2 P2, ADR-018) ---

const warpAccountCols = `id,server_id,account_id,device_id,license_key,client_id,private_key,public_key,ipv4,ipv6,peer_public_key,endpoint,created_at,updated_at`

func (s *SQLiteStore) CreateWarpAccount(ctx context.Context, a *core.WarpAccount) error {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO warp_accounts (server_id,account_id,device_id,license_key,client_id,private_key,public_key,ipv4,ipv6,peer_public_key,endpoint) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		a.ServerID, a.AccountID, a.DeviceID, a.LicenseKey, a.ClientID, a.PrivateKey, a.PublicKey, a.IPv4, a.IPv6, a.PeerPublicKey, a.Endpoint)
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	a.ID = id
	_ = s.db.QueryRowContext(ctx,
		`SELECT created_at, updated_at FROM warp_accounts WHERE id=?`, id).Scan(&a.CreatedAt, &a.UpdatedAt)
	return nil
}

func (s *SQLiteStore) GetWarpAccountByServer(ctx context.Context, serverID int64) (*core.WarpAccount, error) {
	return scanWarpAccount(s.db.QueryRowContext(ctx,
		`SELECT `+warpAccountCols+` FROM warp_accounts WHERE server_id=?`, serverID))
}

func (s *SQLiteStore) DeleteWarpAccount(ctx context.Context, serverID int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM warp_accounts WHERE server_id=?`, serverID)
	return err
}

func scanWarpAccount(row *sql.Row) (*core.WarpAccount, error) {
	var a core.WarpAccount
	err := row.Scan(&a.ID, &a.ServerID, &a.AccountID, &a.DeviceID, &a.LicenseKey, &a.ClientID,
		&a.PrivateKey, &a.PublicKey, &a.IPv4, &a.IPv6, &a.PeerPublicKey, &a.Endpoint,
		&a.CreatedAt, &a.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func scanRoutingRule(row *sql.Row) (*core.RoutingRule, error) {
	var r core.RoutingRule
	var inboundID, targetOutboundID, userID sql.NullInt64
	var enabled int
	err := row.Scan(&r.ID, &r.ServerID, &r.Name, &r.Kind, &r.MatchText, &inboundID, &r.Networks,
		&r.TargetKind, &targetOutboundID, &userID, &enabled, &r.Sort, &r.CreatedAt, &r.UpdatedAt)
	if err != nil {
		return nil, err
	}
	r.InboundID = ptrInt64(inboundID)
	r.TargetOutboundID = ptrInt64(targetOutboundID)
	r.UserID = ptrInt64(userID)
	r.Enabled = enabled != 0
	return &r, nil
}

func scanRoutingRuleRows(rows *sql.Rows) (core.RoutingRule, error) {
	var r core.RoutingRule
	var inboundID, targetOutboundID, userID sql.NullInt64
	var enabled int
	err := rows.Scan(&r.ID, &r.ServerID, &r.Name, &r.Kind, &r.MatchText, &inboundID, &r.Networks,
		&r.TargetKind, &targetOutboundID, &userID, &enabled, &r.Sort, &r.CreatedAt, &r.UpdatedAt)
	if err != nil {
		return r, err
	}
	r.InboundID = ptrInt64(inboundID)
	r.TargetOutboundID = ptrInt64(targetOutboundID)
	r.UserID = ptrInt64(userID)
	r.Enabled = enabled != 0
	return r, nil
}

const routingRuleCols = `id,server_id,name,kind,match_text,inbound_id,networks,target_kind,target_outbound_id,user_id,enabled,sort,created_at,updated_at`

func (s *SQLiteStore) CreateRoutingRule(ctx context.Context, r *core.RoutingRule) error {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO routing_rules (server_id,name,kind,match_text,inbound_id,networks,target_kind,target_outbound_id,user_id,enabled,sort) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		r.ServerID, r.Name, r.Kind, r.MatchText, nullInt64(r.InboundID), r.Networks,
		r.TargetKind, nullInt64(r.TargetOutboundID), nullInt64(r.UserID), boolToInt(r.Enabled), r.Sort)
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	r.ID = id
	_ = s.db.QueryRowContext(ctx,
		`SELECT created_at, updated_at FROM routing_rules WHERE id=?`, id).Scan(&r.CreatedAt, &r.UpdatedAt)
	return nil
}

func (s *SQLiteStore) GetRoutingRuleByID(ctx context.Context, id int64) (*core.RoutingRule, error) {
	return scanRoutingRule(s.db.QueryRowContext(ctx,
		`SELECT `+routingRuleCols+` FROM routing_rules WHERE id=?`, id))
}

func (s *SQLiteStore) ListRoutingRulesByServer(ctx context.Context, serverID int64) ([]core.RoutingRule, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+routingRuleCols+` FROM routing_rules WHERE server_id=? ORDER BY sort, id`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.RoutingRule{}
	for rows.Next() {
		r, err := scanRoutingRuleRows(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) UpdateRoutingRule(ctx context.Context, r *core.RoutingRule) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE routing_rules SET server_id=?,name=?,kind=?,match_text=?,inbound_id=?,networks=?,target_kind=?,target_outbound_id=?,user_id=?,enabled=?,sort=?,updated_at=datetime('now') WHERE id=?`,
		r.ServerID, r.Name, r.Kind, r.MatchText, nullInt64(r.InboundID), r.Networks,
		r.TargetKind, nullInt64(r.TargetOutboundID), nullInt64(r.UserID), boolToInt(r.Enabled), r.Sort, r.ID)
	return err
}

func (s *SQLiteStore) DeleteRoutingRule(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM routing_rules WHERE id=?`, id)
	return err
}

// ReorderRoutingRules renumbers one server's rules 1..N in the
// given id order, in a single transaction: a half-renumbered order
// would change which rule wins first. The caller validates that
// ruleIDs are exactly the server's rule ids.
func (s *SQLiteStore) ReorderRoutingRules(ctx context.Context, serverID int64, ruleIDs []int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for i, id := range ruleIDs {
		res, err := tx.ExecContext(ctx,
			`UPDATE routing_rules SET sort=?,updated_at=datetime('now') WHERE id=? AND server_id=?`,
			i+1, id, serverID)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("routing rule %d not found on server %d", id, serverID)
		}
	}
	return tx.Commit()
}

func scanInboundChain(row *sql.Row) (*core.InboundChain, error) {
	var c core.InboundChain
	var targetOutboundID sql.NullInt64
	var enabled int
	err := row.Scan(&c.ID, &c.InboundID, &c.TargetKind, &targetOutboundID, &enabled, &c.CreatedAt, &c.UpdatedAt)
	if err != nil {
		return nil, err
	}
	c.TargetOutboundID = ptrInt64(targetOutboundID)
	c.Enabled = enabled != 0
	return &c, nil
}

func scanInboundChainRows(rows *sql.Rows) (core.InboundChain, error) {
	var c core.InboundChain
	var targetOutboundID sql.NullInt64
	var enabled int
	err := rows.Scan(&c.ID, &c.InboundID, &c.TargetKind, &targetOutboundID, &enabled, &c.CreatedAt, &c.UpdatedAt)
	if err != nil {
		return c, err
	}
	c.TargetOutboundID = ptrInt64(targetOutboundID)
	c.Enabled = enabled != 0
	return c, nil
}

const inboundChainCols = `id,inbound_id,target_kind,target_outbound_id,enabled,created_at,updated_at`

// UpsertInboundChain creates the chain for an inbound or replaces
// the existing one (at most one chain per inbound — the UNIQUE on
// inbound_id is the backstop, the upsert is the path).
func (s *SQLiteStore) UpsertInboundChain(ctx context.Context, c *core.InboundChain) error {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO inbound_chains (inbound_id,target_kind,target_outbound_id,enabled) VALUES (?,?,?,?)
		 ON CONFLICT(inbound_id) DO UPDATE SET
		 target_kind=excluded.target_kind, target_outbound_id=excluded.target_outbound_id,
		 enabled=excluded.enabled, updated_at=datetime('now')`,
		c.InboundID, c.TargetKind, nullInt64(c.TargetOutboundID), boolToInt(c.Enabled))
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	if id == 0 {
		// The row already existed: re-read its id.
		existing, err := s.GetInboundChain(ctx, c.InboundID)
		if err != nil {
			return err
		}
		c.ID = existing.ID
		return nil
	}
	c.ID = id
	_ = s.db.QueryRowContext(ctx,
		`SELECT created_at, updated_at FROM inbound_chains WHERE id=?`, id).Scan(&c.CreatedAt, &c.UpdatedAt)
	return nil
}

func (s *SQLiteStore) GetInboundChain(ctx context.Context, inboundID int64) (*core.InboundChain, error) {
	return scanInboundChain(s.db.QueryRowContext(ctx,
		`SELECT `+inboundChainCols+` FROM inbound_chains WHERE inbound_id=?`, inboundID))
}

func (s *SQLiteStore) ListInboundChainsByServer(ctx context.Context, serverID int64) ([]core.InboundChain, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+inboundChainCols+` FROM inbound_chains
		 WHERE inbound_id IN (SELECT id FROM inbounds WHERE server_id=?) ORDER BY inbound_id`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.InboundChain{}
	for rows.Next() {
		c, err := scanInboundChainRows(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) DeleteInboundChain(ctx context.Context, inboundID int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM inbound_chains WHERE inbound_id=?`, inboundID)
	return err
}

// --- subscriptions ---

func (s *SQLiteStore) CreateSubscription(ctx context.Context, sub *core.Subscription) error {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO subscriptions (user_id,token_hash,max_uses,expires_at) VALUES (?,?,?,?)`,
		sub.UserID, sub.TokenHash, nullInt(sub.MaxUses), nullTime(sub.ExpiresAt))
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	sub.ID = id
	_ = s.db.QueryRowContext(ctx,
		`SELECT created_at, updated_at FROM subscriptions WHERE id=?`, id).Scan(&sub.CreatedAt, &sub.UpdatedAt)
	sub.DeriveStatus(time.Now())
	return nil
}

func (s *SQLiteStore) GetSubscriptionByID(ctx context.Context, id int64) (*core.Subscription, error) {
	var sub core.Subscription
	var lastAccess sql.NullTime
	var maxUses sql.NullInt64
	var expires sql.NullTime
	err := s.db.QueryRowContext(ctx,
		`SELECT id,user_id,token_hash,last_access_at,last_user_agent,max_uses,use_count,expires_at,created_at,updated_at FROM subscriptions WHERE id=?`, id).
		Scan(&sub.ID, &sub.UserID, &sub.TokenHash, &lastAccess, &sub.LastUserAgent, &maxUses, &sub.UseCount, &expires, &sub.CreatedAt, &sub.UpdatedAt)
	if err != nil {
		return nil, err
	}
	sub.LastAccessAt = ptrTime(lastAccess)
	sub.MaxUses = ptrInt(maxUses)
	sub.ExpiresAt = ptrTime(expires)
	sub.DeriveStatus(time.Now())
	return &sub, nil
}

func (s *SQLiteStore) GetSubscriptionByTokenHash(ctx context.Context, tokenHash string) (*core.Subscription, error) {
	var sub core.Subscription
	var lastAccess sql.NullTime
	var maxUses sql.NullInt64
	var expires sql.NullTime
	err := s.db.QueryRowContext(ctx,
		`SELECT id,user_id,token_hash,last_access_at,last_user_agent,max_uses,use_count,expires_at,created_at,updated_at FROM subscriptions WHERE token_hash=?`, tokenHash).
		Scan(&sub.ID, &sub.UserID, &sub.TokenHash, &lastAccess, &sub.LastUserAgent, &maxUses, &sub.UseCount, &expires, &sub.CreatedAt, &sub.UpdatedAt)
	if err != nil {
		return nil, err
	}
	sub.LastAccessAt = ptrTime(lastAccess)
	sub.MaxUses = ptrInt(maxUses)
	sub.ExpiresAt = ptrTime(expires)
	sub.DeriveStatus(time.Now())
	return &sub, nil
}

func (s *SQLiteStore) ListSubscriptionsByUser(ctx context.Context, userID int64) ([]core.Subscription, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id,user_id,last_access_at,last_user_agent,max_uses,use_count,expires_at,created_at,updated_at FROM subscriptions WHERE user_id=? ORDER BY id DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.Subscription{}
	for rows.Next() {
		var sub core.Subscription
		var lastAccess sql.NullTime
		var maxUses sql.NullInt64
		var expires sql.NullTime
		if err := rows.Scan(&sub.ID, &sub.UserID, &lastAccess, &sub.LastUserAgent, &maxUses, &sub.UseCount, &expires, &sub.CreatedAt, &sub.UpdatedAt); err != nil {
			return nil, err
		}
		sub.LastAccessAt = ptrTime(lastAccess)
		sub.MaxUses = ptrInt(maxUses)
		sub.ExpiresAt = ptrTime(expires)
		sub.DeriveStatus(time.Now())
		out = append(out, sub)
	}
	return out, rows.Err()
}

// ConsumeSubscription counts one /sub/ hit atomically (ADR-013): the
// limit is enforced inside the UPDATE, so N concurrent hits on a
// max_uses=N token yield exactly N successes — the losers see zero
// affected rows and get false. Unlimited tokens (max_uses NULL)
// always consume successfully. The touch (last access + UA) rides
// in the same statement, so a counted hit is always recorded.
func (s *SQLiteStore) ConsumeSubscription(ctx context.Context, id int64, userAgent string) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE subscriptions SET use_count=use_count+1,last_access_at=datetime('now'),last_user_agent=?,updated_at=datetime('now') WHERE id=? AND (max_uses IS NULL OR use_count < max_uses)`,
		userAgent, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

func (s *SQLiteStore) RevokeSubscription(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM subscriptions WHERE id=?`, id)
	return err
}

func (s *SQLiteStore) RevokeSubscriptionsByUser(ctx context.Context, userID int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM subscriptions WHERE user_id=?`, userID)
	return err
}

// --- certificates (v0.2) ---

func (s *SQLiteStore) CreateCertificate(ctx context.Context, c *core.Certificate) error {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO certificates (domain,issuer,not_after,server_ids) VALUES (?,?,?,?)`,
		c.Domain, c.Issuer, nullTime(c.NotAfter), c.ServerIDs)
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	c.ID = id
	return nil
}

func (s *SQLiteStore) ListCertificates(ctx context.Context) ([]core.Certificate, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id,domain,issuer,not_after,server_ids,created_at,updated_at FROM certificates ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.Certificate{}
	for rows.Next() {
		var c core.Certificate
		var notAfter sql.NullTime
		if err := rows.Scan(&c.ID, &c.Domain, &c.Issuer, &notAfter, &c.ServerIDs, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		c.NotAfter = ptrTime(notAfter)
		out = append(out, c)
	}
	return out, rows.Err()
}

// --- settings (v0.2, migration 006) ---

func (s *SQLiteStore) GetSetting(ctx context.Context, key string) (string, bool, error) {
	var value string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=?`, key).Scan(&value)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return value, true, nil
}

func (s *SQLiteStore) SetSetting(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO settings (key,value,updated_at) VALUES (?,?,datetime('now'))
		 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=datetime('now')`,
		key, value)
	return err
}

// --- audit ---

func (s *SQLiteStore) AppendAudit(ctx context.Context, a *core.AuditLog) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO audit_logs (actor_user_id,action,target,detail) VALUES (?,?,?,?)`,
		nullInt64(a.ActorUserID), a.Action, a.Target, a.Detail)
	return err
}

func (s *SQLiteStore) ListAudit(ctx context.Context, limit int) ([]core.AuditLog, error) {
	logs, _, err := s.ListAuditFiltered(ctx, AuditFilter{Limit: limit})
	return logs, err
}

// auditWhere builds the WHERE clause (and args) shared by the list
// and the count query. ResourceType matches the action's prefix
// before the first '.'; an action without '.' is its own type.
func auditWhere(f AuditFilter) (string, []any) {
	var conds []string
	var args []any
	if f.Actor != nil {
		conds = append(conds, "actor_user_id = ?")
		args = append(args, *f.Actor)
	}
	if f.Action != "" {
		conds = append(conds, "action = ?")
		args = append(args, f.Action)
	}
	if f.ResourceType != "" {
		conds = append(conds, "(action = ? OR action LIKE ? || '.%')")
		args = append(args, f.ResourceType, f.ResourceType)
	}
	if len(conds) == 0 {
		return "", nil
	}
	return "WHERE " + strings.Join(conds, " AND "), args
}

func scanAuditLog(rows *sql.Rows) (core.AuditLog, error) {
	var a core.AuditLog
	var actor sql.NullInt64
	if err := rows.Scan(&a.ID, &actor, &a.Action, &a.Target, &a.Detail, &a.CreatedAt); err != nil {
		return a, err
	}
	a.ActorUserID = ptrInt64(actor)
	return a, nil
}

func (s *SQLiteStore) ListAuditFiltered(ctx context.Context, f AuditFilter) ([]core.AuditLog, int, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	where, args := auditWhere(f)
	var total int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM audit_logs `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id,actor_user_id,action,target,detail,created_at FROM audit_logs `+where+` ORDER BY id DESC LIMIT ? OFFSET ?`,
		append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []core.AuditLog{}
	for rows.Next() {
		a, err := scanAuditLog(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, a)
	}
	return out, total, rows.Err()
}

// --- database backup / restore (v0.2 P0) ---

// DBPath returns the filesystem path of the database file, or ""
// when the database is in-memory (restore is file-based only).
func (s *SQLiteStore) DBPath() string { return s.dsn }

// Backup writes a consistent snapshot of the database to w. VACUUM
// INTO builds the snapshot in a temp file first, so a failure leaves
// nothing half-written on the wire; the snapshot is a standalone
// SQLite file (no WAL sidecar) that opens on its own.
func (s *SQLiteStore) Backup(ctx context.Context, w io.Writer) error {
	tmp := filepath.Join(os.TempDir(), fmt.Sprintf("qiming-backup-%d.db", time.Now().UnixNano()))
	defer os.Remove(tmp)
	if _, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, tmp); err != nil {
		return fmt.Errorf("backup: %w", err)
	}
	f, err := os.Open(tmp)
	if err != nil {
		return fmt.Errorf("backup: %w", err)
	}
	defer f.Close()
	if _, err := io.Copy(w, f); err != nil {
		return fmt.Errorf("backup: %w", err)
	}
	return nil
}

// ValidateSQLiteFile checks that path is a SQLite database file for
// this application: the 16-byte "SQLite format 3" header, and a
// schema_migrations table (every Qiming database has one, from the
// first migration on). It opens the file read-only and never writes
// to it. It does not check that the schema is current — the Master
// runs migrations on the restored file at startup, like any upgrade.
func ValidateSQLiteFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	header := make([]byte, 16)
	if _, err := io.ReadFull(f, header); err != nil {
		_ = f.Close()
		return fmt.Errorf("not a SQLite file: %w", err)
	}
	_ = f.Close()
	if string(header) != "SQLite format 3\x00" {
		return fmt.Errorf("not a SQLite file: bad header")
	}
	db, err := sql.Open("sqlite3", path+"?mode=ro")
	if err != nil {
		return err
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(
		`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='schema_migrations'`).Scan(&n); err != nil {
		return fmt.Errorf("not a Qiming database: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("not a Qiming database: schema_migrations table missing")
	}
	return nil
}

// ReplaceDatabase backs the current database up into
// <dbdir>/backups/ (via VACUUM INTO, a consistent snapshot) and then
// replaces the database file with srcPath. The caller must have
// validated srcPath with ValidateSQLiteFile. The running process
// keeps serving the old file — its connection holds the old inode
// open — so the restore only takes effect after a Master restart;
// the stale -wal / -shm sidecars are unlinked here so the next start
// sees a clean file. srcPath must be on the same filesystem as the
// database file (the restore handler writes the upload into the
// database directory) so the swap is one atomic rename.
func (s *SQLiteStore) ReplaceDatabase(ctx context.Context, srcPath string) (string, error) {
	if s.dsn == "" {
		return "", fmt.Errorf("restore requires a file-backed database")
	}
	backupDir := filepath.Join(filepath.Dir(s.dsn), "backups")
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return "", fmt.Errorf("create backup dir: %w", err)
	}
	stamp := time.Now().Format("20060102-150405")
	backupPath := filepath.Join(backupDir, "qiming-"+stamp+".db")
	if _, err := os.Stat(backupPath); err == nil {
		backupPath = filepath.Join(backupDir,
			fmt.Sprintf("qiming-%s-%d.db", stamp, time.Now().UnixNano()%1000000))
	}
	if _, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, backupPath); err != nil {
		return "", fmt.Errorf("backup current database: %w", err)
	}
	if err := os.Rename(srcPath, s.dsn); err != nil {
		return "", fmt.Errorf("replace database file: %w", err)
	}
	// The old -wal / -shm belong to the replaced file: unlink them
	// so the next start does not replay stale frames onto the new
	// file. The live connection keeps the old inode alive, so the
	// running process is unaffected.
	_ = os.Remove(s.dsn + "-wal")
	_ = os.Remove(s.dsn + "-shm")
	return backupPath, nil
}

// --- sessions + TOTP recovery codes (v0.2, ADR-021) ---

const sessionCols = `s.id,s.token_hash,s.user_id,u.username,s.user_agent,s.created_at,s.last_seen_at,s.expires_at`

func scanSessionRow(rows *sql.Rows) (core.Session, error) {
	var sess core.Session
	err := rows.Scan(&sess.ID, &sess.TokenHash, &sess.UserID, &sess.Username,
		&sess.UserAgent, &sess.CreatedAt, &sess.LastSeenAt, &sess.ExpiresAt)
	return sess, err
}

func (s *SQLiteStore) CreateSession(ctx context.Context, sess *core.Session) error {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO sessions (token_hash,user_id,user_agent,expires_at) VALUES (?,?,?,?)`,
		sess.TokenHash, sess.UserID, sess.UserAgent, sess.ExpiresAt)
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	sess.ID = id
	_ = s.db.QueryRowContext(ctx,
		`SELECT created_at, last_seen_at FROM sessions WHERE id=?`, id).Scan(&sess.CreatedAt, &sess.LastSeenAt)
	return nil
}

func (s *SQLiteStore) GetSessionByTokenHash(ctx context.Context, tokenHash string) (*core.Session, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+sessionCols+` FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?`, tokenHash)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, nil
	}
	sess, err := scanSessionRow(rows)
	if err != nil {
		return nil, err
	}
	return &sess, rows.Err()
}

func (s *SQLiteStore) ListSessions(ctx context.Context) ([]core.Session, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+sessionCols+` FROM sessions s JOIN users u ON u.id=s.user_id ORDER BY s.last_seen_at DESC, s.id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.Session{}
	for rows.Next() {
		sess, err := scanSessionRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) DeleteSession(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id=?`, id)
	return err
}

func (s *SQLiteStore) DeleteSessionsByUserExcept(ctx context.Context, userID, exceptID int64) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM sessions WHERE user_id=? AND id<>?`, userID, exceptID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *SQLiteStore) DeleteAllSessionsExcept(ctx context.Context, exceptID int64) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id<>?`, exceptID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *SQLiteStore) DeleteExpiredSessions(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at<=?`, now)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *SQLiteStore) TouchSession(ctx context.Context, id int64, at time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE sessions SET last_seen_at=? WHERE id=?`, at, id)
	return err
}

func (s *SQLiteStore) CreateRecoveryCodes(ctx context.Context, userID int64, hashes []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM totp_recovery_codes WHERE user_id=?`, userID); err != nil {
		return err
	}
	for _, h := range hashes {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO totp_recovery_codes (user_id,code_hash) VALUES (?,?)`, userID, h); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// UseRecoveryCode marks one unused code as used, atomically: the
// WHERE clause requires used_at IS NULL, so two concurrent uses of
// the same code can only ever mark one row — the second sees zero
// rows affected and fails closed.
func (s *SQLiteStore) UseRecoveryCode(ctx context.Context, userID int64, codeHash string, at time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE totp_recovery_codes SET used_at=? WHERE user_id=? AND code_hash=? AND used_at IS NULL`,
		at, userID, codeHash)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func (s *SQLiteStore) CountUnusedRecoveryCodes(ctx context.Context, userID int64) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM totp_recovery_codes WHERE user_id=? AND used_at IS NULL`, userID).Scan(&n)
	return n, err
}

// Compile-time check: SQLiteStore implements Store.
var _ Store = (*SQLiteStore)(nil)
