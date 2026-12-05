package api

import (
	"context"
	"fmt"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/store"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/xrayconf"
)

// BackfillClientPasswords (v0.2, ADR-009) gives every pre-007 client
// row a password credential. Clients created before migration 007
// have password NULL/''; without a backfill they would get their
// password lazily on the first desired-config / subscription build —
// which works, but a Trojan/SS inbound's first apply would then
// depend on that lazy path. The startup backfill is the third leg
// (create-time generation + lazy ensure + startup backfill), so a
// fresh Master always has complete credential bundles before serving.
//
// It is idempotent: a second run finds no empty rows and returns 0.
// Passwords are generated with crypto/rand and never logged — the
// caller logs only the count. A failure mid-way returns the count
// done so far plus the error; the next startup retries the rest.
func BackfillClientPasswords(ctx context.Context, st store.Store) (int, error) {
	rows, err := st.ListClientsWithEmptyPassword(ctx)
	if err != nil {
		return 0, fmt.Errorf("backfill: list clients: %w", err)
	}
	done := 0
	for _, c := range rows {
		pw, err := xrayconf.GeneratePassword(22)
		if err != nil {
			return done, fmt.Errorf("backfill: generate password: %w", err)
		}
		if err := st.SetClientPassword(ctx, c.ID, pw); err != nil {
			return done, fmt.Errorf("backfill: set password for client %d: %w", c.ID, err)
		}
		done++
	}
	return done, nil
}
