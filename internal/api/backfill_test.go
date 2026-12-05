package api

import (
	"context"
	"testing"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
)

// BackfillClientPasswords is the third leg of the ADR-009 credential
// model (create-time generation + lazy ensure + startup backfill):
// pre-007 rows with an empty password get one at Master startup.
func TestBackfillClientPasswords(t *testing.T) {
	st, _, h, admin := newSimpleTestServer(t, "fake")
	ctx := context.Background()
	uid := protoTestUser(t, h, admin)
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"server_id":1,"port":24443,"dest":"www.example.com","fingerprint":"chrome","private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","public_key":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg","short_id":"a1b2c3d4"}`, admin)
	expectCode(t, "create inbound", code, 201, body)
	created := mustDecode[struct {
		Inbound core.Inbound `json:"inbound"`
	}](t, body)

	// A pre-007 row: password empty, as migration 007 leaves it.
	legacy := &core.Client{UserID: uid, InboundID: created.Inbound.ID, UUID: "11111111-2222-3333-4444-555555555555", Password: ""}
	if err := st.CreateClient(ctx, legacy); err != nil {
		t.Fatalf("create legacy client: %v", err)
	}

	n, err := BackfillClientPasswords(ctx, st)
	if err != nil {
		t.Fatalf("backfill: %v", err)
	}
	if n != 1 {
		t.Fatalf("backfill count = %d, want 1", n)
	}
	after, err := st.GetClientByUUID(ctx, legacy.UUID)
	if err != nil {
		t.Fatalf("get client: %v", err)
	}
	if len(after.Password) != 22 {
		t.Fatalf("backfilled password length = %d, want 22", len(after.Password))
	}
	// Idempotent: a second run finds nothing to do.
	n, err = BackfillClientPasswords(ctx, st)
	if err != nil {
		t.Fatalf("second backfill: %v", err)
	}
	if n != 0 {
		t.Fatalf("second backfill count = %d, want 0", n)
	}
}
