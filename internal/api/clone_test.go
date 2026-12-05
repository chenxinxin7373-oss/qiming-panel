package api

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
)

// TestCloneInbound: a clone copies protocol / settings /
// stream_settings, takes a free port (never the source port), gets
// node name + "-副本", starts at config_version=1 / pending with no
// clients, and is audited as inbound.clone.
func TestCloneInbound(t *testing.T) {
	_, h, _ := newWriteTestServer(t)
	cookie := login(t, h, "admin", "AdminPass123")

	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds",
		fmt.Sprintf(`{"server_id":1,"protocol":"vless","port":24443,"name":"源节点","settings":{"clients":[],"decryption":"none"},"stream_settings":%s}`, realitySettings), cookie)
	expectCode(t, "create inbound", code, http.StatusCreated, body)
	created := mustDecode[struct {
		Inbound core.Inbound `json:"inbound"`
		Node    core.Node    `json:"node"`
	}](t, body)
	srcID := created.Inbound.ID

	// Grant a client to the source: the clone must NOT inherit it.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/users",
		`{"username":"carol","password":"Pass12345","role":"user"}`, cookie)
	expectCode(t, "create user", code, http.StatusCreated, body)
	carol := mustDecode[core.User](t, body)
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/clients", carol.ID),
		fmt.Sprintf(`{"inbound_id":%d}`, srcID), cookie)
	expectCode(t, "create client", code, http.StatusCreated, body)

	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/inbounds/%d/clone", srcID), "", cookie)
	expectCode(t, "clone inbound", code, http.StatusCreated, body)
	clone := mustDecode[struct {
		Inbound core.Inbound `json:"inbound"`
		Node    core.Node    `json:"node"`
	}](t, body)
	if clone.Inbound.ID == srcID {
		t.Fatalf("clone has the source id")
	}
	if clone.Inbound.Port == 24443 {
		t.Fatalf("clone port is the source port 24443")
	}
	if clone.Inbound.Protocol != "vless" {
		t.Fatalf("clone protocol=%q, want vless", clone.Inbound.Protocol)
	}
	if clone.Inbound.Settings != created.Inbound.Settings || clone.Inbound.StreamSettings != created.Inbound.StreamSettings {
		t.Fatalf("clone settings/stream differ from source")
	}
	if clone.Inbound.ConfigVersion != 1 || clone.Inbound.SyncStatus != "pending" {
		t.Fatalf("clone version=%d status=%q, want 1/pending", clone.Inbound.ConfigVersion, clone.Inbound.SyncStatus)
	}
	if clone.Node.Name != "源节点-副本" {
		t.Fatalf("clone node name=%q, want 源节点-副本", clone.Node.Name)
	}
	if clone.Node.InboundID != clone.Inbound.ID {
		t.Fatalf("clone node inbound_id=%d, want %d", clone.Node.InboundID, clone.Inbound.ID)
	}
	code, body, _ = doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/users/%d/clients", carol.ID), "", cookie)
	expectCode(t, "list carol clients", code, http.StatusOK, body)
	clients := mustDecode[[]core.Client](t, body)
	for _, c := range clients {
		if c.InboundID == clone.Inbound.ID {
			t.Fatalf("clone inherited carol's grant")
		}
	}

	// Cloning the clone works too, and the port keeps moving.
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/inbounds/%d/clone", clone.Inbound.ID), "", cookie)
	expectCode(t, "clone the clone", code, http.StatusCreated, body)
	clone2 := mustDecode[struct {
		Inbound core.Inbound `json:"inbound"`
		Node    core.Node    `json:"node"`
	}](t, body)
	if clone2.Inbound.Port == clone.Inbound.Port || clone2.Inbound.Port == 24443 {
		t.Fatalf("second clone port=%d, want a fresh free port", clone2.Inbound.Port)
	}
	if clone2.Node.Name != "源节点-副本-副本" {
		t.Fatalf("second clone node name=%q, want 源节点-副本-副本", clone2.Node.Name)
	}

	// Cloning a missing inbound is a 404.
	code, _, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds/9999/clone", "", cookie)
	if code != http.StatusNotFound {
		t.Fatalf("clone missing inbound: got %d, want 404", code)
	}

	// The audit log records inbound.clone (not inbound.create).
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/audit-logs?action=inbound.clone&limit=10", "", cookie)
	expectCode(t, "audit inbound.clone", code, http.StatusOK, body)
	page := mustDecode[struct {
		Logs []struct {
			Action string `json:"action"`
			Target string `json:"target"`
			Detail string `json:"detail"`
		} `json:"logs"`
		Total int `json:"total"`
	}](t, body)
	if page.Total != 2 {
		t.Fatalf("inbound.clone audit total=%d, want 2", page.Total)
	}
	if !strings.Contains(page.Logs[0].Detail, fmt.Sprintf("source=inbound:%d", clone.Inbound.ID)) {
		t.Fatalf("newest clone audit detail=%q, want source=inbound:%d", page.Logs[0].Detail, clone.Inbound.ID)
	}
}
