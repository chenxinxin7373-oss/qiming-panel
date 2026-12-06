// Package warp registers a free Cloudflare WARP account and renders
// it as an Xray WireGuard outbound (v0.2 P2, ADR-018).
//
// WARP is Cloudflare's WireGuard service. Registration needs no
// Cloudflare account and no payment: a fresh device registers
// anonymously against Cloudflare's client API and receives a
// WireGuard peer config (interface addresses + peer public key +
// endpoint). Qiming implements that registration itself, in this
// package, against the public client API — no third-party WARP
// client code is used or vendored.
//
// The account is per server (one WARP account per node): the API
// layer stores it in warp_accounts and renders an outbounds row of
// kind "warp" from it, so routing rules and forwarding chains can
// target it like any other outbound (ADR-016). The private key is
// generated locally, never leaves the machine except as the public
// key in the registration request, and is never returned by any API.
//
// Live verification needs two things the sandbox does not have:
// a registration round-trip that completes (the sandbox's single
// attempt timed out after 20s) and UDP egress to
// engage.cloudflareclient.com:2408 (the sandbox only has an HTTP
// egress proxy). The client is therefore covered by mock-server
// tests here, and scripts/e2e-warp.sh drives the same code against
// a local mock WARP API. A real tunnel is verified on a real
// server, not faked here.
package warp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"
)

// DefaultBaseURL is Cloudflare's client API. Override it (NewClient)
// for tests — scripts/e2e-warp.sh points it at a local mock server.
const DefaultBaseURL = "https://api.cloudflareclient.com"

// DefaultTimeout bounds one registration attempt. Registration is a
// single POST; a hung attempt must not hang the admin request with it.
const DefaultTimeout = 30 * time.Second

// Client talks to the WARP registration API. BaseURL is the API root
// without a trailing slash; HTTPClient, when set, replaces the
// default client (tests inject one with a short timeout).
type Client struct {
	BaseURL    string
	HTTPClient *http.Client
}

// NewClient builds a client for baseURL ("" means DefaultBaseURL).
func NewClient(baseURL string) *Client {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = DefaultBaseURL
	}
	return &Client{BaseURL: strings.TrimRight(baseURL, "/")}
}

func (c *Client) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: DefaultTimeout}
}

// Keypair is one locally generated X25519 keypair, standard-base64
// encoded (44 chars with padding) — the encoding the WARP API and
// Xray's wireguard outbound both accept.
type Keypair struct {
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
}

// GenerateKeypair generates a fresh X25519 keypair. The private key
// is generated here and kept in the database; only the public key is
// ever sent to Cloudflare.
func GenerateKeypair() (Keypair, error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return Keypair{}, fmt.Errorf("warp: generate key: %w", err)
	}
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return Keypair{}, fmt.Errorf("warp: derive public key: %w", err)
	}
	return Keypair{
		PrivateKey: base64.StdEncoding.EncodeToString(priv[:]),
		PublicKey:  base64.StdEncoding.EncodeToString(pub),
	}, nil
}

// Account is one registered WARP account: the WireGuard identity
// (PrivateKey / PublicKey), the interface addresses Cloudflare
// assigned, and the peer to dial. DeviceID is the install_id sent
// at registration (the device's identity at Cloudflare). ClientID
// is the base64 account identifier whose first three decoded bytes
// are the WireGuard "reserved" field (see ReservedBytes).
// LicenseKey is "" for the free service; a WARP+ license is not
// registered by Qiming.
type Account struct {
	ID            string `json:"id"`
	AccountID     string `json:"account_id"`
	DeviceID      string `json:"device_id"`
	LicenseKey    string `json:"license_key"`
	ClientID      string `json:"client_id"`
	PrivateKey    string `json:"private_key"`
	PublicKey     string `json:"public_key"`
	IPv4          string `json:"ipv4"`
	IPv6          string `json:"ipv6"`
	PeerPublicKey string `json:"peer_public_key"`
	Endpoint      string `json:"endpoint"` // host:port, e.g. engage.cloudflareclient.com:2408
}

// ReservedBytes decodes the account's client_id and returns its
// first three bytes: the WireGuard "reserved" field WARP requires.
// A client_id shorter than three decoded bytes is a broken account.
func ReservedBytes(clientID string) ([]int, error) {
	raw, err := base64.StdEncoding.DecodeString(clientID)
	if err != nil {
		// The API emits standard base64; tolerate the unpadded form
		// rather than failing an otherwise valid account.
		raw, err = base64.RawStdEncoding.DecodeString(clientID)
		if err != nil {
			return nil, fmt.Errorf("warp: client_id is not base64: %w", err)
		}
	}
	if len(raw) < 3 {
		return nil, fmt.Errorf("warp: client_id decodes to %d bytes, need at least 3", len(raw))
	}
	return []int{int(raw[0]), int(raw[1]), int(raw[2])}, nil
}

// OutboundSettings renders the account as the settings JSON of a
// kind="warp" outbounds row: the WireGuard client shape
// xrayconf.BuildOutbound validates and renders. Addresses carry
// their prefix lengths (/32, /128) — Xray accepts both forms and
// the CIDR form is what the WARP profile uses.
func (a Account) OutboundSettings() ([]byte, error) {
	reserved, err := ReservedBytes(a.ClientID)
	if err != nil {
		return nil, err
	}
	addrs := []string{}
	if a.IPv4 != "" {
		addrs = append(addrs, a.IPv4+"/32")
	}
	if a.IPv6 != "" {
		addrs = append(addrs, a.IPv6+"/128")
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("warp: account has no interface address")
	}
	settings := map[string]any{
		"secretKey":     a.PrivateKey,
		"address":       addrs,
		"peerPublicKey": a.PeerPublicKey,
		"endpoint":      a.Endpoint,
		"reserved":      reserved,
		"mtu":           1280,
	}
	return json.Marshal(settings)
}

// registrationRequest is the POST /reg body. install_id doubles as
// the device serial number and the fcm_token prefix; the token is a
// placeholder (no Firebase sender is involved — the field is
// required by the API but its value is not used for a plain
// WireGuard registration).
type registrationRequest struct {
	Key          string `json:"key"`
	InstallID    string `json:"install_id"`
	FCMToken     string `json:"fcm_token"`
	TOS          string `json:"tos"`
	Model        string `json:"model"`
	SerialNumber string `json:"serial_number"`
	Locale       string `json:"locale"`
}

// peerEndpoint is config.peers[].endpoint. Cloudflare returns it
// in two shapes, and both are live in the wild:
//
//   - a plain string: "162.159.192.1:2408" — this is what the real
//     API returned on 2026-12-06 (the object-only parser rejected
//     it with "cannot unmarshal string", so registration 502'd);
//   - an object: {"host": "engage.cloudflareclient.com",
//     "v4": "162.159.192.1:2408", "v6": "[2606:4700:d0::…]:2408"}.
//
// UnmarshalJSON accepts both. resolve returns the host:port to
// dial: a string endpoint is used as-is (port 2408 when absent);
// an object endpoint prefers the DNS host, then the numeric v4.
type peerEndpoint struct {
	Raw  string // set when the endpoint arrived as a string
	Host string
	V4   string
	V6   string
}

func (e *peerEndpoint) UnmarshalJSON(data []byte) error {
	if len(data) > 0 && data[0] == '"' {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		e.Raw = strings.TrimSpace(s)
		return nil
	}
	var obj struct {
		Host string `json:"host"`
		V4   string `json:"v4"`
		V6   string `json:"v6"`
	}
	if err := json.Unmarshal(data, &obj); err != nil {
		return err
	}
	e.Host, e.V4, e.V6 = strings.TrimSpace(obj.Host), strings.TrimSpace(obj.V4), strings.TrimSpace(obj.V6)
	return nil
}

// resolve returns the endpoint as host:port.
func (e peerEndpoint) resolve() (string, error) {
	switch {
	case e.Raw != "":
		return ensurePort(e.Raw), nil
	case e.Host != "":
		return ensurePort(e.Host), nil
	case e.V4 != "":
		return ensurePort(e.V4), nil
	default:
		return "", fmt.Errorf("warp: registration response peer has no endpoint")
	}
}

// ensurePort adds the standard WARP port 2408 when the value
// carries none — including port 0, which the real API emits
// ("engage.cloudflareclient.com:0"): port 0 is not a port, it is
// the API's way of saying "use the default". SplitHostPort
// already accepts host:port and [ipv6]:port; a bare IP gets
// JoinHostPort (which brackets IPv6); a hostname:port
// SplitHostPort rejected is kept as-is. Note an unbracketed IPv6
// with a port appended ("…::…:2408") parses as a bare IPv6
// address, so it is treated as one — that shape is ambiguous and
// does not occur in the real API responses.
func ensurePort(s string) string {
	if host, port, err := net.SplitHostPort(s); err == nil {
		if port == "0" {
			return net.JoinHostPort(host, "2408")
		}
		return s
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		return s + ":2408" // bracketed IPv6 without a port
	}
	if ip := net.ParseIP(s); ip != nil {
		return net.JoinHostPort(s, "2408")
	}
	if i := strings.LastIndex(s, ":"); i > 0 {
		if port := s[i+1:]; port != "" {
			if _, err := strconv.Atoi(port); err == nil {
				if ip := net.ParseIP(s[:i]); ip != nil {
					if port == "0" {
						port = "2408"
					}
					return net.JoinHostPort(s[:i], port)
				}
				return s // hostname:port in an unusual shape; keep it
			}
		}
	}
	return net.JoinHostPort(s, "2408")
}

// registrationResponse is the POST /reg response. The API returns
// the account object directly; some deployments wrap it in a
// "result" envelope, which Register unwraps (see parseResponse).
//
// Two fields sit somewhere other than the first guess: the
// endpoint is a string or an object (see peerEndpoint), and
// client_id lives under config in the real response
// (config.client_id) — older responses carried it top-level, so
// both are read and config wins.
type registrationResponse struct {
	ID     string `json:"id"`
	Type   string `json:"type"`
	Name   string `json:"name"`
	Key    string `json:"key"`
	Config struct {
		ClientID string `json:"client_id"`
		Peers    []struct {
			PublicKey string       `json:"public_key"`
			Endpoint  peerEndpoint `json:"endpoint"`
		} `json:"peers"`
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
	} `json:"config"`
	ClientID string `json:"client_id"`
	Account  struct {
		ID      string `json:"id"`
		License string `json:"license"`
		Type    string `json:"type"`
	} `json:"account"`
}

// parseResponse decodes a registration response body, unwrapping a
// {"result": {...}} envelope when present.
func parseResponse(body []byte) (registrationResponse, error) {
	var resp registrationResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return resp, fmt.Errorf("warp: invalid registration response: %w", err)
	}
	if resp.ID == "" {
		var wrapped struct {
			Result registrationResponse `json:"result"`
		}
		if err := json.Unmarshal(body, &wrapped); err == nil && wrapped.Result.ID != "" {
			resp = wrapped.Result
		}
	}
	if resp.ID == "" {
		return resp, fmt.Errorf("warp: registration response has no account id")
	}
	return resp, nil
}

// Register registers a fresh device with the given public key and
// returns the account. priv is the matching private key (kept, not
// sent); pub is the standard-base64 public key. The install id is
// generated here (a random UUID) — it identifies the device to
// Cloudflare and is stored as the account's device id.
//
// The path carries a random v0aNNN version segment: the client API
// accepts any three-digit segment, and varying it is what the
// public clients do. A non-200 response is an error carrying the
// status and the first 200 bytes of the body — never a silent
// half-account.
func (c *Client) Register(ctx context.Context, kp Keypair) (Account, error) {
	if kp.PrivateKey == "" || kp.PublicKey == "" {
		return Account{}, fmt.Errorf("warp: keypair is required")
	}
	if _, err := base64.StdEncoding.DecodeString(kp.PublicKey); err != nil {
		return Account{}, fmt.Errorf("warp: public key is not base64: %w", err)
	}
	installID := newUUID()
	n, err := rand.Int(rand.Reader, big.NewInt(900))
	if err != nil {
		return Account{}, fmt.Errorf("warp: random version: %w", err)
	}
	version := 100 + int(n.Int64())
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	reqBody, err := json.Marshal(registrationRequest{
		Key:          kp.PublicKey,
		InstallID:    installID,
		FCMToken:     installID + ":APA91bTEST",
		TOS:          now,
		Model:        "PC",
		SerialNumber: installID,
		Locale:       "en-US",
	})
	if err != nil {
		return Account{}, err
	}
	url := fmt.Sprintf("%s/v0a%d/reg", c.BaseURL, version)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(reqBody))
	if err != nil {
		return Account{}, err
	}
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	req.Header.Set("User-Agent", "okhttp/3.12.1")
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return Account{}, fmt.Errorf("warp: registration request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return Account{}, fmt.Errorf("warp: read registration response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		snip := body
		if len(snip) > 200 {
			snip = snip[:200]
		}
		return Account{}, fmt.Errorf("warp: registration failed: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(snip)))
	}
	parsed, err := parseResponse(body)
	if err != nil {
		return Account{}, err
	}
	return accountFromResponse(parsed, installID, kp)
}

// accountFromResponse validates a parsed registration response and
// builds the Account. The peer endpoint is resolved by
// peerEndpoint.resolve (string form as-is, object form preferring
// the DNS host engage.cloudflareclient.com — anycast, Cloudflare
// picks the nearest point of presence — with the numeric v4
// endpoint as fallback).
func accountFromResponse(r registrationResponse, installID string, kp Keypair) (Account, error) {
	if len(r.Config.Peers) == 0 {
		return Account{}, fmt.Errorf("warp: registration response has no peers")
	}
	peer := r.Config.Peers[0]
	if peer.PublicKey == "" {
		return Account{}, fmt.Errorf("warp: registration response peer has no public key")
	}
	if _, err := base64.StdEncoding.DecodeString(peer.PublicKey); err != nil {
		return Account{}, fmt.Errorf("warp: peer public key is not base64: %w", err)
	}
	endpoint, err := peer.Endpoint.resolve()
	if err != nil {
		return Account{}, err
	}
	// client_id lives under config in the real response; older
	// responses carried it top-level — config wins, top-level is
	// the fallback.
	clientID := r.Config.ClientID
	if clientID == "" {
		clientID = r.ClientID
	}
	if _, err := ReservedBytes(clientID); err != nil {
		return Account{}, fmt.Errorf("warp: invalid client_id: %w", err)
	}
	// Interface addresses are bare IPs in the responses seen so
	// far; tolerate a CIDR suffix ("172.16.0.2/32") — the prefix
	// is re-added by OutboundSettings, so a suffixed value stored
	// verbatim would render ".../32/32".
	v4 := bareIP(strings.TrimSpace(r.Config.Interface.Addresses.V4))
	v6 := bareIP(strings.TrimSpace(r.Config.Interface.Addresses.V6))
	if v4 == "" && v6 == "" {
		return Account{}, fmt.Errorf("warp: registration response has no interface address")
	}
	if v4 != "" && net.ParseIP(v4) == nil {
		return Account{}, fmt.Errorf("warp: invalid interface address %q", v4)
	}
	if v6 != "" && net.ParseIP(v6) == nil {
		return Account{}, fmt.Errorf("warp: invalid interface address %q", v6)
	}
	return Account{
		ID:            r.ID,
		AccountID:     r.Account.ID,
		DeviceID:      installID,
		LicenseKey:    r.Account.License,
		ClientID:      clientID,
		PrivateKey:    kp.PrivateKey,
		PublicKey:     kp.PublicKey,
		IPv4:          v4,
		IPv6:          v6,
		PeerPublicKey: peer.PublicKey,
		Endpoint:      endpoint,
	}, nil
}

// bareIP strips a CIDR suffix ("172.16.0.2/32" -> "172.16.0.2");
// a value without one is returned unchanged.
func bareIP(s string) string {
	if i := strings.IndexByte(s, '/'); i >= 0 {
		return s[:i]
	}
	return s
}

// newUUID returns a random RFC 4122 version-4 UUID (no external
// dependency — the standard library has no UUID type).
func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failing is fatal for a device id; panic is
		// honest here — the caller cannot register without one.
		panic(fmt.Sprintf("warp: random install id: %v", err))
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
