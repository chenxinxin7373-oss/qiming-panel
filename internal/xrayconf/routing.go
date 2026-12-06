// Routing / outbound model (v0.2 P2, ADR-016): the server-wide
// routing spec — user routing rules, per-inbound forwarding chains
// and custom remote outbounds — and the pure functions that render
// it into Xray JSON, inject it into a per-inbound desired config,
// merge it across inbounds, and evaluate it without traffic (the
// rule tester). Nothing here touches the database or the network:
// the API layer (internal/api/routing.go) owns the rows and builds a
// RoutingSpec from them; this package owns the Xray shapes.
package xrayconf

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

// FreedomOutboundTag / BlackholeOutboundTag are the tags of the two
// built-in outbounds. The freedom outbound is always first in the
// rendered outbounds list, so it is also Xray's default: traffic
// matching no rule leaves through it (ADR-016 §3). The blackhole
// outbound is only emitted when a rule or a chain targets it.
const (
	FreedomOutboundTag   = "freedom"
	BlackholeOutboundTag = "blackhole"
)

// OutboundTagPrefix prefixes every custom outbound's Xray tag, so a
// rule's outboundTag maps back to the outbounds row (same pattern as
// InboundTagPrefix, ADR-012). The "api" tag of the stats blackhole
// (ADR-012) can never collide with it.
const OutboundTagPrefix = "qm-out-"

// OutboundTag returns the Xray tag for one custom outbound row id.
func OutboundTag(id int64) string { return fmt.Sprintf("%s%d", OutboundTagPrefix, id) }

// ParseOutboundTag recovers the outbound row id from a tag.
// ok=false for the built-in tags and anything that is not ours.
func ParseOutboundTag(tag string) (int64, bool) {
	idStr, ok := strings.CutPrefix(tag, OutboundTagPrefix)
	if !ok || idStr == "" {
		return 0, false
	}
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}

// RoutingRule is one Xray routing rule, already resolved to tags.
// Source is "rule" (a user routing rule, ID is the row id) or
// "chain" (a per-inbound forwarding chain, ID is 0 and InboundID is
// the chained inbound). The match fields are ANDed: a rule matches
// only when every field it carries matches. An empty field list
// matches nothing — a rule with no match criteria is a config error,
// never a catch-all (the API refuses to create one).
type RoutingRule struct {
	ID          int64    `json:"id,omitempty"`
	Source      string   `json:"source,omitempty"` // "rule" | "chain"
	InboundID   int64    `json:"inbound_id,omitempty"`
	Domains     []string `json:"domains,omitempty"`
	IPs         []string `json:"ips,omitempty"`
	Port        string   `json:"port,omitempty"`      // Xray port spec: "443", "80,443", "1000-2000"
	Networks    []string `json:"networks,omitempty"`  // "tcp" | "udp"
	Protocols   []string `json:"protocols,omitempty"` // sniffed names: http, tls, bittorrent
	InboundTags []string `json:"inbound_tags,omitempty"`
	// User (v0.2, ADR-024) is the per-user scope: the client emails
	// (client UUIDs) the rule matches, from the Xray routing rule
	// "user" field. Empty means "all users". A rule carrying only
	// this field matches all traffic of those users — that is the
	// per-user outbound (one rule per user per outbound, several
	// rules on the same inbound with different outbounds coexist).
	User        []string `json:"user,omitempty"`
	OutboundTag string   `json:"outbound_tag"`
}

// OutboundConfig is one custom outbound in the rendered config. Tag
// is OutboundTag(row id) for custom outbounds; Settings /
// StreamSettings are the protocol's client JSON, built by
// BuildOutbound.
type OutboundConfig struct {
	Tag            string          `json:"tag"`
	Protocol       string          `json:"protocol"`
	Settings       json.RawMessage `json:"settings,omitempty"`
	StreamSettings json.RawMessage `json:"stream_settings,omitempty"`
}

// RoutingSpec is the whole server-wide routing state: the custom
// outbounds (freedom / blackhole are built-ins, added by Render)
// and the rules in match order — chain rules first, then user rules
// in sort order (ADR-016 §2). It is identical in every per-inbound
// desired config of one server, which is what makes the merge
// (MergeConfigs) and the Agent path work without a protocol change:
// the newest command's spec is the server's spec.
type RoutingSpec struct {
	Rules     []RoutingRule    `json:"rules"`
	Outbounds []OutboundConfig `json:"outbounds"`
}

// IsEmpty reports whether the spec carries anything beyond the
// built-in freedom outbound: no custom outbounds, no rules. An
// empty spec is never injected into a per-inbound config — the
// config keeps its plain `[{"protocol":"freedom"}]` shape, so
// servers without routing behave exactly as before (ADR-016 §4).
func (s RoutingSpec) IsEmpty() bool {
	return len(s.Rules) == 0 && len(s.Outbounds) == 0
}

// Render produces the Xray `routing.rules` and `outbounds` arrays
// for one merged config: freedom first (the default outbound),
// then the custom outbounds in spec order, then blackhole when a
// rule targets it. Every rule's outboundTag must resolve — to
// freedom, to blackhole, or to a custom outbound in the spec —
// otherwise the render fails instead of emitting a config Xray
// would reject for an unknown outbound tag.
func (s RoutingSpec) Render() (rules []any, outbounds []any, err error) {
	known := map[string]bool{FreedomOutboundTag: true, BlackholeOutboundTag: true}
	for _, o := range s.Outbounds {
		known[o.Tag] = true
	}
	needsBlackhole := false
	for _, r := range s.Rules {
		if !known[r.OutboundTag] {
			return nil, nil, fmt.Errorf("xrayconf: routing rule targets unknown outbound %q", r.OutboundTag)
		}
		if r.OutboundTag == BlackholeOutboundTag {
			needsBlackhole = true
		}
	}
	rules = make([]any, 0, len(s.Rules))
	for _, r := range s.Rules {
		rules = append(rules, renderRule(r))
	}
	outbounds = []any{map[string]any{"protocol": "freedom", "tag": FreedomOutboundTag}}
	for _, o := range s.Outbounds {
		obj := map[string]any{"protocol": o.Protocol, "tag": o.Tag}
		if len(o.Settings) > 0 {
			var settings any
			if err := json.Unmarshal(o.Settings, &settings); err != nil {
				return nil, nil, fmt.Errorf("xrayconf: outbound %q settings: %w", o.Tag, err)
			}
			obj["settings"] = settings
		}
		if len(o.StreamSettings) > 0 {
			var stream any
			if err := json.Unmarshal(o.StreamSettings, &stream); err != nil {
				return nil, nil, fmt.Errorf("xrayconf: outbound %q streamSettings: %w", o.Tag, err)
			}
			obj["streamSettings"] = stream
		}
		outbounds = append(outbounds, obj)
	}
	if needsBlackhole {
		outbounds = append(outbounds, map[string]any{"protocol": "blackhole", "tag": BlackholeOutboundTag})
	}
	return rules, outbounds, nil
}

// renderRule converts one RoutingRule to Xray's routing-rule JSON.
// Only the fields the rule carries are emitted.
func renderRule(r RoutingRule) map[string]any {
	rule := map[string]any{"type": "field", "outboundTag": r.OutboundTag}
	if len(r.Domains) > 0 {
		rule["domain"] = r.Domains
	}
	if len(r.IPs) > 0 {
		rule["ip"] = r.IPs
	}
	if r.Port != "" {
		rule["port"] = r.Port
	}
	if len(r.Networks) > 0 {
		rule["network"] = strings.Join(r.Networks, ",")
	}
	if len(r.Protocols) > 0 {
		rule["protocol"] = r.Protocols
	}
	if len(r.InboundTags) > 0 {
		rule["inboundTag"] = r.InboundTags
	}
	if len(r.User) > 0 {
		rule["user"] = r.User
	}
	return rule
}

// InjectRouting sets the routing.rules and outbounds sections of a
// per-inbound desired config from spec. It is a no-op for an empty
// spec (see RoutingSpec.IsEmpty). The caller owns the spec: it must
// be the server's full spec, identical for every inbound on the
// server, so MergeConfigs can verify the merge inputs agree.
func InjectRouting(cfg []byte, spec RoutingSpec) ([]byte, error) {
	if spec.IsEmpty() {
		return cfg, nil
	}
	rules, outbounds, err := spec.Render()
	if err != nil {
		return nil, err
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(cfg, &obj); err != nil {
		return nil, fmt.Errorf("xrayconf: inject routing: %w", err)
	}
	rulesRaw, err := json.Marshal(map[string]any{"rules": rules})
	if err != nil {
		return nil, err
	}
	var routing struct {
		Rules json.RawMessage `json:"rules"`
	}
	if err := json.Unmarshal(rulesRaw, &routing); err != nil {
		return nil, err
	}
	outRaw, err := json.Marshal(outbounds)
	if err != nil {
		return nil, err
	}
	obj["routing"] = json.RawMessage(fmt.Sprintf(`{"rules":%s}`, string(routing.Rules)))
	obj["outbounds"] = outRaw
	return json.MarshalIndent(obj, "", "  ")
}

// ExtractRoutingSections returns the routing and outbounds sections
// of a config as raw JSON (nil when the section is absent). The
// Agent uses it to stamp the newest command's server-wide routing
// onto its stored per-inbound entries before merging (ADR-016 §5):
// routing is server state, so the newest command's spec wins.
func ExtractRoutingSections(cfg []byte) (routing, outbounds json.RawMessage, err error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(cfg, &obj); err != nil {
		return nil, nil, fmt.Errorf("xrayconf: %w", err)
	}
	return obj["routing"], obj["outbounds"], nil
}

// WithRoutingSections replaces a config's routing and outbounds
// sections with the given raw sections (nil deletes the section).
// It is the inverse of ExtractRoutingSections.
func WithRoutingSections(cfg, routing, outbounds []byte) ([]byte, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(cfg, &obj); err != nil {
		return nil, fmt.Errorf("xrayconf: %w", err)
	}
	if routing == nil {
		delete(obj, "routing")
	} else {
		obj["routing"] = routing
	}
	if outbounds == nil {
		delete(obj, "outbounds")
	} else {
		obj["outbounds"] = outbounds
	}
	return json.MarshalIndent(obj, "", "  ")
}

// canonicalJSON compacts raw JSON so two sections built from the
// same spec compare equal regardless of formatting.
func canonicalJSON(raw json.RawMessage) ([]byte, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// MergeRoutingSections merges the routing / outbounds sections of
// several per-inbound configs (the MergeConfigs inputs). Every
// config carries the same server-wide spec, so the sections must
// agree: the first non-empty section is the reference and any other
// non-empty section that differs fails the whole merge (ADR-008 §4,
// fail loud — a stale Agent entry must never silently mix old and
// new rules). A missing routing section counts as empty; a missing
// outbounds section counts as the plain freedom outbound. It
// returns the merged sections, or nil routing / the plain freedom
// outbound when no config carries routing.
func MergeRoutingSections(configs [][]byte) (routing, outbounds json.RawMessage, err error) {
	var refRouting, refOutbounds []byte
	for _, raw := range configs {
		r, o, err := ExtractRoutingSections(raw)
		if err != nil {
			return nil, nil, err
		}
		rc, err := canonicalJSON(r)
		if err != nil {
			return nil, nil, fmt.Errorf("xrayconf: merge: unparsable routing section: %w", err)
		}
		oc, err := canonicalJSON(o)
		if err != nil {
			return nil, nil, fmt.Errorf("xrayconf: merge: unparsable outbounds section: %w", err)
		}
		if len(rc) == 0 {
			rc = nil
		}
		if len(oc) == 0 {
			// A config without outbounds is the pre-routing shape:
			// the plain freedom outbound.
			oc, _ = canonicalJSON(json.RawMessage(`[{"protocol":"freedom"}]`))
		}
		if refRouting == nil && refOutbounds == nil {
			refRouting, refOutbounds = rc, oc
			continue
		}
		if !bytes.Equal(rc, refRouting) || !bytes.Equal(oc, refOutbounds) {
			return nil, nil, fmt.Errorf("xrayconf: merge: routing/outbound sections disagree across inbound configs (stale routing state — re-push all inbounds of the server)")
		}
	}
	if refRouting == nil && refOutbounds == nil {
		return nil, json.RawMessage(`[{"protocol":"freedom"}]`), nil
	}
	if refRouting == nil {
		return nil, refOutbounds, nil
	}
	return refRouting, refOutbounds, nil
}

// --- custom outbound builders ---

// outboundRemote is the shared remote-endpoint half of every custom
// outbound's stored settings: the far server to dial.
type outboundRemote struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
}

// parseOutboundRemote validates the address / port pair every custom
// outbound needs. The address is a hostname or an IP — it is
// checked for emptiness and whitespace only; DNS resolution happens
// at dial time, and Xray reports an unresolvable address loudly.
func parseOutboundRemote(settings json.RawMessage) (outboundRemote, error) {
	var r outboundRemote
	if err := json.Unmarshal(settings, &r); err != nil {
		return r, fmt.Errorf("xrayconf: outbound settings: %w", err)
	}
	if strings.TrimSpace(r.Address) == "" || strings.ContainsAny(r.Address, " \t\n") {
		return r, fmt.Errorf("xrayconf: outbound address is required")
	}
	if r.Port <= 0 || r.Port > 65535 {
		return r, fmt.Errorf("xrayconf: invalid outbound port %d", r.Port)
	}
	return r, nil
}

// outboundSecurity is the security half of a VLESS / Trojan /
// VMess outbound's stored settings (client side). Only the fields
// for the chosen security apply: REALITY needs ServerName (the SNI)
// + PublicKey + ShortID (+ Fingerprint, default chrome); TLS needs
// ServerName (+ AllowInsecure). There is no private key and no
// certificate file here — the far server owns both.
type outboundSecurity struct {
	Security      string `json:"security"`
	ServerName    string `json:"serverName"`
	PublicKey     string `json:"publicKey"`
	ShortID       string `json:"shortId"`
	Fingerprint   string `json:"fingerprint"`
	AllowInsecure bool   `json:"allowInsecure"`
}

// realityStreamSettings renders the client-side realitySettings
// from the security fields. The public key and short id are the far
// server's — this outbound dials a REALITY server, it does not
// terminate REALITY itself, so there is no private key here (and no
// dest: the dest belongs to the far server's inbound).
func realityStreamSettings(sec outboundSecurity) (map[string]any, error) {
	if sec.PublicKey == "" {
		return nil, fmt.Errorf("xrayconf: reality publicKey is required")
	}
	if sec.ShortID == "" {
		return nil, fmt.Errorf("xrayconf: reality shortId is required")
	}
	fingerprint := sec.Fingerprint
	if fingerprint == "" {
		fingerprint = "chrome"
	}
	// Client-side realitySettings takes ONLY "serverName" (singular):
	// Xray 26.11.9 rejects a non-empty "serverNames" list here
	// ("please use serverName instead") — that list form belongs to
	// the INBOUND realitySettings (transports.go), not the outbound.
	// The same holds for "shortIds" ("please use shortId instead").
	// A VLESS / Trojan REALITY outbound carrying either list failed
	// `xray -test` and took the whole server apply down with it;
	// this was latent until a rule actually pointed at such an
	// outbound (ADR-024).
	return map[string]any{
		"network":  "tcp",
		"security": "reality",
		"realitySettings": map[string]any{
			"serverName":  sec.ServerName,
			"publicKey":   sec.PublicKey,
			"shortId":     sec.ShortID,
			"fingerprint": fingerprint,
		},
	}, nil
}

// tlsClientStreamSettings renders the client-side tlsSettings.
func tlsClientStreamSettings(network string, sec outboundSecurity) map[string]any {
	tls := map[string]any{}
	if sec.ServerName != "" {
		tls["serverName"] = sec.ServerName
	}
	if sec.AllowInsecure {
		tls["allowInsecure"] = true
	}
	return map[string]any{
		"network":     network,
		"security":    "tls",
		"tlsSettings": tls,
	}
}

// BuildOutbound builds one custom outbound's Xray JSON from the
// stored settings. Kind is vless, trojan, shadowsocks, vmess or
// warp (the kinds the outbounds table admits); tag is
// OutboundTag(row id), set by the caller. The settings shapes:
//
//   - vless: {address, port, uuid, flow?, security: "reality"|
//     "tls"|"none", serverName?, publicKey?, shortId?, fingerprint?,
//     allowInsecure?} — REALITY reuses the inbound model (public
//     key + short id of the far server); flow defaults to
//     xtls-rprx-vision for REALITY, empty otherwise.
//   - trojan: {address, port, password, security: "reality"|"tls",
//     serverName?, publicKey?, shortId?, fingerprint?,
//     allowInsecure?}
//   - shadowsocks: {address, port, method, password} — a single
//     server key (for SS2022 a fixed-length base64 key, validated
//     by SS2022KeyLen); no stream settings, plain TCP.
//   - vmess: {address, port, uuid, alterId?, cipher?, network:
//     "tcp"|"ws", wsPath?, wsHost?, security: "tls"|"none",
//     serverName?, allowInsecure?} — alterId defaults to 0 (AEAD),
//     cipher to aes-128-gcm.
//   - warp: {secretKey, address: ["172.16.0.2/32", "2606:.../128"],
//     peerPublicKey, endpoint: "engage.cloudflareclient.com:2408",
//     reserved?: [35, 74, 190], mtu?: 1280} — rendered by the warp
//     package from a registered account (ADR-018); the admin never
//     hand-writes it. Renders protocol "wireguard".
//
// A bad setting fails here — at write time in the API and again at
// desired-config build — never as a half-applied live config.
func BuildOutbound(tag, kind string, settings json.RawMessage) (OutboundConfig, error) {
	// WARP is handled before the shared remote parse: a warp
	// outbound has no "address"/"port" fields — its endpoint is
	// the peer address, validated by buildWarpOutbound.
	if kind == "warp" {
		return buildWarpOutbound(tag, settings)
	}
	remote, err := parseOutboundRemote(settings)
	if err != nil {
		return OutboundConfig{}, err
	}
	switch kind {
	case "vless":
		var s struct {
			UUID string `json:"uuid"`
			Flow string `json:"flow"`
			outboundSecurity
		}
		if err := json.Unmarshal(settings, &s); err != nil {
			return OutboundConfig{}, fmt.Errorf("xrayconf: vless outbound settings: %w", err)
		}
		if len(s.UUID) != 36 {
			return OutboundConfig{}, fmt.Errorf("xrayconf: vless outbound uuid must be 36 chars")
		}
		security := s.outboundSecurity.Security
		if security == "" {
			security = "none"
		}
		user := map[string]any{"id": s.UUID, "encryption": "none"}
		flow := s.Flow
		if flow == "" && security == "reality" {
			flow = "xtls-rprx-vision"
		}
		if flow != "" {
			if flow != "xtls-rprx-vision" {
				return OutboundConfig{}, fmt.Errorf("xrayconf: unsupported vless outbound flow %q (only xtls-rprx-vision)", flow)
			}
			user["flow"] = flow
		}
		var stream map[string]any
		switch security {
		case "none":
			stream = map[string]any{"network": "tcp", "security": "none"}
		case "reality":
			stream, err = realityStreamSettings(s.outboundSecurity)
			if err != nil {
				return OutboundConfig{}, err
			}
		case "tls":
			stream = tlsClientStreamSettings("tcp", s.outboundSecurity)
		default:
			return OutboundConfig{}, fmt.Errorf("xrayconf: unsupported vless outbound security %q (only reality, tls, none)", security)
		}
		settingsJSON, err := marshalOutboundSettings(map[string]any{
			"vnext": []any{map[string]any{
				"address": remote.Address, "port": remote.Port,
				"users": []any{user},
			}},
		})
		if err != nil {
			return OutboundConfig{}, err
		}
		streamJSON, err := marshalOutboundSettings(stream)
		if err != nil {
			return OutboundConfig{}, err
		}
		return OutboundConfig{Tag: tag, Protocol: "vless", Settings: settingsJSON, StreamSettings: streamJSON}, nil
	case "trojan":
		var s struct {
			Password string `json:"password"`
			outboundSecurity
		}
		if err := json.Unmarshal(settings, &s); err != nil {
			return OutboundConfig{}, fmt.Errorf("xrayconf: trojan outbound settings: %w", err)
		}
		if s.Password == "" {
			return OutboundConfig{}, fmt.Errorf("xrayconf: trojan outbound password is required")
		}
		security := s.outboundSecurity.Security
		if security == "" {
			security = "tls"
		}
		var stream map[string]any
		switch security {
		case "reality":
			stream, err = realityStreamSettings(s.outboundSecurity)
			if err != nil {
				return OutboundConfig{}, err
			}
		case "tls":
			stream = tlsClientStreamSettings("tcp", s.outboundSecurity)
		default:
			return OutboundConfig{}, fmt.Errorf("xrayconf: unsupported trojan outbound security %q (only reality, tls)", security)
		}
		settingsJSON, err := marshalOutboundSettings(map[string]any{
			"servers": []any{map[string]any{
				"address": remote.Address, "port": remote.Port, "password": s.Password,
			}},
		})
		if err != nil {
			return OutboundConfig{}, err
		}
		streamJSON, err := marshalOutboundSettings(stream)
		if err != nil {
			return OutboundConfig{}, err
		}
		return OutboundConfig{Tag: tag, Protocol: "trojan", Settings: settingsJSON, StreamSettings: streamJSON}, nil
	case "shadowsocks":
		var s struct {
			Method   string `json:"method"`
			Password string `json:"password"`
		}
		if err := json.Unmarshal(settings, &s); err != nil {
			return OutboundConfig{}, fmt.Errorf("xrayconf: shadowsocks outbound settings: %w", err)
		}
		if err := ValidateSSMethod(s.Method); err != nil {
			return OutboundConfig{}, err
		}
		if s.Password == "" {
			return OutboundConfig{}, fmt.Errorf("xrayconf: shadowsocks outbound password is required")
		}
		if IsSS2022Method(s.Method) {
			if err := SS2022KeyLen(s.Method, s.Password); err != nil {
				return OutboundConfig{}, err
			}
		}
		settingsJSON, err := marshalOutboundSettings(map[string]any{
			"servers": []any{map[string]any{
				"address": remote.Address, "port": remote.Port,
				"method": s.Method, "password": s.Password,
			}},
		})
		if err != nil {
			return OutboundConfig{}, err
		}
		return OutboundConfig{Tag: tag, Protocol: "shadowsocks", Settings: settingsJSON}, nil
	case "vmess":
		var s struct {
			UUID    string `json:"uuid"`
			AlterID int    `json:"alterId"`
			Cipher  string `json:"cipher"`
			Network string `json:"network"`
			WSPath  string `json:"wsPath"`
			WSHost  string `json:"wsHost"`
			outboundSecurity
		}
		if err := json.Unmarshal(settings, &s); err != nil {
			return OutboundConfig{}, fmt.Errorf("xrayconf: vmess outbound settings: %w", err)
		}
		if len(s.UUID) != 36 {
			return OutboundConfig{}, fmt.Errorf("xrayconf: vmess outbound uuid must be 36 chars")
		}
		cipher := s.Cipher
		if cipher == "" {
			cipher = DefaultVMessCipher
		}
		if err := ValidateVMessCipher(cipher); err != nil {
			return OutboundConfig{}, err
		}
		network := s.Network
		if network == "" {
			network = "tcp"
		}
		if network != "tcp" && network != "ws" {
			return OutboundConfig{}, fmt.Errorf("xrayconf: unsupported vmess outbound network %q (only tcp and ws)", network)
		}
		security := s.outboundSecurity.Security
		if security == "" {
			security = "none"
		}
		var stream map[string]any
		switch security {
		case "none":
			stream = map[string]any{"network": network, "security": "none"}
		case "tls":
			stream = tlsClientStreamSettings(network, s.outboundSecurity)
		default:
			return OutboundConfig{}, fmt.Errorf("xrayconf: unsupported vmess outbound security %q (only tls, none)", security)
		}
		if network == "ws" {
			path := s.WSPath
			if path == "" {
				path = "/"
			}
			wsSettings := map[string]any{"path": path}
			if s.WSHost != "" {
				wsSettings["headers"] = map[string]any{"Host": s.WSHost}
			}
			stream["wsSettings"] = wsSettings
		}
		settingsJSON, err := marshalOutboundSettings(map[string]any{
			"vnext": []any{map[string]any{
				"address": remote.Address, "port": remote.Port,
				"users": []any{map[string]any{
					"id": s.UUID, "alterId": s.AlterID, "security": cipher,
				}},
			}},
		})
		if err != nil {
			return OutboundConfig{}, err
		}
		streamJSON, err := marshalOutboundSettings(stream)
		if err != nil {
			return OutboundConfig{}, err
		}
		return OutboundConfig{Tag: tag, Protocol: "vmess", Settings: settingsJSON, StreamSettings: streamJSON}, nil
	default:
		return OutboundConfig{}, fmt.Errorf("xrayconf: unsupported outbound kind %q (only vless, trojan, shadowsocks, vmess, warp)", kind)
	}
}

// buildWarpOutbound builds a WARP (WireGuard) outbound from the
// settings the warp package renders from a registered account
// (v0.2 P2, ADR-018). Settings shape:
//
//	{secretKey, address: ["172.16.0.2/32", "2606:.../128"],
//	 peerPublicKey, endpoint: "engage.cloudflareclient.com:2408",
//	 reserved: [35, 74, 190], mtu?: 1280}
//
// The rendered shape is the Xray wireguard outbound, verified
// against xray-core 26.11.9 with `xray -test`: standard-base64
// keys, CIDR interface addresses, one peer with allowedIPs
// 0.0.0.0/0 + ::/0 (all routed traffic leaves through the tunnel),
// keepAlive 25 (NAT keep-alive), MTU 1280 (the WARP profile
// value), reserved from the account's client_id, domainStrategy
// ForceIP (resolve the peer host to an IP at dial time). No
// "workers" field: Xray removed it in 26.6.22. No stream settings:
// a wireguard outbound has no transport layer beyond the tunnel.
func buildWarpOutbound(tag string, settings json.RawMessage) (OutboundConfig, error) {
	var s struct {
		SecretKey     string   `json:"secretKey"`
		Address       []string `json:"address"`
		PeerPublicKey string   `json:"peerPublicKey"`
		Endpoint      string   `json:"endpoint"`
		Reserved      []int    `json:"reserved"`
		MTU           int      `json:"mtu"`
	}
	if err := json.Unmarshal(settings, &s); err != nil {
		return OutboundConfig{}, fmt.Errorf("xrayconf: warp outbound settings: %w", err)
	}
	if err := validateWGKey(s.SecretKey, "secretKey"); err != nil {
		return OutboundConfig{}, err
	}
	if err := validateWGKey(s.PeerPublicKey, "peerPublicKey"); err != nil {
		return OutboundConfig{}, err
	}
	if len(s.Address) == 0 {
		return OutboundConfig{}, fmt.Errorf("xrayconf: warp outbound needs at least one interface address")
	}
	for _, a := range s.Address {
		if ip, _, err := net.ParseCIDR(a); err != nil {
			if net.ParseIP(a) == nil {
				return OutboundConfig{}, fmt.Errorf("xrayconf: invalid warp interface address %q", a)
			}
			_ = ip
		}
	}
	if strings.TrimSpace(s.Endpoint) == "" {
		return OutboundConfig{}, fmt.Errorf("xrayconf: warp outbound endpoint is required")
	}
	host, portStr, err := net.SplitHostPort(s.Endpoint)
	if err != nil || strings.TrimSpace(host) == "" {
		return OutboundConfig{}, fmt.Errorf("xrayconf: invalid warp endpoint %q (want host:port)", s.Endpoint)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return OutboundConfig{}, fmt.Errorf("xrayconf: invalid warp endpoint port %q", s.Endpoint)
	}
	if len(s.Reserved) != 0 && len(s.Reserved) != 3 {
		return OutboundConfig{}, fmt.Errorf("xrayconf: warp reserved must be empty or exactly 3 bytes, got %d", len(s.Reserved))
	}
	for _, b := range s.Reserved {
		if b < 0 || b > 255 {
			return OutboundConfig{}, fmt.Errorf("xrayconf: warp reserved byte %d out of range 0-255", b)
		}
	}
	mtu := s.MTU
	if mtu == 0 {
		mtu = 1280
	}
	if mtu < 576 || mtu > 1500 {
		return OutboundConfig{}, fmt.Errorf("xrayconf: warp mtu %d out of range 576-1500", mtu)
	}
	rendered := map[string]any{
		"secretKey":      s.SecretKey,
		"address":        s.Address,
		"mtu":            mtu,
		"domainStrategy": "ForceIP",
		"peers": []any{map[string]any{
			"publicKey":  s.PeerPublicKey,
			"endpoint":   s.Endpoint,
			"allowedIPs": []string{"0.0.0.0/0", "::/0"},
			"keepAlive":  25,
		}},
	}
	if len(s.Reserved) == 3 {
		rendered["reserved"] = s.Reserved
	}
	settingsJSON, err := marshalOutboundSettings(rendered)
	if err != nil {
		return OutboundConfig{}, err
	}
	return OutboundConfig{Tag: tag, Protocol: "wireguard", Settings: settingsJSON}, nil
}

// validateWGKey checks a WireGuard key: standard-base64 encoding of
// exactly 32 bytes (the form `xray wg` and the WARP API emit).
func validateWGKey(key, field string) error {
	if key == "" {
		return fmt.Errorf("xrayconf: warp outbound %s is required", field)
	}
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(raw) != 32 {
		return fmt.Errorf("xrayconf: warp outbound %s must be base64 of 32 bytes", field)
	}
	return nil
}

func marshalOutboundSettings(v any) (json.RawMessage, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return raw, nil
}

// --- rule-match validation (stored-form checks, API write path) ---

// SniffedProtocols is the set of protocol names Xray's routing
// "protocol" field can match (the sniffed protocols Xray documents).
// Anything else would fail the whole server apply at `xray -test`,
// so it is refused at write time instead.
var SniffedProtocols = map[string]bool{
	"http": true, "tls": true, "bittorrent": true,
}

// ValidatePortSpec checks an Xray port spec: comma-separated items,
// each a single port ("443") or a range ("1000-2000"), ports 1-65535.
func ValidatePortSpec(spec string) error {
	if strings.TrimSpace(spec) == "" {
		return fmt.Errorf("xrayconf: port spec is empty")
	}
	for _, item := range strings.Split(spec, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			return fmt.Errorf("xrayconf: invalid port spec %q", spec)
		}
		if lo, hi, ok := strings.Cut(item, "-"); ok {
			loN, err1 := strconv.Atoi(strings.TrimSpace(lo))
			hiN, err2 := strconv.Atoi(strings.TrimSpace(hi))
			if err1 != nil || err2 != nil || loN < 1 || hiN > 65535 || loN > hiN {
				return fmt.Errorf("xrayconf: invalid port range %q", item)
			}
			continue
		}
		n, err := strconv.Atoi(item)
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("xrayconf: invalid port %q", item)
		}
	}
	return nil
}

// ValidateRuleMatch checks the stored match value of one rule kind
// before it is saved. Domain patterns are comma-separated; each is a
// plain domain (exact), "domain:" (suffix), "keyword:" (substring)
// or "regexp:" (Go regexp — Xray uses RE2, and Go's regexp is RE2,
// so a pattern that compiles here compiles there). "geosite:" /
// "geoip:" are refused: no geo data files ship with Qiming, and a
// rule referencing them would fail the whole server apply. IP
// patterns are comma-separated IPs or CIDRs. Port is ValidatePortSpec.
// Protocol names must be in SniffedProtocols. Inbound rules carry
// no match_text — the inbound id is the match.
func ValidateRuleMatch(kind, matchText string) error {
	switch kind {
	case "domain":
		if strings.TrimSpace(matchText) == "" {
			return fmt.Errorf("xrayconf: domain rule needs at least one domain")
		}
		for _, item := range strings.Split(matchText, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				return fmt.Errorf("xrayconf: empty domain in %q", matchText)
			}
			lower := strings.ToLower(item)
			if strings.HasPrefix(lower, "geosite:") || strings.HasPrefix(lower, "geoip:") {
				return fmt.Errorf("xrayconf: %q needs geo data files, which Qiming does not ship", item)
			}
			if strings.HasPrefix(lower, "regexp:") {
				if _, err := regexp.Compile(strings.TrimPrefix(item, "regexp:")); err != nil {
					return fmt.Errorf("xrayconf: invalid domain regexp %q: %w", item, err)
				}
				continue
			}
			pat := item
			pat = strings.TrimPrefix(strings.ToLower(pat), "domain:")
			pat = strings.TrimPrefix(strings.ToLower(pat), "keyword:")
			if pat == "" || strings.ContainsAny(pat, " \t/") {
				return fmt.Errorf("xrayconf: invalid domain pattern %q", item)
			}
		}
		return nil
	case "ip":
		if strings.TrimSpace(matchText) == "" {
			return fmt.Errorf("xrayconf: ip rule needs at least one ip or cidr")
		}
		for _, item := range strings.Split(matchText, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				return fmt.Errorf("xrayconf: empty ip in %q", matchText)
			}
			if strings.HasPrefix(strings.ToLower(item), "geoip:") {
				return fmt.Errorf("xrayconf: %q needs geo data files, which Qiming does not ship", item)
			}
			if strings.Contains(item, "/") {
				if _, _, err := net.ParseCIDR(item); err != nil {
					return fmt.Errorf("xrayconf: invalid cidr %q", item)
				}
			} else if net.ParseIP(item) == nil {
				return fmt.Errorf("xrayconf: invalid ip %q", item)
			}
		}
		return nil
	case "port":
		return ValidatePortSpec(matchText)
	case "protocol":
		if strings.TrimSpace(matchText) == "" {
			return fmt.Errorf("xrayconf: protocol rule needs at least one protocol")
		}
		for _, item := range strings.Split(matchText, ",") {
			item = strings.ToLower(strings.TrimSpace(item))
			if !SniffedProtocols[item] {
				return fmt.Errorf("xrayconf: unsupported protocol %q (only http, tls, bittorrent)", item)
			}
		}
		return nil
	case "inbound":
		return nil
	default:
		return fmt.Errorf("xrayconf: unsupported routing rule kind %q (only domain, ip, port, protocol, inbound)", kind)
	}
}

// ValidateRuleNetworks checks the networks filter: "" (any) or a
// comma-separated subset of tcp/udp, no duplicates.
func ValidateRuleNetworks(networks string) error {
	if strings.TrimSpace(networks) == "" {
		return nil
	}
	seen := map[string]bool{}
	for _, n := range strings.Split(networks, ",") {
		n = strings.ToLower(strings.TrimSpace(n))
		if n != "tcp" && n != "udp" {
			return fmt.Errorf("xrayconf: unsupported network %q (only tcp, udp)", n)
		}
		if seen[n] {
			return fmt.Errorf("xrayconf: duplicate network %q", n)
		}
		seen[n] = true
	}
	return nil
}

// --- pure rule matching (the rule tester) ---

// MatchRequest is one test input for MatchRoute: what the traffic
// looks like. Empty fields mean "not given" — a rule needing that
// field cannot match it (except Networks: an empty network matches
// any rule's network filter, since there is nothing to disprove).
// UserEmails (v0.2, ADR-024) is the traffic's authenticated
// identity: the client emails (client UUIDs) of the user the test
// is run for, resolved by the API from user_id. A rule carrying a
// User list needs a non-empty intersection with it.
type MatchRequest struct {
	Domain     string
	IP         string
	Port       int
	Network    string // "tcp" | "udp" | ""
	Protocol   string
	InboundID  int64
	UserEmails []string
}

// MatchResult is what MatchRoute returns: the outbound the traffic
// would leave through, and which rule sent it there. Source is
// "chain" (a forwarding chain won), "rule" (a user rule won) or
// "default" (nothing matched — the freedom outbound). RuleID is
// the user rule's row id (0 for chain / default); InboundID is the
// chained inbound for a chain match.
type MatchResult struct {
	OutboundTag string `json:"outbound_tag"`
	Matched     bool   `json:"matched"`
	Source      string `json:"source"` // "chain" | "rule" | "default"
	RuleID      int64  `json:"rule_id,omitempty"`
	InboundID   int64  `json:"inbound_id,omitempty"`
}

// MatchRoute evaluates req against spec in live-config order: chain
// rules first, then user rules, first match wins (Xray routing is
// first-match). No traffic is sent — this is pure arithmetic over
// the stored rules, so the tester can never leak or misroute real
// traffic. A request with no matchable field at all matches
// nothing: the tester refuses to guess.
func MatchRoute(spec RoutingSpec, req MatchRequest) MatchResult {
	for _, r := range spec.Rules {
		if matchRule(r, req) {
			res := MatchResult{OutboundTag: r.OutboundTag, Matched: true, Source: "rule", RuleID: r.ID}
			if r.Source == "chain" {
				res.Source = "chain"
				res.RuleID = 0
				res.InboundID = r.InboundID
			}
			return res
		}
	}
	return MatchResult{OutboundTag: FreedomOutboundTag, Matched: false, Source: "default"}
}

// matchRule reports whether every field the rule carries matches
// the request (AND). A rule carrying no match field at all matches
// nothing — it is a stored error the API refuses to create, and the
// matcher must not turn it into a catch-all.
func matchRule(r RoutingRule, req MatchRequest) bool {
	matchedAny := false
	if len(r.Domains) > 0 {
		if req.Domain == "" || !matchDomain(r.Domains, req.Domain) {
			return false
		}
		matchedAny = true
	}
	if len(r.IPs) > 0 {
		if req.IP == "" || !matchIP(r.IPs, req.IP) {
			return false
		}
		matchedAny = true
	}
	if r.Port != "" {
		if req.Port <= 0 || !matchPort(r.Port, req.Port) {
			return false
		}
		matchedAny = true
	}
	if len(r.Protocols) > 0 {
		if req.Protocol == "" || !matchProtocol(r.Protocols, req.Protocol) {
			return false
		}
		matchedAny = true
	}
	if len(r.InboundTags) > 0 {
		if req.InboundID <= 0 {
			return false
		}
		want := InboundTag(req.InboundID)
		found := false
		for _, t := range r.InboundTags {
			if t == want {
				found = true
				break
			}
		}
		if !found {
			return false
		}
		matchedAny = true
	}
	if len(r.User) > 0 {
		// Per-user scope (ADR-024): the request must carry at
		// least one of the rule's emails. A test that names no
		// user cannot prove the rule, so it does not match —
		// the rule never silently widens to all users.
		if len(req.UserEmails) == 0 {
			return false
		}
		found := false
		for _, want := range r.User {
			for _, have := range req.UserEmails {
				if want == have {
					found = true
					break
				}
			}
			if found {
				break
			}
		}
		if !found {
			return false
		}
		matchedAny = true
	}
	if len(r.Networks) > 0 {
		if req.Network != "" && !matchNetwork(r.Networks, req.Network) {
			return false
		}
		// An empty request network cannot disprove the filter, so
		// it does not count as a match field on its own — but it
		// also does not block the rule.
	}
	return matchedAny
}

// matchDomain implements Xray's domain matching: "domain:" matches
// the domain and its subdomains, "keyword:" is a substring,
// "regexp:" is a RE2 regexp, a plain entry matches exactly.
// Matching is case-insensitive (DNS names are).
func matchDomain(patterns []string, domain string) bool {
	domain = strings.ToLower(domain)
	for _, p := range patterns {
		p = strings.ToLower(strings.TrimSpace(p))
		switch {
		case strings.HasPrefix(p, "regexp:"):
			re, err := regexp.Compile(strings.TrimPrefix(p, "regexp:"))
			if err == nil && re.MatchString(domain) {
				return true
			}
		case strings.HasPrefix(p, "keyword:"):
			if kw := strings.TrimPrefix(p, "keyword:"); kw != "" && strings.Contains(domain, kw) {
				return true
			}
		case strings.HasPrefix(p, "domain:"):
			suffix := strings.TrimPrefix(p, "domain:")
			if domain == suffix || strings.HasSuffix(domain, "."+suffix) {
				return true
			}
		default:
			if domain == p {
				return true
			}
		}
	}
	return false
}

// matchIP matches an IP against plain IPs and CIDRs.
func matchIP(patterns []string, ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, p := range patterns {
		p = strings.TrimSpace(p)
		if strings.Contains(p, "/") {
			_, cidr, err := net.ParseCIDR(p)
			if err == nil && cidr.Contains(parsed) {
				return true
			}
			continue
		}
		if other := net.ParseIP(p); other != nil && other.Equal(parsed) {
			return true
		}
	}
	return false
}

// matchPort matches a port against an Xray port spec.
func matchPort(spec string, port int) bool {
	for _, item := range strings.Split(spec, ",") {
		item = strings.TrimSpace(item)
		if lo, hi, ok := strings.Cut(item, "-"); ok {
			loN, err1 := strconv.Atoi(strings.TrimSpace(lo))
			hiN, err2 := strconv.Atoi(strings.TrimSpace(hi))
			if err1 == nil && err2 == nil && port >= loN && port <= hiN {
				return true
			}
			continue
		}
		if n, err := strconv.Atoi(item); err == nil && n == port {
			return true
		}
	}
	return false
}

func matchProtocol(protocols []string, protocol string) bool {
	protocol = strings.ToLower(protocol)
	for _, p := range protocols {
		if strings.ToLower(p) == protocol {
			return true
		}
	}
	return false
}

func matchNetwork(networks []string, network string) bool {
	network = strings.ToLower(network)
	for _, n := range networks {
		if strings.ToLower(n) == network {
			return true
		}
	}
	return false
}
