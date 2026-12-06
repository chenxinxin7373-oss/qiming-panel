package sub

// RenderShadowrocket renders nodes as a Shadowrocket subscription:
// a base64-encoded list of node URIs, one per line (v0.2, ADR-020).
//
// Field choices follow the public descriptions of the Shadowrocket
// subscription shape (a base64 node list is the format Shadowrocket's
// Subscribe entry fetches; a single ss:// / vmess:// / vless:// /
// trojan:// / hysteria2:// line is a one-node import, not a
// subscription):
//
//   - The body is exactly the generic link list (RenderLinks)
//     base64-encoded with standard base64 and padding
//     (RenderLinksBase64). Every protocol Qiming offers renders,
//     because every protocol has a URI form: vless://, vmess://
//     (base64 JSON), trojan://, hysteria2://, tuic://, ss:// and
//     socks:// — so NOTHING is omitted from this format, including
//     TUIC (dormant server-side, but the renderer is complete) and
//     the XHTTP / gRPC transports (they ride in the vless://
//     query string as type=xhttp / type=grpc).
//   - There is no Shadowrocket-specific parameter to add: the
//     REALITY public key / short id / fingerprint, the WS path and
//     Host, the gRPC service name and the XHTTP path / mode / host
//     are all carried by the same URI parameters the generic link
//     list already emits (including support-x25519mlkem768 for
//     Xray >= 26.9.8 REALITY servers).
//
// Unverified on a real client (same honesty rule as ADR-013 §8 /
// ADR-019 §9): the sandbox has no Shadowrocket device. Two open
// items in particular: whether Shadowrocket's subscription update
// accepts the socks:// userinfo form (base64url user:pass@host:port)
// for SOCKS5 nodes, and whether its vless:// parser honours
// type=xhttp. The golden test pins the decoded bytes, not a
// handshake.
func RenderShadowrocket(nodes []Node) (string, error) {
	return RenderLinksBase64(nodes)
}
