package sub

import "strings"

// User-Agent detection for the subscription endpoint (v0.2 P1,
// ADR-013): a request without ?client= gets the format its client
// understands, instead of the old unconditional Clash default.
//
// Matching is deliberately conservative — substring, case-insensitive,
// most distinctive clients first. A client that sends no recognisable
// User-Agent (curl, a browser, an unknown app) gets the generic link
// list, which every client can import one line at a time.
//
//   - Shadowrocket: "Shadowrocket" (e.g. "Shadowrocket/2.0").
//     Its subscription is the base64 URI list (ADR-020).
//   - Stash: "Stash" (e.g. "Stash/2.0"). Stash used to map to
//     Clash (ADR-013 §7: "its subscription format is Clash
//     YAML"); it now has its own renderer (ADR-020) — a full
//     Mihomo profile with proxy-groups — so it is detected
//     separately, before the Clash family.
//   - Quantumult X: "Quantumult" (e.g. "Quantumult X/1.0").
//   - Surfboard: "Surfboard" (e.g. "Surfboard/1.0").
//   - Egern: "Egern" (e.g. "Egern/2.0").
//   - Clash family: "Clash", "Mihomo", "ClashMeta" (Stash is no
//     longer in this row: it has its own format now).
//   - sing-box: "sing-box", "singbox", "SFA" (sing-box for Android),
//     "SFI" (sing-box for iOS).
func DetectClient(userAgent string) string {
	ua := strings.ToLower(userAgent)
	switch {
	case strings.Contains(ua, "surge"):
		return "surge"
	case strings.Contains(ua, "loon"):
		return "loon"
	case strings.Contains(ua, "shadowrocket"):
		return "shadowrocket"
	case strings.Contains(ua, "stash"):
		return "stash"
	case strings.Contains(ua, "quantumult"):
		return "qx"
	case strings.Contains(ua, "surfboard"):
		return "surfboard"
	case strings.Contains(ua, "egern"):
		return "egern"
	case strings.Contains(ua, "clash"), strings.Contains(ua, "mihomo"):
		return "clash"
	case strings.Contains(ua, "sing-box"), strings.Contains(ua, "singbox"),
		strings.Contains(ua, "sfa"), strings.Contains(ua, "sfi"):
		return "singbox"
	default:
		return "links"
	}
}

// ResolveClient picks the subscription format for a request: an
// explicit ?client= value wins (an unknown value keeps the historical
// Clash default, so a typo degrades to a parseable format instead of
// an error); with no parameter the User-Agent decides.
func ResolveClient(clientParam, userAgent string) string {
	switch clientParam {
	case "surge", "loon", "clash", "singbox", "links",
		"shadowrocket", "stash", "qx", "surfboard", "egern":
		return clientParam
	case "":
		return DetectClient(userAgent)
	default:
		return "clash"
	}
}
