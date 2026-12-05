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
//   - Surge: "Surge" (Surge iOS/Mac send e.g. "Surge iOS/6.0.0").
//   - Loon: "Loon" (e.g. "Loon/3.5.2").
//   - Clash family: "Clash", "Mihomo", "ClashMeta", "Stash"
//     (Stash is Clash-based; its subscription format is Clash YAML).
//   - sing-box: "sing-box", "singbox", "SFA" (sing-box for Android),
//     "SFI" (sing-box for iOS).
//   - Shadowrocket / Quantumult X send recognisable UAs but neither
//     has a dedicated renderer yet; they get the generic link list,
//     which both parse.
func DetectClient(userAgent string) string {
	ua := strings.ToLower(userAgent)
	switch {
	case strings.Contains(ua, "surge"):
		return "surge"
	case strings.Contains(ua, "loon"):
		return "loon"
	case strings.Contains(ua, "clash"), strings.Contains(ua, "mihomo"), strings.Contains(ua, "stash"):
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
	case "surge", "loon", "clash", "singbox", "links":
		return clientParam
	case "":
		return DetectClient(userAgent)
	default:
		return "clash"
	}
}
