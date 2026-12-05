package core

import (
	"net"
	"regexp"
	"strings"
)

// ValidAddress reports whether s is a dialable server address: a bare
// hostname or IP, with no scheme, port, path or whitespace. It is used
// for servers.address (migration 003) — the subscription address must
// come from this field, never from the display name.
func ValidAddress(s string) bool {
	if s == "" || len(s) > 253 || strings.ContainsAny(s, " \t\r\n/:?#@[]") {
		return false
	}
	if ip := net.ParseIP(s); ip != nil {
		return true
	}
	// Hostname: dot-separated labels of [a-zA-Z0-9-], not starting or
	// ending with a hyphen or dot.
	label := regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$`)
	for _, part := range strings.Split(s, ".") {
		if part == "" || !label.MatchString(part) {
			return false
		}
	}
	return true
}

// DialAddress returns the address subscriptions and the desired config
// should use for a server. Address wins; Name is only a legacy fallback
// for rows created before migration 003 backfilled it.
func (sv Server) DialAddress() string {
	if ValidAddress(sv.Address) {
		return sv.Address
	}
	if ValidAddress(sv.Name) {
		return sv.Name
	}
	return ""
}
