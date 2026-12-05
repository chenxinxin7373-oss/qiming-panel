package core

import "time"

// AggregateTraffic sums up/down bytes across daily stats.
// Quota decisions only ever read this aggregate (plus the user's limit
// field) — never a live counter on the Agent side (doc §6).
func AggregateTraffic(stats []TrafficStat) (up, down int64) {
	for _, s := range stats {
		up += s.UpBytes
		down += s.DownBytes
	}
	return up, down
}

// IsOverLimit reports whether the user's aggregated usage in the current
// period has reached the quota. A zero limit means "no quota configured"
// and never trips; an expired user is handled by the caller via ExpiresAt.
func IsOverLimit(u User, up, down int64) bool {
	if u.TrafficLimitBytes <= 0 {
		return false
	}
	return up+down >= u.TrafficLimitBytes
}

// IsExpired reports whether the user's package has passed expires_at.
// A nil expiry means "no expiry configured".
func IsExpired(u User, now time.Time) bool {
	if u.ExpiresAt == nil {
		return false
	}
	return now.After(*u.ExpiresAt)
}

// EffectiveStatus folds quota + expiry into the status the scheduler
// should apply. It never mutates the user; the caller persists the change
// and writes an audit log.
func EffectiveStatus(u User, up, down int64, now time.Time) Status {
	if u.Status == StatusDisabled {
		return StatusDisabled
	}
	if IsExpired(u, now) {
		return StatusExpired
	}
	if IsOverLimit(u, up, down) {
		return StatusDisabled
	}
	return StatusActive
}
