package core

import (
	"math"
	"time"
)

// Billing (v0.2, ADR-025): billed traffic = (up + down) × direction
// rate × node rate. Direction is the plan's rate (1 = 单向, 2 =
// 双向); node is the inbound's rate (0.1–100, default 1.0).
//
// BilledBytes folds one recorded increment. It rounds to the nearest
// byte (half away from zero): a rate of 0.1 on 15 bytes bills 2, not
// 1 — truncating would let small increments bill 0 forever. Rates
// outside their valid range are clamped to the nearest valid value
// instead of erroring: the recorder must never drop a sample because
// a stored rate is stale (a 0.0 rate on a pre-migration row folds
// as 1.0).
func BilledBytes(up, down int64, direction, node float64) int64 {
	if direction != 1 && direction != 2 {
		direction = 1
	}
	if node <= 0 {
		node = 1
	}
	if node < 0.1 {
		node = 0.1
	}
	if node > 100 {
		node = 100
	}
	return int64(math.Round(float64(up+down) * direction * node))
}

// ValidateDirectionMultiplier reports whether d is a legal plan
// direction rate (exactly 1 or 2).
func ValidateDirectionMultiplier(d float64) bool { return d == 1 || d == 2 }

// ValidateBillingMultiplier reports whether m is a legal node rate
// (0.1–100 inclusive).
func ValidateBillingMultiplier(m float64) bool { return m >= 0.1 && m <= 100 }

// IsOverLimitBilled is the quota check on folded traffic: the
// scanner, the desired-config filter and the subscription gate all
// read billed bytes, never raw bytes (ADR-025). A zero limit means
// "no quota configured" and never trips.
func IsOverLimitBilled(u User, billed int64) bool {
	if u.TrafficLimitBytes <= 0 {
		return false
	}
	return billed >= u.TrafficLimitBytes
}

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
