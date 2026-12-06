// User-status scanner (v0.2 P0, ADR-010): closes the ADR-003 §6 gap —
// expiry / over-limit are time-based, but nothing re-checked them
// until the next write. The scanner runs on a ticker (default 5m,
// QIMING_SCAN_INTERVAL) and re-evaluates every user's effective
// status, persisting status changes and re-applying the affected
// inbounds through the existing auto-applier (version guard +
// debounce, never around it).
//
// State machine, per user:
//   - Manually disabled users are sticky: the scanner never touches
//     them. Only an admin PATCH re-enables a disabled user.
//   - Expiry persists as status: active -> expired when expires_at
//     passes, expired -> active when the expiry is extended or
//     cleared ("恢复"). The transition mirrors PATCH status=expired:
//     grants stay enabled in the DB and tokens stay valid — the
//     desired-config filter is what cuts service — so recovery needs
//     no grant juggling and no token re-issue.
//   - Over-limit never persists as a status: writing "disabled" for
//     it would be indistinguishable from a manual disable and could
//     never recover. Instead the scanner tracks the cut in memory
//     (overLimitCut) and only re-applies the user's inbounds when the
//     cut starts or ends; the desired-config filter does the actual
//     cutting. Traffic only ages out of the 30-day window, so a cut
//     ends without any write.
//   - Admins are skipped: an admin's status is the login gate, and
//     expiring the only admin out of the panel by timer would need a
//     direct database edit to recover. Admins do not consume quotas.
//   - Audit: only changes are logged (user.expired / user.restored /
//     user.over_limit / user.under_limit, actor nil = the scanner),
//     so a quiet scan writes nothing.
//   - QIMING_AUTO_APPLY=false: the scan still records (status +
//     audit) but does not mark anything pending — no push, exactly
//     like the rest of the system with auto-apply off (ADR-004:
//     the operator restores service with a manual /apply).
package api

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
)

// scanResult is one ScanUserStatuses run: how many users were
// re-evaluated and how many transitions happened.
type scanResult struct {
	Scanned    int
	Expired    int
	Restored   int
	OverLimit  int
	UnderLimit int
	Downgraded int
}

func (r scanResult) changed() int {
	return r.Expired + r.Restored + r.OverLimit + r.UnderLimit + r.Downgraded
}

// downgradeUser switches an expired user to its plan's fallback plan
// (ADR-025) instead of stopping service. It returns false (no error)
// when no downgrade applies: no plan, no fallback configured, the
// fallback is missing or is the plan itself, the grace period is 0
// (no grace: expiry stops service directly), or the user is already
// downgraded (a fallback plan's own expiry never downgrades again —
// the original plan is kept, not overwritten).
//
// The switch itself: the original plan id is saved (a renewal inside
// the grace period restores it — see handlePatchUser), the quota and
// expiry are re-based on the fallback plan (expiry = now + fallback
// duration; 0 duration = no expiry), the grace deadline is fixed
// once at downgrade time, and the status stays active. The grants
// are NOT re-issued: the client UUID / password are unchanged, so
// subscriptions keep working — the "re-issue" is the config re-apply
// the caller triggers (markUserInboundsPending), which rebuilds the
// desired config with the new quota.
func (s *Server) downgradeUser(ctx context.Context, u *core.User, now time.Time) (bool, error) {
	if u.OriginalPlanID != nil || u.PlanID == nil {
		return false, nil
	}
	plan, err := s.Store.GetPlanByID(ctx, *u.PlanID)
	if err != nil || plan == nil {
		return false, nil
	}
	if plan.FallbackPlanID == nil || plan.GraceDays <= 0 {
		return false, nil
	}
	fallback, err := s.Store.GetPlanByID(ctx, *plan.FallbackPlanID)
	if err != nil || fallback == nil || fallback.ID == plan.ID {
		return false, nil
	}
	orig := *u.PlanID
	u.OriginalPlanID = &orig
	u.PlanID = &fallback.ID
	u.TrafficLimitBytes = fallback.TrafficLimitBytes
	if fallback.DurationDays > 0 {
		exp := now.AddDate(0, 0, fallback.DurationDays)
		u.ExpiresAt = &exp
	} else {
		u.ExpiresAt = nil
	}
	u.DowngradedAt = &now
	graceUntil := now.AddDate(0, 0, plan.GraceDays)
	u.GraceExpiresAt = &graceUntil
	if err := s.Store.UpdateUser(ctx, u); err != nil {
		return false, err
	}
	s.appendScanAudit(ctx, "user.downgraded", u.Username,
		fmt.Sprintf("scanner: plan %s expired, downgraded to %s (grace until %s)", plan.Name, fallback.Name, graceUntil.Format(time.RFC3339)))
	return true, nil
}

// autoApplyEnabled reports whether automatic triggers are on. The
// scanner uses it to decide whether a status change may push an
// apply; with auto-apply off it records only.
func (s *Server) autoApplyEnabled() bool {
	return s.syncer != nil && s.syncer.enabled
}

// StartScanner runs ScanUserStatuses immediately (a user may have
// expired while the Master was down) and then on a ticker, until
// StopScanner is called. The Master starts it once at boot.
func (s *Server) StartScanner(interval time.Duration) {
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	s.scannerMu.Lock()
	if s.scannerStop != nil {
		s.scannerMu.Unlock()
		return
	}
	stop := make(chan struct{})
	s.scannerStop = stop
	if s.overLimitCut == nil {
		s.overLimitCut = map[int64]bool{}
	}
	s.scannerMu.Unlock()
	go func() {
		if res, err := s.ScanUserStatuses(context.Background()); err != nil {
			log.Printf("scanner: initial scan: %v", err)
		} else {
			s.telegramNotifyScan(context.Background(), res)
		}
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				if res, err := s.ScanUserStatuses(context.Background()); err != nil {
					log.Printf("scanner: %v", err)
				} else {
					s.telegramNotifyScan(context.Background(), res)
				}
			}
		}
	}()
}

// StopScanner stops the scanner goroutine (tests / shutdown).
func (s *Server) StopScanner() {
	s.scannerMu.Lock()
	defer s.scannerMu.Unlock()
	if s.scannerStop != nil {
		close(s.scannerStop)
		s.scannerStop = nil
	}
}

// appendScanAudit records a scanner-driven change. The actor is nil:
// the change came from the timer, not from a session.
func (s *Server) appendScanAudit(ctx context.Context, action, target, detail string) {
	_ = s.Store.AppendAudit(ctx, &core.AuditLog{
		Action: action, Target: target, Detail: detail,
	})
}

// markUserInboundsPending marks every inbound the user has a grant on
// pending (version bump + debounced auto-apply, via
// markInboundsPending — the same path a PATCH takes). The desired
// config is rebuilt from the clients table, so the scanner never
// writes config itself.
func (s *Server) markUserInboundsPending(ctx context.Context, userID int64) {
	clients, _ := s.Store.ListClientsByUser(ctx, userID)
	ids := make([]int64, 0, len(clients))
	for _, c := range clients {
		ids = append(ids, c.InboundID)
	}
	s.markInboundsPending(ctx, ids)
}

// ScanUserStatuses re-evaluates every non-admin user's effective
// status once. It returns the transition counts; a scan with no
// transitions writes no audit rows and triggers no apply.
func (s *Server) ScanUserStatuses(ctx context.Context) (scanResult, error) {
	var res scanResult
	users, err := s.Store.ListUsers(ctx)
	if err != nil {
		return res, err
	}
	now := time.Now()
	autoApply := s.autoApplyEnabled()
	for i := range users {
		u := &users[i]
		if u.Role == core.RoleAdmin {
			continue
		}
		if u.Status == core.StatusDisabled {
			// Manual disable is sticky: never overridden by the
			// timer, and not tracked for over-limit either.
			s.scannerMu.Lock()
			delete(s.overLimitCut, u.ID)
			s.scannerMu.Unlock()
			continue
		}
		// Quota on folded (billable) bytes (ADR-025): the raw sums
		// are display only — a 2x node must cut at half the raw
		// traffic, and a 0.1x node at ten times it.
		billed, err := s.Store.SumBilledTrafficByUser(ctx, u.ID, now.AddDate(0, 0, -30))
		if err != nil {
			return res, err
		}
		expired := core.IsExpired(*u, now)
		overLimit := core.IsOverLimitBilled(*u, billed)
		res.Scanned++
		// Expiry persists as status (active <-> expired), with the
		// downgrade detour (ADR-025) in between:
		// - A downgraded user whose grace deadline passed finally
		//   expires: the grace deadline is the only thing that ends
		//   a downgrade (the fallback expiry is re-based at
		//   downgrade time, so IsExpired alone cannot end it).
		// - An active user whose package expired downgrades first
		//   when its plan names a fallback with a grace period;
		//   only when no downgrade applies does it expire.
		switch {
		case u.Status == core.StatusActive && u.DowngradedAt != nil && u.GraceExpiresAt != nil && now.After(*u.GraceExpiresAt):
			deadline := *u.GraceExpiresAt
			u.Status = core.StatusExpired
			u.OriginalPlanID = nil
			u.DowngradedAt = nil
			u.GraceExpiresAt = nil
			if err := s.Store.UpdateUser(ctx, u); err != nil {
				return res, err
			}
			s.appendScanAudit(ctx, "user.expired", u.Username,
				fmt.Sprintf("scanner: grace period ended %s, downgrade over", deadline.Format(time.RFC3339)))
			res.Expired++
			if autoApply {
				s.markUserInboundsPending(ctx, u.ID)
			}
		case u.Status == core.StatusActive && expired:
			downgraded, err := s.downgradeUser(ctx, u, now)
			if err != nil {
				return res, err
			}
			if downgraded {
				res.Downgraded++
				if autoApply {
					s.markUserInboundsPending(ctx, u.ID)
				}
				break
			}
			u.Status = core.StatusExpired
			u.OriginalPlanID = nil
			u.DowngradedAt = nil
			u.GraceExpiresAt = nil
			if err := s.Store.UpdateUser(ctx, u); err != nil {
				return res, err
			}
			s.appendScanAudit(ctx, "user.expired", u.Username,
				fmt.Sprintf("scanner: expires_at %s passed", u.ExpiresAt.Format(time.RFC3339)))
			res.Expired++
			if autoApply {
				s.markUserInboundsPending(ctx, u.ID)
			}
		case u.Status == core.StatusExpired && !expired:
			u.Status = core.StatusActive
			if err := s.Store.UpdateUser(ctx, u); err != nil {
				return res, err
			}
			s.appendScanAudit(ctx, "user.restored", u.Username,
				"scanner: expiry extended or cleared, user active again")
			res.Restored++
			if autoApply {
				s.markUserInboundsPending(ctx, u.ID)
			}
		}
		// Over-limit only re-applies: the cut itself lives in the
		// desired-config filter, and the memory map below only
		// remembers "this user is currently cut" so the transition
		// (either direction) is applied exactly once.
		if u.Status == core.StatusActive && !expired {
			s.scannerMu.Lock()
			cut := s.overLimitCut[u.ID]
			if overLimit && !cut {
				s.overLimitCut[u.ID] = true
			} else if !overLimit && cut {
				delete(s.overLimitCut, u.ID)
			}
			s.scannerMu.Unlock()
			switch {
			case overLimit && !cut:
				s.appendScanAudit(ctx, "user.over_limit", u.Username,
					fmt.Sprintf("scanner: billed traffic %d bytes over limit %d bytes (30d)", billed, u.TrafficLimitBytes))
				res.OverLimit++
				if autoApply {
					s.markUserInboundsPending(ctx, u.ID)
				}
			case !overLimit && cut:
				s.appendScanAudit(ctx, "user.under_limit", u.Username,
					"scanner: traffic back under limit (30d window), user serving again")
				res.UnderLimit++
				if autoApply {
					s.markUserInboundsPending(ctx, u.ID)
				}
			}
		} else {
			s.scannerMu.Lock()
			delete(s.overLimitCut, u.ID)
			s.scannerMu.Unlock()
		}
	}
	if res.changed() > 0 {
		log.Printf("scanner: scanned %d users, expired=%d restored=%d over_limit=%d under_limit=%d downgraded=%d",
			res.Scanned, res.Expired, res.Restored, res.OverLimit, res.UnderLimit, res.Downgraded)
	}
	return res, nil
}
