// Traffic recording (v0.2 P1, ADR-012): the single place where
// collected Xray stats deltas land in the database. Both producers
// go through here — the Master's local collector
// (internal/api/collector.go) and remote Agents reporting on their
// heartbeat (internal/api/agent.go) — so a delta is recorded exactly
// once, with the same attribution rules, no matter which path
// delivered it.
//
// Attribution rules:
//   - A user sample is keyed by the client's UUID (the email in the
//     generated Xray config). The clients table resolves it to
//     (user, inbound); the node is the inbound's node. The UUID is
//     the only key the Agent has — it never sees user ids.
//   - A sample whose UUID maps to no client is recorded as
//     unattributed traffic (counter name kept, server kept), never
//     dropped and never charged to a user: a client deleted from the
//     panel while Xray still serves a stale config, or a hand-edited
//     config, still leaves its bytes visible for reconciliation.
//   - A sample for a client on another server is dropped with a log
//     line: one server's Agent must never write another server's
//     users' traffic. (The heartbeat is already authenticated to its
//     own server; this is the backstop for a confused or stale Agent.)
//   - An inbound sample is recorded only when the inbound exists and
//     belongs to the reporting server. The stats API's own "api"
//     inbound is excluded by the collector before it gets here: it
//     only carries the collector's own queries.
//   - All rows are stamped with the Master's local date. The Agent
//     may be in another timezone; the Master is the single clock for
//     daily buckets, so one day means the same day in every view.
//
// A failed persist loses at most one poll interval's deltas (the
// poller's baselines have already advanced — see
// internal/xraystats.Poller). Recording therefore never fails the
// heartbeat that carried the samples: it logs and moves on.
package api

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/agentproto"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
)

// trafficDate is the date stamp for rows recorded now (Master local).
func trafficDate() string { return time.Now().Format("2006-01-02") }

// recordTrafficSamples records one batch of per-user deltas from one
// server (the local collector or one Agent's heartbeat).
func (s *Server) recordTrafficSamples(ctx context.Context, serverID int64, samples []agentproto.TrafficSample) {
	if len(samples) == 0 {
		return
	}
	date := trafficDate()
	for _, sm := range samples {
		if sm.UUID == "" || (sm.UpBytes == 0 && sm.DownBytes == 0) {
			continue
		}
		c, err := s.Store.GetClientByUUID(ctx, sm.UUID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				// No such client: keep the bytes as unattributed.
				if rerr := s.Store.RecordUnattributedTraffic(ctx, &core.UnattributedTraffic{
					ServerID: serverID, Counter: sm.UUID, Date: date,
					UpBytes: sm.UpBytes, DownBytes: sm.DownBytes,
				}); rerr != nil {
					log.Printf("traffic: record unattributed %s: %v", sm.UUID, rerr)
				}
				continue
			}
			log.Printf("traffic: resolve client %s: %v", sm.UUID, err)
			continue
		}
		in, err := s.Store.GetInboundByID(ctx, c.InboundID)
		if err != nil || in == nil || in.ServerID != serverID {
			log.Printf("traffic: client %s belongs to another server (inbound %d), dropping sample", sm.UUID, c.InboundID)
			continue
		}
		nodes, err := s.Store.ListNodesByInbound(ctx, c.InboundID)
		if err != nil || len(nodes) == 0 {
			// No node row for the inbound: keep the bytes as
			// unattributed (with the inbound) instead of dropping
			// them — the inbound total still captures them.
			inboundID := c.InboundID
			if rerr := s.Store.RecordUnattributedTraffic(ctx, &core.UnattributedTraffic{
				ServerID: serverID, InboundID: &inboundID, Counter: sm.UUID, Date: date,
				UpBytes: sm.UpBytes, DownBytes: sm.DownBytes,
			}); rerr != nil {
				log.Printf("traffic: record unattributed %s: %v", sm.UUID, rerr)
			}
			continue
		}
		if err := s.Store.RecordTraffic(ctx, &core.TrafficStat{
			UserID: c.UserID, NodeID: nodes[0].ID, Date: date,
			UpBytes: sm.UpBytes, DownBytes: sm.DownBytes,
			// Billed (ADR-025): fold this increment once, at record
			// time, with the rates in force NOW — the user's plan
			// direction rate × this inbound's node rate. The raw
			// up/down stay as recorded; only BilledBytes is folded,
			// so a later rate change never rewrites this row.
			BilledBytes: s.billedBytesFor(ctx, c.UserID, in, sm.UpBytes, sm.DownBytes),
		}); err != nil {
			log.Printf("traffic: record user %d: %v", c.UserID, err)
		}
	}
}

// billedBytesFor folds one traffic increment for one user on one
// inbound (ADR-025): (up+down) × plan direction rate × inbound node
// rate. The plan is the user's CURRENT plan at record time — a plan
// change only affects increments recorded after it, exactly like a
// node-rate change. A user with no plan, or a plan that cannot be
// read, folds at direction 1; a node rate of 0 (pre-migration rows
// in memory) folds at 1. It never errors: billing must never drop a
// sample.
func (s *Server) billedBytesFor(ctx context.Context, userID int64, in *core.Inbound, up, down int64) int64 {
	direction := 1.0
	if u, err := s.Store.GetUserByID(ctx, userID); err == nil && u != nil && u.PlanID != nil {
		if p, err := s.Store.GetPlanByID(ctx, *u.PlanID); err == nil && p != nil {
			direction = p.DirectionMultiplier
		}
	}
	node := 1.0
	if in != nil {
		node = in.BillingMultiplier
	}
	return core.BilledBytes(up, down, direction, node)
}

// recordInboundSamples records one batch of per-inbound deltas from
// one server. The inbound total is the inbound's whole traffic —
// attributed users plus unattributed bytes — so it is the number the
// inbound list shows.
func (s *Server) recordInboundSamples(ctx context.Context, serverID int64, samples []agentproto.InboundTrafficSample) {
	if len(samples) == 0 {
		return
	}
	date := trafficDate()
	for _, sm := range samples {
		if sm.UpBytes == 0 && sm.DownBytes == 0 {
			continue
		}
		in, err := s.Store.GetInboundByID(ctx, sm.InboundID)
		if err != nil || in == nil || in.ServerID != serverID {
			log.Printf("traffic: inbound sample for inbound %d not on server %d, dropping", sm.InboundID, serverID)
			continue
		}
		if err := s.Store.RecordInboundTraffic(ctx, &core.InboundTrafficStat{
			InboundID: sm.InboundID, Date: date,
			UpBytes: sm.UpBytes, DownBytes: sm.DownBytes,
		}); err != nil {
			log.Printf("traffic: record inbound %d: %v", sm.InboundID, err)
		}
	}
}
