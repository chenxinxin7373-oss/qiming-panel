// Master traffic collector (v0.2 P1, ADR-012): polls the local
// Xray's stats API on a ticker and records the deltas through the
// shared recorder (internal/api/traffic.go). Same pattern as the
// user-status scanner (StartScanner) and the Agent sweeper: the
// Master starts it once at boot.
//
//   - Interval: QIMING_STATS_INTERVAL, default 60s. Shorter means
//     fresher numbers and smaller loss on a failed persist; longer
//     means fewer `xray api` spawns. The first poll after startup
//     only seeds the poller's baselines (traffic before it is not
//     backfilled).
//   - The collector only runs for the local server: remote servers'
//     traffic arrives on their Agents' heartbeats, never by the
//     Master dialing out (the Master never opens a connection to an
//     Agent — ADR-005).
//   - Xray down, or running the empty config (no API inbound —
//     ADR-003), is not an error to retry loudly: the poll fails, the
//     baselines stay put, and the next poll picks up where the last
//     good one left off. The failure is logged only on the
//     reachable -> unreachable transition (and on recovery), so a
//     zero-client server does not log every minute.
//   - Retention: traffic rows older than QIMING_TRAFFIC_RETENTION_DAYS
//     (default 90) are pruned after a successful collect, at most
//     once a day. The quota window is 30 days; 90 days keeps three
//     windows of history for the detail pages without letting the
//     tables grow without bound. Pruning deletes the same cutoff
//     from all three traffic tables so the three views of one day
//     disappear together.
package api

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/agentproto"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/xrayconf"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/xraystats"
)

// TrafficCollectorConfig wires the Master collector. Zero values get
// the defaults (Interval 60s, RetentionDays 90). Enabled=false
// disables collection (and pruning — see the package doc).
type TrafficCollectorConfig struct {
	Enabled       bool
	APIAddr       string // e.g. "127.0.0.1:10085"
	Interval      time.Duration
	RetentionDays int
}

// ConfigureTrafficCollector installs the collector. It does not
// start anything; call StartTrafficCollector after the store is
// ready. XrayBin comes from Server.SetXrayBin (the same binary the
// applier and the keypair endpoint use).
func (s *Server) ConfigureTrafficCollector(cfg TrafficCollectorConfig) {
	if cfg.Interval <= 0 {
		cfg.Interval = time.Minute
	}
	if cfg.RetentionDays <= 0 {
		cfg.RetentionDays = 90
	}
	if cfg.APIAddr == "" {
		cfg.APIAddr = fmt.Sprintf("127.0.0.1:%d", xrayconf.DefaultStatsAPIPort)
	}
	s.trafficMu.Lock()
	defer s.trafficMu.Unlock()
	s.trafficCfg = cfg
	s.trafficPoller = xraystats.NewPoller(s.xrayBin, cfg.APIAddr)
}

// StartTrafficCollector runs CollectTrafficOnce immediately (a
// restart must not wait a full interval for the first numbers) and
// then on a ticker, until StopTrafficCollector is called. The Master
// starts it once at boot. No-op when the collector was never
// configured or is disabled.
func (s *Server) StartTrafficCollector() {
	s.trafficMu.Lock()
	cfg := s.trafficCfg
	if cfg.Interval <= 0 || s.trafficStop != nil {
		s.trafficMu.Unlock()
		return
	}
	stop := make(chan struct{})
	s.trafficStop = stop
	s.trafficMu.Unlock()
	if !cfg.Enabled {
		return
	}
	go func() {
		if err := s.CollectTrafficOnce(context.Background()); err != nil {
			s.noteTrafficError(err)
		} else {
			s.noteTrafficError(nil)
		}
		t := time.NewTicker(cfg.Interval)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				if err := s.CollectTrafficOnce(context.Background()); err != nil {
					s.noteTrafficError(err)
				} else {
					s.noteTrafficError(nil)
				}
			}
		}
	}()
}

// StopTrafficCollector stops the collector goroutine (tests / shutdown).
func (s *Server) StopTrafficCollector() {
	s.trafficMu.Lock()
	defer s.trafficMu.Unlock()
	if s.trafficStop != nil {
		close(s.trafficStop)
		s.trafficStop = nil
	}
}

// noteTrafficError logs a collector failure only on the reachable ->
// unreachable transition (and logs the recovery), so a server whose
// Xray is down — or running the empty config with no API inbound —
// does not log every poll.
func (s *Server) noteTrafficError(err error) {
	s.trafficMu.Lock()
	defer s.trafficMu.Unlock()
	if err != nil {
		if s.trafficLastErr == "" {
			log.Printf("traffic: collect failed: %v (will retry)", err)
		}
		s.trafficLastErr = err.Error()
		return
	}
	if s.trafficLastErr != "" {
		log.Printf("traffic: collector recovered")
	}
	s.trafficLastErr = ""
}

// localServerID returns the local server's id (the server this
// Master serves itself). Remote servers' traffic arrives on their
// Agents' heartbeats and never goes through here.
func (s *Server) localServerID(ctx context.Context) (int64, bool) {
	servers, err := s.Store.ListServers(ctx)
	if err != nil {
		return 0, false
	}
	for _, sv := range servers {
		if isLocalServer(&sv) {
			return sv.ID, true
		}
	}
	return 0, false
}

// CollectTrafficOnce polls the local Xray once and records the
// deltas. It is the ticker's body and the unit tests call it
// directly (with a stubbed poller query — see traffic_test.go).
// A poll error is returned and the baselines are left untouched, so
// the next poll still reports the missed traffic. A successful poll
// records, then prunes rows older than the retention window (at most
// once a day).
func (s *Server) CollectTrafficOnce(ctx context.Context) error {
	s.trafficMu.Lock()
	poller := s.trafficPoller
	cfg := s.trafficCfg
	lastPrune := s.trafficLastPrune
	s.trafficMu.Unlock()
	if poller == nil {
		return fmt.Errorf("traffic collector is not configured")
	}
	serverID, ok := s.localServerID(ctx)
	if !ok {
		return fmt.Errorf("traffic collector: no local server row")
	}
	snap, err := poller.Poll(ctx)
	if err != nil {
		return err
	}
	userSamples := make([]agentproto.TrafficSample, 0, len(snap.Users))
	for email, d := range snap.Users {
		userSamples = append(userSamples, agentproto.TrafficSample{
			UUID: email, UpBytes: d.Up, DownBytes: d.Down,
		})
	}
	inboundSamples := make([]agentproto.InboundTrafficSample, 0, len(snap.Inbounds))
	for tag, d := range snap.Inbounds {
		if tag == xrayconf.StatsAPITag {
			// The API inbound only carries the collector's own
			// stats queries — never user traffic.
			continue
		}
		id, ok := xrayconf.ParseInboundTag(tag)
		if !ok {
			log.Printf("traffic: skipping inbound counter with foreign tag %q", tag)
			continue
		}
		inboundSamples = append(inboundSamples, agentproto.InboundTrafficSample{
			InboundID: id, UpBytes: d.Up, DownBytes: d.Down,
		})
	}
	s.recordTrafficSamples(ctx, serverID, userSamples)
	s.recordInboundSamples(ctx, serverID, inboundSamples)
	if cfg.RetentionDays > 0 && time.Since(lastPrune) > 24*time.Hour {
		cutoff := time.Now().AddDate(0, 0, -cfg.RetentionDays)
		if n, err := s.Store.PruneTrafficBefore(ctx, cutoff); err != nil {
			log.Printf("traffic: prune rows older than %s: %v", cutoff.Format("2006-01-02"), err)
		} else if n > 0 {
			log.Printf("traffic: pruned %d rows older than %s", n, cutoff.Format("2006-01-02"))
		}
		s.trafficMu.Lock()
		s.trafficLastPrune = time.Now()
		s.trafficMu.Unlock()
	}
	return nil
}
