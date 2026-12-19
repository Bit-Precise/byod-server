package byodserver

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"time"
)

// Each key is a constant chosen here or by the transport. These histograms are
// local aggregates. No connection identifiers or destination names are labels.
type diagnosticMetrics struct {
	mu     sync.Mutex
	totals map[string][5]uint64
}

func (s *Service) StartDiagnosticMetrics(ctx context.Context) {
	m := &diagnosticMetrics{totals: map[string][5]uint64{}}
	s.diagMetrics = m
	go func() {
		tick := time.NewTicker(time.Minute)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				m.mu.Lock()
				batch := m.totals
				m.totals = map[string][5]uint64{}
				m.mu.Unlock()
				for name, b := range batch {
					slog.Info("byod_operations_1m", "operation", name, "lt_1s", b[0], "1s_3s", b[1], "3s_10s", b[2], "10s_30s", b[3], "ge_30s", b[4])
				}
			}
		}
	}()
}

func (s *Service) countOperation(key string, start time.Time) {
	m := s.diagMetrics
	if m == nil {
		return
	}
	ms := time.Since(start).Milliseconds()
	bucket := 0
	for _, bound := range []int64{1000, 3000, 10000, 30000} {
		if ms < bound {
			break
		}
		bucket++
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	counts := m.totals[key]
	counts[bucket]++
	m.totals[key] = counts
}

func (s *Service) countControl(path string, status int, start time.Time) {
	var operation string
	switch {
	case path == "/auth/me":
		operation = "account_lookup"
	case path == "/v1/exams/available":
		operation = "exam_list"
	case path == "/v1/sessions":
		operation = "session_create"
	case strings.HasSuffix(path, "/.well-known/byod-configuration"):
		operation = "config"
	case strings.HasPrefix(path, "/v1/exams/") && strings.HasSuffix(path, "/complete"):
		operation = "complete"
	case strings.HasPrefix(path, "/v1/sessions/"):
		switch {
		case strings.HasSuffix(path, "/start"):
			operation = "start"
		case strings.HasSuffix(path, "/heartbeat"):
			operation = "heartbeat"
		case strings.HasSuffix(path, "/tunnel-ticket"):
			operation = "ticket"
		case strings.Count(path, "/") == 3:
			operation = "session_restore"
		default:
			return
		}
	default:
		return
	}
	result := ".ok"
	if status >= 500 {
		result = ".server_error"
	} else if status >= 400 {
		result = ".rejected"
	}
	s.countOperation(operation+result, start)
}
