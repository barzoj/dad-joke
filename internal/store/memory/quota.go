package memory

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/barzoj/dad-joke/internal/store"
)

func quotaStateKey(tenantID, machineID, sid string) string {
	return tenantID + "|" + machineID + "|" + sid
}

type quotaStateStore struct{ s *Store }

func (q quotaStateStore) Get(_ context.Context, tenantID, machineID, sid string) (*store.QuotaState, error) {
	if tenantID == "" || machineID == "" || strings.TrimSpace(sid) == "" {
		return nil, store.ErrInvalid
	}
	q.s.mu.Lock()
	defer q.s.mu.Unlock()
	row, ok := q.s.quotaStates[quotaStateKey(tenantID, machineID, sid)]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := row
	return &cp, nil
}

func (q quotaStateStore) ListByMachine(_ context.Context, tenantID, machineID string) ([]store.QuotaState, error) {
	if tenantID == "" || machineID == "" {
		return nil, store.ErrInvalid
	}
	q.s.mu.Lock()
	defer q.s.mu.Unlock()
	out := make([]store.QuotaState, 0)
	for _, row := range q.s.quotaStates {
		if row.TenantID == tenantID && row.MachineID == machineID {
			out = append(out, row)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SID < out[j].SID })
	return out, nil
}

func (q quotaStateStore) Put(_ context.Context, row *store.QuotaState) error {
	if row == nil || row.TenantID == "" || row.MachineID == "" || strings.TrimSpace(row.SID) == "" {
		return store.ErrInvalid
	}
	q.s.mu.Lock()
	defer q.s.mu.Unlock()
	cp := *row
	cp.SID = strings.TrimSpace(cp.SID)
	cp.BlockedDate = strings.TrimSpace(cp.BlockedDate)
	cp.WarnDate = strings.TrimSpace(cp.WarnDate)
	if cp.UpdatedAt.IsZero() {
		cp.UpdatedAt = time.Now().UTC()
	} else {
		cp.UpdatedAt = cp.UpdatedAt.UTC()
	}
	q.s.quotaStates[quotaStateKey(cp.TenantID, cp.MachineID, cp.SID)] = cp
	*row = cp
	return nil
}

func (q quotaStateStore) Delete(_ context.Context, tenantID, machineID, sid string) error {
	if tenantID == "" || machineID == "" || strings.TrimSpace(sid) == "" {
		return store.ErrInvalid
	}
	q.s.mu.Lock()
	defer q.s.mu.Unlock()
	delete(q.s.quotaStates, quotaStateKey(tenantID, machineID, sid))
	return nil
}
