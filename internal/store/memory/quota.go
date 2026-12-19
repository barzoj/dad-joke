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
	key := quotaStateKey(cp.TenantID, cp.MachineID, cp.SID)
	if prev, ok := q.s.quotaStates[key]; ok {
		cp.Version = prev.Version + 1
	} else if cp.Version <= 0 {
		cp.Version = 1
	}
	q.s.quotaStates[key] = cp
	*row = cp
	return nil
}

func (q quotaStateStore) CompareAndSwap(_ context.Context, row *store.QuotaState, expectedVersion int64) error {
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
	key := quotaStateKey(cp.TenantID, cp.MachineID, cp.SID)
	prev, ok := q.s.quotaStates[key]
	if expectedVersion == 0 {
		if ok && prev.Version != 0 {
			return store.ErrConflict
		}
		cp.Version = 1
		q.s.quotaStates[key] = cp
		*row = cp
		return nil
	}
	if !ok || prev.Version != expectedVersion {
		return store.ErrConflict
	}
	cp.Version = expectedVersion + 1
	q.s.quotaStates[key] = cp
	*row = cp
	return nil
}

func (q quotaStateStore) DeleteIfVersion(_ context.Context, tenantID, machineID, sid string, expectedVersion int64) error {
	sid = strings.TrimSpace(sid)
	if tenantID == "" || machineID == "" || sid == "" {
		return store.ErrInvalid
	}
	q.s.mu.Lock()
	defer q.s.mu.Unlock()
	key := quotaStateKey(tenantID, machineID, sid)
	prev, ok := q.s.quotaStates[key]
	if !ok {
		if expectedVersion == 0 {
			return nil
		}
		return store.ErrConflict
	}
	if prev.Version != expectedVersion {
		return store.ErrConflict
	}
	delete(q.s.quotaStates, key)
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
