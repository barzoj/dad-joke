package policyapply

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/barzoj/dad-joke/gen/go/agentapi"
	"github.com/barzoj/dad-joke/internal/factsq"
	"github.com/barzoj/dad-joke/internal/gpreg"
	"github.com/barzoj/dad-joke/internal/policy"
)

type liveKey struct {
	scope LiveScope
	sid   string
	key   string
	value string
}

type liveVal struct {
	Type uint32
	Data []byte
}

type fakeHost struct {
	mu sync.Mutex

	files       map[string][]byte
	unreadable  map[string]bool
	mkdirErr    error
	writeErr    map[string]error
	acl         []string
	hive        map[string]bool
	live        []string
	liveReg     map[liveKey]liveVal
	machineRef  int
	userRef     []string
	failRefresh string

	// appIDAlreadyRunning models a Running AppIDSvc. EnsureAppIDRunning must
	// start only when false; Set/Flush never restart (no Host restart API).
	appIDAlreadyRunning bool
	appIDEnsures        int
	appIDStarts         int
	appIDErr            error
	appLockerXML        string
	appLockerSets       []string
	appLockerErr        error
	appLockerGetErr     error
	flushCount          int
	flushErr            error

	// AppLocker 8001 + Exe.AppLocker confirmation seam for scheduled terminate.
	confirmCalls       int
	confirmAfterN      int  // return true once confirmCalls >= confirmAfterN (0 → always true)
	confirmAlwaysFalse bool
	confirmErr         error
	// confirmEventAt is the fake 8001 TimeCreated. Zero = fresh enough when
	// otherwise returning true; a non-zero value must be strictly After(since).
	confirmEventAt time.Time
	// confirmCacheAt is the fake Exe.AppLocker mtime. Zero = fresh enough when
	// otherwise returning true; a non-zero value must be strictly After(since).
	confirmCacheAt time.Time
	eventLog       []string // "confirm" / "terminate" order

	logonHours    map[string][]byte
	logonHoursErr map[string]error
	setHoursCalls []string
	// hoursReadLag, when non-nil, is the GetLogonHours view. SetLogonHours
	// always updates logonHours (write path). When hoursReadLag is set and
	// hoursSyncOnSet is false, Get keeps returning the lag map — modeling the
	// pre-#73 ADSI read vs net-user write split. hoursSyncOnSet=true updates
	// the lag map on every Set (single-API Host contract).
	hoursReadLag   map[string][]byte
	hoursSyncOnSet bool
	// hoursConvertLoc/Now, when set, make Set/Get mimic Windows NetUser:
	// Set stores LocalHoursToGMT; Get returns those raw GMT bits. Ignored
	// when hoursReadLag is non-nil.
	hoursConvertLoc *time.Location
	hoursConvertNow time.Time
	sessions        []HostSession
	sessionsErr     error
	logoffs         []uint32
	logoffErr       error
	processSID      string
	processSIDErr   error

	procs         []HostProcess
	procsErr      error
	terminated    []uint32
	terminateErr  error
	fileHashes    map[string]string
	filePubs      map[string]string
	fileIdents    map[string]FileIdent
	sha256Calls   int
	publisherCalls int
	notifications   []string
	notifyErr       error
	notifyCalls     int
	notifyFailAfter int // if >0, NotifySession fails after this many successes
}

func newFakeHost() *fakeHost {
	return &fakeHost{
		files:      map[string][]byte{},
		unreadable: map[string]bool{},
		writeErr:   map[string]error{},
		hive:       map[string]bool{},
		liveReg:    map[liveKey]liveVal{},
	}
}

func liveKeyOf(scope LiveScope, sid, key, value string) liveKey {
	return liveKey{
		scope: scope,
		sid:   strings.ToLower(sid),
		key:   strings.ToLower(key),
		value: strings.ToLower(value),
	}
}

func (h *fakeHost) ReadFile(path string) ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.unreadable[path] {
		return nil, fmt.Errorf("permission denied")
	}
	b, ok := h.files[path]
	if !ok {
		return nil, os.ErrNotExist
	}
	return append([]byte(nil), b...), nil
}

func (h *fakeHost) WriteFile(path string, data []byte) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.writeErr[path]; err != nil {
		return err
	}
	if h.files == nil {
		h.files = map[string][]byte{}
	}
	h.files[path] = append([]byte(nil), data...)
	return nil
}

func (h *fakeHost) MkdirAll(string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.mkdirErr
}

func (h *fakeHost) ApplyACL(path string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.acl = append(h.acl, path)
	return nil
}

func (h *fakeHost) HiveLoaded(sid string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.hive[sid]
}

func (h *fakeHost) ApplyLive(scope LiveScope, sid string, desired []gpreg.Entry, previous []gpreg.Owned) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.live = append(h.live, fmt.Sprintf("%s:%d", sid, len(desired)))
	if h.liveReg == nil {
		h.liveReg = map[liveKey]liveVal{}
	}
	desiredID := map[liveKey]struct{}{}
	for _, e := range desired {
		k := liveKeyOf(scope, sid, e.Key, e.Value)
		desiredID[k] = struct{}{}
		h.liveReg[k] = liveVal{Type: e.Type, Data: append([]byte(nil), e.Data...)}
	}
	for _, o := range previous {
		k := liveKeyOf(scope, sid, o.Entry.Key, o.Entry.Value)
		if _, keep := desiredID[k]; keep {
			continue
		}
		if o.Previous != nil && o.Previous.Present {
			h.liveReg[k] = liveVal{Type: o.Previous.Entry.Type, Data: append([]byte(nil), o.Previous.Entry.Data...)}
			continue
		}
		delete(h.liveReg, k)
	}
	return nil
}

func (h *fakeHost) ReadLive(scope LiveScope, sid, key, value string) (uint32, []byte, bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	v, ok := h.liveReg[liveKeyOf(scope, sid, key, value)]
	if !ok {
		return 0, nil, false, nil
	}
	return v.Type, append([]byte(nil), v.Data...), true, nil
}

func (h *fakeHost) setLive(scope LiveScope, sid, key, value string, typ uint32, data []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.liveReg == nil {
		h.liveReg = map[liveKey]liveVal{}
	}
	h.liveReg[liveKeyOf(scope, sid, key, value)] = liveVal{Type: typ, Data: append([]byte(nil), data...)}
}

func (h *fakeHost) deleteLive(scope LiveScope, sid, key, value string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.liveReg, liveKeyOf(scope, sid, key, value))
}

func (h *fakeHost) RefreshMachine(context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.machineRef++
	if h.failRefresh == "machine" {
		return fmt.Errorf("refresh machine failed")
	}
	return nil
}

func (h *fakeHost) RefreshUser(_ context.Context, sid string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.userRef = append(h.userRef, sid)
	if h.failRefresh == "user" {
		return fmt.Errorf("refresh user failed")
	}
	return nil
}

func (h *fakeHost) EnsureAppIDRunning(context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.appIDEnsures++
	if h.appIDErr != nil {
		return h.appIDErr
	}
	if !h.appIDAlreadyRunning {
		h.appIDStarts++
		h.appIDAlreadyRunning = true
	}
	return nil
}

func (h *fakeHost) GetAppLockerPolicyXML(context.Context) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.appLockerGetErr != nil {
		return "", h.appLockerGetErr
	}
	return h.appLockerXML, nil
}

func (h *fakeHost) SetAppLockerPolicyXML(_ context.Context, xml string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.appLockerErr != nil {
		return h.appLockerErr
	}
	// Set must not start/restart AppIDSvc; EnsureAppIDRunning owns that.
	h.appLockerSets = append(h.appLockerSets, xml)
	h.appLockerXML = xml
	return nil
}

func (h *fakeHost) FlushAppLockerCache(context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	// Flush must not start/restart AppIDSvc (issue #62).
	h.flushCount++
	return h.flushErr
}

func (h *fakeHost) AppLockerPolicyAppliedSince(ctx context.Context, since time.Time) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.confirmCalls++
	h.eventLog = append(h.eventLog, "confirm")
	if h.confirmErr != nil {
		return false, h.confirmErr
	}
	if h.confirmAlwaysFalse {
		return false, nil
	}
	// Default (confirmAfterN==0): already enforced — existing unit tests keep working.
	if h.confirmAfterN > 0 && h.confirmCalls < h.confirmAfterN {
		return false, nil
	}
	// Strictly after apply: a stale 8001 at or before since must not confirm.
	if !h.confirmEventAt.IsZero() && !h.confirmEventAt.After(since) {
		return false, nil
	}
	// Exe.AppLocker must also be newer than since (issue #70: 8001 alone is insufficient).
	if !h.confirmCacheAt.IsZero() && !h.confirmCacheAt.After(since) {
		return false, nil
	}
	return true, nil
}

func (h *fakeHost) GetLogonHours(sid string) ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.logonHoursErr[sid]; err != nil {
		return nil, err
	}
	src := h.logonHours
	if h.hoursReadLag != nil {
		src = h.hoursReadLag
	}
	if src == nil {
		return policy.AllAllowedHours(), nil
	}
	b, ok := src[sid]
	if !ok {
		return policy.AllAllowedHours(), nil
	}
	// Convert-mode store is already GMT; default store is treated as GMT for
	// UTC/identity tests (LocalHoursToGMT is a no-op under time.UTC).
	return append([]byte(nil), b...), nil
}

func (h *fakeHost) SetLogonHours(sid string, hours []byte) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.logonHoursErr[sid]; err != nil {
		return err
	}
	if h.logonHours == nil {
		h.logonHours = map[string][]byte{}
	}
	store := append([]byte(nil), hours...)
	if h.hoursReadLag == nil && h.hoursConvertLoc != nil && !h.hoursConvertNow.IsZero() {
		gmt, err := policy.LocalHoursToGMT(hours, h.hoursConvertLoc, h.hoursConvertNow)
		if err != nil {
			return err
		}
		store = gmt
	}
	h.logonHours[sid] = store
	if h.hoursReadLag != nil && h.hoursSyncOnSet {
		h.hoursReadLag[sid] = append([]byte(nil), hours...)
	}
	h.setHoursCalls = append(h.setHoursCalls, sid)
	return nil
}

// tamperLogonHoursWriteOnly updates the write-side mask without touching the
// lagging read view (outside net-user /times: change while ADSI still stale).
func (h *fakeHost) tamperLogonHoursWriteOnly(sid string, hours []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.logonHours == nil {
		h.logonHours = map[string][]byte{}
	}
	h.logonHours[sid] = append([]byte(nil), hours...)
}

func (h *fakeHost) EnumerateSessions(context.Context) ([]HostSession, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sessionsErr != nil {
		return nil, h.sessionsErr
	}
	out := make([]HostSession, len(h.sessions))
	copy(out, h.sessions)
	return out, nil
}

func (h *fakeHost) LogoffSession(_ context.Context, sessionID uint32) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.logoffErr != nil {
		return h.logoffErr
	}
	h.logoffs = append(h.logoffs, sessionID)
	// Remove the session so a repeat tick is a no-op.
	kept := h.sessions[:0]
	for _, s := range h.sessions {
		if s.ID != sessionID {
			kept = append(kept, s)
		}
	}
	h.sessions = kept
	return nil
}

func (h *fakeHost) CurrentProcessSID() (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.processSIDErr != nil {
		return "", h.processSIDErr
	}
	return h.processSID, nil
}

func (h *fakeHost) EnumerateProcesses(context.Context) ([]HostProcess, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.procsErr != nil {
		return nil, h.procsErr
	}
	out := make([]HostProcess, len(h.procs))
	copy(out, h.procs)
	return out, nil
}

func (h *fakeHost) TerminateProcess(_ context.Context, pid uint32) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.terminateErr != nil {
		return h.terminateErr
	}
	h.eventLog = append(h.eventLog, "terminate")
	h.terminated = append(h.terminated, pid)
	kept := h.procs[:0]
	for _, p := range h.procs {
		if p.PID != pid {
			kept = append(kept, p)
		}
	}
	h.procs = kept
	return nil
}

func (h *fakeHost) FileSHA256(path string) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sha256Calls++
	if h.fileHashes != nil {
		if v, ok := h.fileHashes[strings.ToLower(path)]; ok {
			return v, nil
		}
	}
	return "", fmt.Errorf("no hash for %s", path)
}

func (h *fakeHost) FilePublisher(path string) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.publisherCalls++
	if h.filePubs != nil {
		if v, ok := h.filePubs[strings.ToLower(path)]; ok {
			return v, nil
		}
	}
	return "", nil
}

func (h *fakeHost) FileIdent(path string) (FileIdent, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.fileIdents != nil {
		if v, ok := h.fileIdents[strings.ToLower(path)]; ok {
			return v, nil
		}
	}
	// Stable default so cache hits across ticks when tests omit FileIdent.
	return FileIdent{Size: 1, ModTime: time.Unix(1, 0).UTC()}, nil
}

func (h *fakeHost) NotifySession(_ context.Context, sessionID uint32, title, body string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.notifyErr != nil {
		return h.notifyErr
	}
	h.notifyCalls++
	if h.notifyFailAfter > 0 && h.notifyCalls > h.notifyFailAfter {
		return fmt.Errorf("notify failed after %d", h.notifyFailAfter)
	}
	h.notifications = append(h.notifications, fmt.Sprintf("%d|%s|%s", sessionID, title, body))
	return nil
}

type fakeAPI struct {
	mu     sync.Mutex
	status int
	body   []byte
	gets   int
	err    error
}

func (a *fakeAPI) GetPolicyWithResponse(context.Context, *agentapi.GetPolicyParams, ...agentapi.RequestEditorFn) (*agentapi.GetPolicyResponse, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.gets++
	if a.err != nil {
		return nil, a.err
	}
	status := a.status
	if status == 0 {
		status = http.StatusOK
	}
	return &agentapi.GetPolicyResponse{
		HTTPResponse: &http.Response{StatusCode: status},
		Body:         a.body,
	}, nil
}

type fakeQueue struct {
	mu      sync.Mutex
	batches [][]byte
}

func (q *fakeQueue) StreamID() string { return "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" }

func (q *fakeQueue) EnqueueBuild(build func(streamID string, seq int64, dropped factsq.Dropped) ([]byte, error)) (int64, factsq.Dropped, error) {
	b, err := build(q.StreamID(), 1, factsq.Dropped{})
	if err != nil {
		return 0, factsq.Dropped{}, err
	}
	q.mu.Lock()
	q.batches = append(q.batches, b)
	q.mu.Unlock()
	return 1, factsq.Dropped{}, nil
}

func (q *fakeQueue) lastOK() (ok bool, version int32, title string, n int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	n = len(q.batches)
	if n == 0 {
		return false, 0, "", 0
	}
	var body agentapi.PostFactsRequest
	if err := json.Unmarshal(q.batches[n-1], &body); err != nil {
		return false, 0, "", n
	}
	if len(body.Facts) == 0 {
		return false, 0, "", n
	}
	f := body.Facts[0]
	if f.Data.Ok != nil {
		ok = *f.Data.Ok
	}
	if f.Data.Version != nil {
		version = *f.Data.Version
	}
	if f.Data.Title != nil {
		title = *f.Data.Title
	}
	return ok, version, title, n
}

func (q *fakeQueue) countKind(kind agentapi.DadJokeCommonFactKind) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	n := 0
	for _, raw := range q.batches {
		var body agentapi.PostFactsRequest
		if err := json.Unmarshal(raw, &body); err != nil {
			continue
		}
		for _, f := range body.Facts {
			if f.Kind == kind {
				n++
			}
		}
	}
	return n
}

func (q *fakeQueue) hasTitleContaining(substr string) bool {
	return q.countTitleContaining(substr) > 0
}

func (q *fakeQueue) countTitleContaining(substr string) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	n := 0
	for _, raw := range q.batches {
		var body agentapi.PostFactsRequest
		if err := json.Unmarshal(raw, &body); err != nil {
			continue
		}
		for _, f := range body.Facts {
			if f.Data.Title != nil && strings.Contains(*f.Data.Title, substr) {
				n++
			}
		}
	}
	return n
}

func (q *fakeQueue) lastKind() (kind agentapi.DadJokeCommonFactKind, title string, version int32, ok bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.batches) == 0 {
		return "", "", 0, false
	}
	var body agentapi.PostFactsRequest
	if err := json.Unmarshal(q.batches[len(q.batches)-1], &body); err != nil || len(body.Facts) == 0 {
		return "", "", 0, false
	}
	f := body.Facts[0]
	title = ""
	if f.Data.Title != nil {
		title = *f.Data.Title
	}
	if f.Data.Version != nil {
		version = *f.Data.Version
	}
	return f.Kind, title, version, true
}

func policyBody(version int32, doc map[string]any) []byte {
	raw, err := json.Marshal(map[string]any{
		"version":    version,
		"document":   doc,
		"updated_at": "2026-11-29T00:00:00Z",
	})
	if err != nil {
		panic(err)
	}
	return raw
}

func emptyPolicyDoc() map[string]any {
	return map[string]any{
		"schema":  1,
		"machine": []any{},
		"users":   map[string]any{},
	}
}

func dwordEntry(key, value string, data int) map[string]any {
	return map[string]any{
		"key": key, "value": value, "type": "REG_DWORD", "data": data, "op": "set",
	}
}

func hasACL(h *fakeHost, substr string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, p := range h.acl {
		if strings.Contains(p, substr) {
			return true
		}
	}
	return false
}
