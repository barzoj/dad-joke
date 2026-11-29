package server_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/barzoj/dad-joke/internal/server"
	"github.com/barzoj/dad-joke/internal/store"
	"github.com/barzoj/dad-joke/internal/store/memory"
	"github.com/google/uuid"
)

func listFacts(t *testing.T, base, bearer, machineID string, q url.Values) (int, []byte) {
	t.Helper()
	u := base + "/v1/machines/" + machineID + "/facts"
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	code, _, raw := doJSON(t, http.MethodGet, u, bearer, nil)
	return code, raw
}

type factListResp struct {
	Facts []struct {
		TS      time.Time `json:"ts"`
		Kind    string    `json:"kind"`
		Plugin  string    `json:"plugin"`
		DurS    int32     `json:"dur_s"`
		Exe     *string   `json:"exe"`
		Pid     *int32    `json:"pid"`
		Title   *string   `json:"title"`
		Path    *string   `json:"path"`
		Version *int32    `json:"version"`
		Ok      *bool     `json:"ok"`
	} `json:"facts"`
	NextCursor *string `json:"next_cursor"`
}

func decodeFactList(t *testing.T, raw []byte) factListResp {
	t.Helper()
	var out factListResp
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode: %v body=%s", err, raw)
	}
	return out
}

func titleOf(f factListResp, i int) string {
	if i < 0 || i >= len(f.Facts) {
		return "<missing>"
	}
	if f.Facts[i].Title == nil {
		return ""
	}
	return *f.Facts[i].Title
}

func postFgFact(t *testing.T, base, agent, machineID, streamID string, seq int64, ts time.Time, title string, idle int32) {
	t.Helper()
	body := map[string]any{
		"machine_id": machineID, "stream_id": streamID, "seq": seq,
		"sent_at": ts.UTC().Format(time.RFC3339Nano), "time_zone": "UTC", "utc_offset_minutes": 0,
		"facts": []any{
			map[string]any{
				"ts": ts.UTC().Format(time.RFC3339Nano), "kind": "fg.sample", "plugin": "p", "dur_s": 60,
				"data": map[string]any{
					"exe": "msedge.exe", "pid": 7, "title": title, "idle_s": idle,
					"path": `C:\Program Files\msedge.exe`,
				},
			},
		},
	}
	code, ack, raw := postFactsMap(t, base, agent, body)
	if code != http.StatusOK || ack["duplicate"] == true {
		t.Fatalf("post fg fact status=%d ack=%v body=%s", code, ack, raw)
	}
}

func TestListFacts_HappyPathTitles(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	st := memory.New()
	_, pat := seedTenantPAT(t, st, "lf-hp-"+uuid.NewString()[:8])
	base := startTestServer(t, st, server.Config{Clock: fixedClock(now)})
	agent := createAgentToken(t, base, pat)
	machineID := uuid.NewString()
	_ = enrollMachine(t, base, agent, machineID, "UTC", 0)
	streamID := uuid.NewString()

	rune256 := strings.Repeat("あ", 256)
	if utf8.RuneCountInString(rune256) != 256 {
		t.Fatal("fixture")
	}
	cases := []struct {
		seq   int64
		ts    time.Time
		title string
	}{
		{1, now.Add(-3 * time.Minute), "msedge.exe — 🎮 video - YouTube"},
		{2, now.Add(-2 * time.Minute), rune256},
		{3, now.Add(-1 * time.Minute), ""},
	}
	for _, c := range cases {
		postFgFact(t, base, agent, machineID, streamID, c.seq, c.ts, c.title, 0)
	}

	code, raw := listFacts(t, base, pat, machineID, url.Values{
		"from": {now.Add(-4 * time.Minute).Format(time.RFC3339)},
		"to":   {now.Format(time.RFC3339)},
		"kind": {"fg.sample"},
	})
	if code != http.StatusOK {
		t.Fatalf("status=%d body=%s", code, raw)
	}
	page := decodeFactList(t, raw)
	if len(page.Facts) != 3 {
		t.Fatalf("facts=%d body=%s", len(page.Facts), raw)
	}
	if page.NextCursor != nil {
		t.Fatalf("next_cursor=%v", page.NextCursor)
	}
	for i, c := range cases {
		if titleOf(page, i) != c.title {
			t.Fatalf("fact[%d] title=%q want %q", i, titleOf(page, i), c.title)
		}
		if page.Facts[i].Kind != "fg.sample" {
			t.Fatalf("kind=%q", page.Facts[i].Kind)
		}
		if page.Facts[i].Exe == nil || *page.Facts[i].Exe != "msedge.exe" {
			t.Fatalf("exe=%v", page.Facts[i].Exe)
		}
	}
}

func TestListFacts_TimeRangeAndValidation(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	st := memory.New()
	_, pat := seedTenantPAT(t, st, "lf-tr-"+uuid.NewString()[:8])
	base := startTestServer(t, st, server.Config{Clock: fixedClock(now)})
	agent := createAgentToken(t, base, pat)
	machineID := uuid.NewString()
	_ = enrollMachine(t, base, agent, machineID, "UTC", 0)
	streamID := uuid.NewString()

	boundary := now.Add(-time.Minute)
	postFgFact(t, base, agent, machineID, streamID, 1, boundary, "on-from", 0)
	postFgFact(t, base, agent, machineID, streamID, 2, now, "on-to", 0)

	// from inclusive, to exclusive
	code, raw := listFacts(t, base, pat, machineID, url.Values{
		"from": {boundary.Format(time.RFC3339Nano)},
		"to":   {now.Format(time.RFC3339Nano)},
	})
	if code != http.StatusOK {
		t.Fatalf("status=%d %s", code, raw)
	}
	page := decodeFactList(t, raw)
	if len(page.Facts) != 1 || titleOf(page, 0) != "on-from" {
		t.Fatalf("boundary page=%+v body=%s", page, raw)
	}

	// from >= to → 400
	code, raw = listFacts(t, base, pat, machineID, url.Values{
		"from": {now.Format(time.RFC3339)},
		"to":   {now.Format(time.RFC3339)},
	})
	if code != http.StatusBadRequest {
		t.Fatalf("from==to want 400 got %d %s", code, raw)
	}
	code, raw = listFacts(t, base, pat, machineID, url.Values{
		"from": {now.Format(time.RFC3339)},
		"to":   {boundary.Format(time.RFC3339)},
	})
	if code != http.StatusBadRequest {
		t.Fatalf("from>to want 400 got %d %s", code, raw)
	}

	// invalid RFC 3339 → 400
	code, raw = listFacts(t, base, pat, machineID, url.Values{
		"from": {"yesterday"},
		"to":   {now.Format(time.RFC3339)},
	})
	if code != http.StatusBadRequest {
		t.Fatalf("bad from want 400 got %d %s", code, raw)
	}

	// missing from/to → 400
	code, raw = listFacts(t, base, pat, machineID, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("missing from/to want 400 got %d %s", code, raw)
	}
	code, raw = listFacts(t, base, pat, machineID, url.Values{"from": {boundary.Format(time.RFC3339)}})
	if code != http.StatusBadRequest {
		t.Fatalf("missing to want 400 got %d %s", code, raw)
	}
}

func TestListFacts_KindFilterUnknownEmpty(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	st := memory.New()
	_, pat := seedTenantPAT(t, st, "lf-kind-"+uuid.NewString()[:8])
	base := startTestServer(t, st, server.Config{Clock: fixedClock(now)})
	agent := createAgentToken(t, base, pat)
	machineID := uuid.NewString()
	_ = enrollMachine(t, base, agent, machineID, "UTC", 0)
	postFgFact(t, base, agent, machineID, uuid.NewString(), 1, now.Add(-time.Minute), "t", 0)

	code, raw := listFacts(t, base, pat, machineID, url.Values{
		"from": {now.Add(-time.Hour).Format(time.RFC3339)},
		"to":   {now.Format(time.RFC3339)},
		"kind": {"no.such.kind"},
	})
	if code != http.StatusOK {
		t.Fatalf("status=%d %s", code, raw)
	}
	page := decodeFactList(t, raw)
	if page.Facts == nil || len(page.Facts) != 0 {
		t.Fatalf("want empty facts, got %+v", page)
	}
	if page.NextCursor != nil {
		t.Fatalf("next_cursor=%v", page.NextCursor)
	}
}

func TestListFacts_PaginationCursorEqualTS(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	st := memory.New()
	_, pat := seedTenantPAT(t, st, "lf-page-"+uuid.NewString()[:8])
	base := startTestServer(t, st, server.Config{Clock: fixedClock(now)})
	agent := createAgentToken(t, base, pat)
	machineID := uuid.NewString()
	_ = enrollMachine(t, base, agent, machineID, "UTC", 0)
	streamID := uuid.NewString()
	sameTS := now.Add(-time.Minute)
	for i := 1; i <= 5; i++ {
		postFgFact(t, base, agent, machineID, streamID, int64(i), sameTS, fmt.Sprintf("t%d", i), 0)
	}

	for _, bad := range []string{"0", "101"} {
		code, raw := listFacts(t, base, pat, machineID, url.Values{
			"from":  {now.Add(-time.Hour).Format(time.RFC3339)},
			"to":    {now.Format(time.RFC3339)},
			"limit": {bad},
		})
		if code != http.StatusBadRequest {
			t.Fatalf("limit=%s want 400 got %d %s", bad, code, raw)
		}
	}
	code, raw := listFacts(t, base, pat, machineID, url.Values{
		"from":  {now.Add(-time.Hour).Format(time.RFC3339)},
		"to":    {now.Format(time.RFC3339)},
		"limit": {"1"},
	})
	if code != http.StatusOK {
		t.Fatalf("limit=1 %d %s", code, raw)
	}
	page1 := decodeFactList(t, raw)
	if len(page1.Facts) != 1 || page1.NextCursor == nil || *page1.NextCursor == "" {
		t.Fatalf("page1=%+v", page1)
	}

	code, raw = listFacts(t, base, pat, machineID, url.Values{
		"from":   {now.Add(-time.Hour).Format(time.RFC3339)},
		"to":     {now.Format(time.RFC3339)},
		"limit":  {"100"},
		"cursor": {*page1.NextCursor},
	})
	if code != http.StatusOK {
		t.Fatalf("page2 %d %s", code, raw)
	}
	page2 := decodeFactList(t, raw)
	if len(page2.Facts) != 4 {
		t.Fatalf("page2 len=%d", len(page2.Facts))
	}
	seen := map[string]bool{titleOf(page1, 0): true}
	for i := range page2.Facts {
		tit := titleOf(page2, i)
		if seen[tit] {
			t.Fatalf("duplicate title %q across pages", tit)
		}
		seen[tit] = true
	}
	if len(seen) != 5 {
		t.Fatalf("seen=%v", seen)
	}

	code, raw = listFacts(t, base, pat, machineID, url.Values{
		"from":   {now.Add(-time.Hour).Format(time.RFC3339)},
		"to":     {now.Format(time.RFC3339)},
		"cursor": {"not-a-cursor"},
	})
	if code != http.StatusBadRequest {
		t.Fatalf("bad cursor want 400 got %d %s", code, raw)
	}
}

func TestListFacts_EmptyAuthTenantRetention(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	st := memory.New()
	tenantA, patA := seedTenantPAT(t, st, "lf-a-"+uuid.NewString()[:8])
	_, patB := seedTenantPAT(t, st, "lf-b-"+uuid.NewString()[:8])
	base := startTestServer(t, st, server.Config{
		Clock:              fixedClock(now),
		FactsRetentionDays: 7,
	})
	agentA := createAgentToken(t, base, patA)
	machineID := uuid.NewString()
	_ = enrollMachine(t, base, agentA, machineID, "UTC", 0)

	// Empty result for enrolled machine with no facts in range.
	code, raw := listFacts(t, base, patA, machineID, url.Values{
		"from": {now.Add(-time.Hour).Format(time.RFC3339)},
		"to":   {now.Format(time.RFC3339)},
	})
	if code != http.StatusOK {
		t.Fatalf("empty %d %s", code, raw)
	}
	page := decodeFactList(t, raw)
	if page.Facts == nil || len(page.Facts) != 0 || page.NextCursor != nil {
		t.Fatalf("empty page=%+v body=%s", page, raw)
	}

	// Unknown machine → 404
	code, raw = listFacts(t, base, patA, uuid.NewString(), url.Values{
		"from": {now.Add(-time.Hour).Format(time.RFC3339)},
		"to":   {now.Format(time.RFC3339)},
	})
	if code != http.StatusNotFound {
		t.Fatalf("unknown machine want 404 got %d %s", code, raw)
	}

	// Other tenant → 404 (no leak)
	code, raw = listFacts(t, base, patB, machineID, url.Values{
		"from": {now.Add(-time.Hour).Format(time.RFC3339)},
		"to":   {now.Format(time.RFC3339)},
	})
	if code != http.StatusNotFound {
		t.Fatalf("cross-tenant want 404 got %d %s", code, raw)
	}
	if strings.Contains(string(raw), tenantA) {
		t.Fatalf("leaked tenant id in body=%s", raw)
	}

	// Unauthenticated → 401
	code, raw = listFacts(t, base, "", machineID, url.Values{
		"from": {now.Add(-time.Hour).Format(time.RFC3339)},
		"to":   {now.Format(time.RFC3339)},
	})
	if code != http.StatusUnauthorized {
		t.Fatalf("unauth want 401 got %d %s", code, raw)
	}

	// Retention: fact with old ts_server is not returned.
	oldTS := now.Add(-10 * 24 * time.Hour)
	_, err := st.Facts().InsertBatch(t.Context(), []store.Fact{{
		TenantID: tenantA, MachineID: machineID, StreamID: uuid.NewString(),
		Seq: 99, Idx: 0, TS: oldTS, TSServer: oldTS,
		Kind: "fg.sample", Plugin: "p", DurS: 1,
		Data:     json.RawMessage(`{"exe":"old.exe","pid":1,"title":"expired","idle_s":0}`),
		TimeZone: "UTC", SentAt: oldTS,
	}})
	if err != nil {
		t.Fatal(err)
	}
	code, raw = listFacts(t, base, patA, machineID, url.Values{
		"from": {oldTS.Add(-time.Hour).Format(time.RFC3339)},
		"to":   {now.Format(time.RFC3339)},
	})
	if code != http.StatusOK {
		t.Fatalf("retention list %d %s", code, raw)
	}
	page = decodeFactList(t, raw)
	if len(page.Facts) != 0 {
		t.Fatalf("expired facts returned: %+v", page)
	}
}

func TestListFacts_PolicyResultAndDrift(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	st := memory.New()
	_, pat := seedTenantPAT(t, st, "lf-pol-"+uuid.NewString()[:8])
	base := startTestServer(t, st, server.Config{Clock: fixedClock(now)})
	agent := createAgentToken(t, base, pat)
	machineID := uuid.NewString()
	_ = enrollMachine(t, base, agent, machineID, "UTC", 0)

	code, _, raw := postFactsMap(t, base, agent, map[string]any{
		"machine_id": machineID, "stream_id": uuid.NewString(), "seq": 1,
		"sent_at": now.Format(time.RFC3339), "time_zone": "UTC", "utc_offset_minutes": 0,
		"facts": []any{
			map[string]any{
				"ts": now.Format(time.RFC3339), "kind": "policy.result", "plugin": "p", "dur_s": 0,
				"data": map[string]any{"version": 3, "ok": true},
			},
			map[string]any{
				"ts": now.Format(time.RFC3339), "kind": "policy.drift", "plugin": "p", "dur_s": 0,
				"data": map[string]any{"version": 3},
			},
		},
	})
	if code != http.StatusOK {
		t.Fatalf("ingest %d %s", code, raw)
	}

	from := now.Add(-time.Minute).Format(time.RFC3339)
	to := now.Add(time.Minute).Format(time.RFC3339)
	code, raw = listFacts(t, base, pat, machineID, url.Values{
		"from": {from}, "to": {to}, "kind": {"policy.result"},
	})
	if code != http.StatusOK {
		t.Fatalf("list result %d %s", code, raw)
	}
	page := decodeFactList(t, raw)
	if len(page.Facts) != 1 || page.Facts[0].Kind != "policy.result" {
		t.Fatalf("result page=%+v", page)
	}
	if page.Facts[0].DurS != 0 || page.Facts[0].Version == nil || *page.Facts[0].Version != 3 {
		t.Fatalf("result fields=%+v", page.Facts[0])
	}
	if page.Facts[0].Ok == nil || !*page.Facts[0].Ok {
		t.Fatalf("ok=%v", page.Facts[0].Ok)
	}

	code, raw = listFacts(t, base, pat, machineID, url.Values{
		"from": {from}, "to": {to}, "kind": {"policy.drift"},
	})
	if code != http.StatusOK {
		t.Fatalf("list drift %d %s", code, raw)
	}
	page = decodeFactList(t, raw)
	if len(page.Facts) != 1 || page.Facts[0].Kind != "policy.drift" {
		t.Fatalf("drift page=%+v", page)
	}
	if page.Facts[0].Version == nil || *page.Facts[0].Version != 3 {
		t.Fatalf("drift version=%v", page.Facts[0].Version)
	}
}
