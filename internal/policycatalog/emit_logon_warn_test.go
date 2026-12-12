package policycatalog_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/barzoj/dad-joke/internal/policy"
	"github.com/barzoj/dad-joke/internal/policycatalog"
)

func TestEmit_LogonHours_WarnMinutesDefaultAndRange(t *testing.T) {
	t.Parallel()
	base := map[string]any{
		"sid": childSID,
		"allowed": []any{
			map[string]any{"days": []any{"mo"}, "start_hour": 8, "end_hour": 20},
		},
	}

	raw, err := policycatalog.Emit(policycatalog.IDLogonHours, base)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := policy.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if doc.LogonHours[0].WarnMinutes != 10 {
		t.Fatalf("default warn_minutes=%d want 10", doc.LogonHours[0].WarnMinutes)
	}
	var probe map[string]any
	if err := json.Unmarshal(raw, &probe); err != nil {
		t.Fatal(err)
	}
	hours := probe["extras"].(map[string]any)["logon_hours"].([]any)[0].(map[string]any)
	if hours["warn_minutes"] != float64(10) {
		t.Fatalf("compiled warn_minutes=%v want 10", hours["warn_minutes"])
	}

	withZero := cloneMap(base)
	withZero["warn_minutes"] = 0
	raw0, err := policycatalog.Emit(policycatalog.IDLogonHours, withZero)
	if err != nil {
		t.Fatal(err)
	}
	doc0, err := policy.Decode(raw0)
	if err != nil {
		t.Fatal(err)
	}
	if doc0.LogonHours[0].WarnMinutes != 0 {
		t.Fatalf("warn_minutes=0 got %d", doc0.LogonHours[0].WarnMinutes)
	}

	with60 := cloneMap(base)
	with60["warn_minutes"] = 60
	if _, err := policycatalog.Emit(policycatalog.IDLogonHours, with60); err != nil {
		t.Fatal(err)
	}

	with61 := cloneMap(base)
	with61["warn_minutes"] = 61
	_, err = policycatalog.Emit(policycatalog.IDLogonHours, with61)
	if err == nil || !strings.Contains(err.Error(), "warn_minutes") {
		t.Fatalf("want warn_minutes range error, got %v", err)
	}

	withNeg := cloneMap(base)
	withNeg["warn_minutes"] = -1
	_, err = policycatalog.Emit(policycatalog.IDLogonHours, withNeg)
	if err == nil || !strings.Contains(err.Error(), "warn_minutes") {
		t.Fatalf("want warn_minutes rejection, got %v", err)
	}
}

func TestBuiltins_LogonHoursSchemaHasWarnMinutes(t *testing.T) {
	t.Parallel()
	for _, d := range policycatalog.Builtins() {
		if d.ID != policycatalog.IDLogonHours {
			continue
		}
		var schema map[string]any
		if err := json.Unmarshal(d.ParamsSchema, &schema); err != nil {
			t.Fatal(err)
		}
		props := schema["properties"].(map[string]any)
		wm, ok := props["warn_minutes"].(map[string]any)
		if !ok {
			t.Fatal("params_schema missing warn_minutes")
		}
		if wm["minimum"] != float64(0) || wm["maximum"] != float64(60) || wm["default"] != float64(10) {
			t.Fatalf("warn_minutes schema=%v", wm)
		}
		return
	}
	t.Fatal("builtin:logon_hours not found")
}

func cloneMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
