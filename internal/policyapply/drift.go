package policyapply

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/barzoj/dad-joke/gen/go/agentapi"
	"github.com/barzoj/dad-joke/internal/config"
	"github.com/barzoj/dad-joke/internal/gpreg"
	"github.com/barzoj/dad-joke/internal/policy"
)

// defaultDriftInterval is the production compare cadence (KISS: constant, not
// a user-facing config key). Tests inject Loop.DriftInterval or set
// DAD_JOKE_POLICY_DRIFT_INTERVAL_SECONDS for a short E2E wait.
const defaultDriftInterval = 5 * time.Minute

const driftIntervalEnv = "DAD_JOKE_POLICY_DRIFT_INTERVAL_SECONDS"

func (l *Loop) driftInterval() time.Duration {
	if l != nil && l.DriftInterval > 0 {
		return l.DriftInterval
	}
	if l != nil {
		if cfg, err := l.loadConfig(); err == nil && cfg.PolicyDriftIntervalSeconds >= 1 {
			return time.Duration(cfg.PolicyDriftIntervalSeconds) * time.Second
		}
	}
	if s := strings.TrimSpace(os.Getenv(driftIntervalEnv)); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n >= 1 {
			return time.Duration(n) * time.Second
		}
	}
	return defaultDriftInterval
}

func (l *Loop) clock() Clock {
	if l != nil && l.Clock != nil {
		return l.Clock
	}
	return RealClock{}
}

func (l *Loop) safeDrift(ctx context.Context) {
	if err := ctx.Err(); err != nil {
		return
	}
	if err := l.reconcileDrift(ctx); err != nil {
		l.logf("policyapply: drift reconcile failed (continuing): %v", err)
	}
}

// reconcileDrift compares live effective state for our owned entries against
// the manifest (and AppLocker / SAM). On drift it re-applies the current
// desired document via the same expanded (scheduled-aware) path as normal
// apply. Holds l.mu for the write; warn/terminate run outside the mutex.
func (l *Loop) reconcileDrift(ctx context.Context) error {
	l.mu.Lock()

	desired := l.desired.Load()
	applied := l.Applied.Get()
	if desired > applied {
		// Desired bump wins this tick: one serialized apply of the new document.
		now, evals, quotas, err := l.applyDesiredLocked(ctx)
		doc, lastOK := l.appliedDocLocked()
		l.mu.Unlock()
		if err == nil && lastOK && !now.IsZero() {
			if e := l.scheduledEdges(ctx, doc, now, evals, quotas); e != nil {
				l.logf("policyapply: scheduled edges after desired apply: %v", e)
			}
		}
		return err
	}
	if applied == 0 {
		l.mu.Unlock()
		return nil
	}

	man, err := loadManifest(l.host(), l.paths().ManifestPath())
	if err != nil {
		l.mu.Unlock()
		return err
	}
	reasons := l.detectDrift(ctx, man)
	if len(reasons) == 0 {
		l.mu.Unlock()
		return nil
	}

	cfg, err := l.loadConfig()
	if err != nil {
		l.mu.Unlock()
		return err
	}
	backend := strings.TrimSpace(cfg.BackendURL)
	if backend == "" {
		l.mu.Unlock()
		return nil
	}
	client, err := l.NewClient(backend)
	if err != nil {
		l.mu.Unlock()
		return err
	}
	raw, version, status, err := fetchPolicy(ctx, client, cfg)
	if err != nil {
		l.mu.Unlock()
		return err
	}
	if status == http.StatusNotFound {
		l.mu.Unlock()
		return fmt.Errorf("GET /v1/policy: 404 during drift restore")
	}
	if status != http.StatusOK {
		l.mu.Unlock()
		return fmt.Errorf("GET /v1/policy: HTTP %d during drift restore", status)
	}
	doc, err := policy.Decode(raw)
	if err != nil {
		l.mu.Unlock()
		return err
	}
	if version <= 0 {
		version = applied
	}
	l.rememberDocument(doc, raw)
	if err := l.saveAppliedDocument(raw); err != nil {
		l.mu.Unlock()
		return fmt.Errorf("drift persist document: %w", err)
	}
	// One Evaluate(now) for expand + edges — never strip active scheduled/quota
	// rules when still active; converge from actual vs desired.
	now := l.now()
	evals, err := evaluateAllScheduled(doc, now)
	if err != nil {
		l.mu.Unlock()
		return err
	}
	quotas := evaluateAllQuotas(doc, now)
	expanded, err := expandActiveAppLocker(doc, evals, quotas)
	if err != nil {
		l.mu.Unlock()
		return err
	}
	// Stamp only when this apply writes scheduled/quota block rules; never on
	// inactive install/drift (that must not let a converter 8001 satisfy confirm).
	if anyScheduledActive(evals) || anyQuotaActive(quotas) {
		l.markScheduledRulesApplied(time.Now())
	}
	if errs := l.applyDocument(ctx, version, expanded); len(errs) > 0 {
		l.mu.Unlock()
		return fmt.Errorf("drift re-apply: %s", formatElementErrors(errs))
	}
	l.Applied.Set(version)
	l.emitDrift(cfg, version, reasons)
	l.logf("policyapply: drift restored version %d (%s)", version, strings.Join(reasons, "; "))
	l.mu.Unlock()
	if e := l.scheduledEdges(ctx, doc, now, evals, quotas); e != nil {
		l.logf("policyapply: scheduled edges after drift restore: %v", e)
	}
	return nil
}

// applyDesiredLocked fetches and applies desired policy when desired > applied.
// Uses a single Evaluate(now) for expand; returns that snapshot for edges.
// When desired <= applied, returns a fresh eval snapshot for scheduled/quota edges.
// Caller holds Loop.mu.
func (l *Loop) applyDesiredLocked(ctx context.Context) (time.Time, []scheduledBlockEval, []quotaEval, error) {
	desired := l.desired.Load()
	applied := l.Applied.Get()
	if desired <= applied {
		return l.appBlockEvalSnapshotLocked()
	}
	cfg, err := l.loadConfig()
	if err != nil {
		return time.Time{}, nil, nil, err
	}
	backend := strings.TrimSpace(cfg.BackendURL)
	if backend == "" {
		return time.Time{}, nil, nil, nil
	}
	client, err := l.NewClient(backend)
	if err != nil {
		l.emitResult(cfg, applied, false, "client: "+redactErr(err, cfg.Token))
		return time.Time{}, nil, nil, err
	}
	raw, version, status, err := fetchPolicy(ctx, client, cfg)
	if err != nil {
		l.emitResult(cfg, applied, false, redactErr(err, cfg.Token))
		return time.Time{}, nil, nil, err
	}
	if status == http.StatusNotFound {
		l.emitResult(cfg, applied, false, "GET /v1/policy: 404")
		return time.Time{}, nil, nil, nil
	}
	if status != http.StatusOK {
		l.emitResult(cfg, applied, false, fmt.Sprintf("GET /v1/policy: HTTP %d", status))
		return time.Time{}, nil, nil, nil
	}
	doc, err := policy.Decode(raw)
	if err != nil {
		l.emitResult(cfg, applied, false, err.Error())
		return time.Time{}, nil, nil, nil
	}
	if version <= 0 {
		version = desired
	}
	l.rememberDocument(doc, raw)
	if err := l.saveAppliedDocument(raw); err != nil {
		l.emitResult(cfg, applied, false, "persist document: "+err.Error())
		return time.Time{}, nil, nil, nil
	}
	now := l.now()
	evals, err := evaluateAllScheduled(doc, now)
	if err != nil {
		l.emitResult(cfg, applied, false, err.Error())
		return time.Time{}, nil, nil, nil
	}
	quotas := evaluateAllQuotas(doc, now)
	expanded, err := expandActiveAppLocker(doc, evals, quotas)
	if err != nil {
		l.emitResult(cfg, applied, false, err.Error())
		return time.Time{}, nil, nil, nil
	}
	// Stamp only when this apply writes scheduled/quota block rules (active).
	// Inactive install must not stamp — converter 8001s then must not confirm.
	if anyScheduledActive(evals) || anyQuotaActive(quotas) {
		l.markScheduledRulesApplied(time.Now())
	}
	errs := l.applyDocument(ctx, version, expanded)
	if len(errs) > 0 {
		l.emitResult(cfg, applied, false, formatElementErrors(errs))
		return time.Time{}, nil, nil, nil
	}
	l.Applied.Set(version)
	// Warn/terminate run outside Loop.mu (see reconcile / safeEnforcePolicy).
	l.emitResult(cfg, version, true, "")
	l.logf("policyapply: applied version %d", version)
	return now, evals, quotas, nil
}

func (l *Loop) detectDrift(ctx context.Context, man Manifest) []string {
	var reasons []string
	reasons = append(reasons, l.detectRegistryDrift(LiveMachine, "", man.machineOwned(), l.paths().MachinePol())...)
	for sid, owned := range man.Users {
		reasons = append(reasons, l.detectRegistryDrift(LiveUser, sid, fromOwnedJSON(owned), l.paths().UserPol(sid))...)
	}
	reasons = append(reasons, l.detectAppLockerDrift(ctx, man)...)
	reasons = append(reasons, l.detectLogonHoursDrift(man)...)
	return reasons
}

func (l *Loop) detectRegistryDrift(scope LiveScope, sid string, owned []gpreg.Owned, polPath string) []string {
	if len(owned) == 0 {
		return nil
	}
	h := l.host()
	var reasons []string

	polRaw, err := h.ReadFile(polPath)
	var polEntries []gpreg.Entry
	if err == nil {
		polEntries, _ = gpreg.Decode(polRaw)
	}
	polIndex := indexEntries(polEntries)

	checkLive := scope == LiveMachine || (scope == LiveUser && sid != "" && h.HiveLoaded(sid))

	for _, o := range owned {
		e := o.Entry
		if isDeleteInstruction(e) {
			continue
		}
		id := liveID(e)
		polEnt, inPol := polIndex[id]
		if !inPol || !gpreg.Equal(polEnt, e) {
			label := "machine.pol"
			if scope == LiveUser {
				label = "users." + sid + ".pol"
			}
			reasons = append(reasons, fmt.Sprintf("%s %s\\%s", label, e.Key, e.Value))
			continue
		}
		if !checkLive {
			continue
		}
		typ, data, present, err := h.ReadLive(scope, sid, e.Key, e.Value)
		if err != nil {
			label := "machine.live"
			if scope == LiveUser {
				label = "users." + sid + ".live"
			}
			reasons = append(reasons, fmt.Sprintf("%s %s\\%s (read error)", label, e.Key, e.Value))
			continue
		}
		if !present || typ != e.Type || !bytes.Equal(data, e.Data) {
			label := "machine.live"
			if scope == LiveUser {
				label = "users." + sid + ".live"
			}
			reasons = append(reasons, fmt.Sprintf("%s %s\\%s", label, e.Key, e.Value))
		}
	}
	return reasons
}

func (l *Loop) detectAppLockerDrift(ctx context.Context, man Manifest) []string {
	ownedExe := ExtractExePolicyFromOwned(man.machineOwned())
	ownedAppx := ExtractAppxPolicyFromOwned(man.machineOwned())
	if EmptyAppLocker(ownedExe, ownedAppx) {
		return nil
	}
	xml, err := l.host().GetAppLockerPolicyXML(ctx)
	if err != nil {
		return []string{"applocker (read error)"}
	}
	effectiveIDs := appLockerRuleIDsFromXML(xml)
	var missing []string
	for _, id := range OurExeRuleIDs(ownedExe) {
		if _, ok := effectiveIDs[id]; !ok {
			missing = append(missing, id)
		}
	}
	for _, id := range OurExeRuleIDs(ownedAppx) {
		if _, ok := effectiveIDs[id]; !ok {
			missing = append(missing, id)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	return []string{fmt.Sprintf("applocker missing rules %s", strings.Join(missing, ","))}
}

func (l *Loop) detectLogonHoursDrift(man Manifest) []string {
	if len(man.LogonHours) == 0 {
		return nil
	}
	h := l.host()
	var reasons []string
	loc, now := l.location(), l.now()
	for sid, owned := range man.LogonHours {
		curGMT, err := h.GetLogonHours(sid)
		if err != nil {
			reasons = append(reasons, fmt.Sprintf("logon_hours.%s (read error)", sid))
			continue
		}
		wantGMT, err := policy.LocalHoursToGMT(owned.Hours, loc, now)
		if err != nil {
			reasons = append(reasons, fmt.Sprintf("logon_hours.%s (encode error)", sid))
			continue
		}
		if !policy.HoursEqual(curGMT, wantGMT) {
			reasons = append(reasons, fmt.Sprintf("logon_hours.%s", sid))
		}
	}
	return reasons
}

func (l *Loop) emitDrift(cfg config.Config, version int32, reasons []string) {
	if l.Queue == nil {
		return
	}
	title := truncateRunes("restored: "+strings.Join(reasons, "; "), 256)
	ok := true
	l.enqueueFact(cfg, agentapi.FactItem{
		Ts:     l.now().UTC(),
		Kind:   agentapi.PolicyDrift,
		Plugin: pluginName,
		DurS:   0,
		Data: agentapi.FactData{
			Version: &version,
			Ok:      &ok,
			Title:   &title,
		},
	})
}

func indexEntries(ents []gpreg.Entry) map[gpregIdent]gpreg.Entry {
	out := make(map[gpregIdent]gpreg.Entry, len(ents))
	for _, e := range ents {
		out[liveID(e)] = e
	}
	return out
}

func isDeleteInstruction(e gpreg.Entry) bool {
	v := e.Value
	return strings.EqualFold(v, "**delvals.") ||
		strings.EqualFold(v, "**DeleteKeys") ||
		strings.HasPrefix(strings.ToLower(v), "**del.")
}

func exeRuleIDsFromXML(xmlDoc string) map[string]struct{} {
	return collectionRuleIDsFromXML(xmlDoc, srpExeCol)
}

func appLockerRuleIDsFromXML(xmlDoc string) map[string]struct{} {
	out := collectionRuleIDsFromXML(xmlDoc, srpExeCol)
	for id := range collectionRuleIDsFromXML(xmlDoc, srpAppxCol) {
		out[id] = struct{}{}
	}
	return out
}

func collectionRuleIDsFromXML(xmlDoc, colType string) map[string]struct{} {
	out := map[string]struct{}{}
	if strings.TrimSpace(xmlDoc) == "" {
		return out
	}
	for _, frag := range splitRuleFragments(extractCollectionInner(xmlDoc, colType)) {
		id := strings.ToLower(strings.Trim(ruleIDFromFragment(frag), "{}"))
		if id != "" {
			out[id] = struct{}{}
		}
	}
	return out
}

func extractExeInner(xmlDoc string) string {
	return extractCollectionInner(xmlDoc, srpExeCol)
}

func extractCollectionInner(xmlDoc, colType string) string {
	low := strings.ToLower(xmlDoc)
	open := `<rulecollection type="` + strings.ToLower(colType) + `"`
	i := strings.Index(low, open)
	if i < 0 {
		if strings.EqualFold(colType, srpExeCol) {
			// Fallback for Exe-only callers: search any rule fragments.
			return xmlDoc
		}
		return ""
	}
	rest := xmlDoc[i:]
	gt := strings.Index(rest, ">")
	if gt < 0 {
		return ""
	}
	innerStart := gt + 1
	closeTag := "</RuleCollection>"
	j := strings.Index(rest, closeTag)
	if j < 0 {
		j = strings.Index(strings.ToLower(rest), "</rulecollection>")
	}
	if j < 0 || j < innerStart {
		return rest[innerStart:]
	}
	return rest[innerStart:j]
}
