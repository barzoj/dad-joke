package policyprofile_test

import (
	"context"
	"reflect"
	"sort"
	"testing"

	"github.com/barzoj/dad-joke/internal/policycatalog"
	"github.com/barzoj/dad-joke/internal/policyprofile"
	"github.com/barzoj/dad-joke/internal/store"
	"github.com/barzoj/dad-joke/internal/store/memory"
)

func memoryStore(t *testing.T) *memory.Store {
	t.Helper()
	return memory.New()
}

func TestSeed_Idempotent(t *testing.T) {
	t.Parallel()
	st := memoryStore(t)
	ctx := context.Background()
	if _, err := policyprofile.Seed(ctx, st); err != nil {
		t.Fatal(err)
	}
	first, err := st.Profiles().List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	assertExactBuiltinIDs(t, profileIDs(first))
	if _, err := policyprofile.Seed(ctx, st); err != nil {
		t.Fatal(err)
	}
	second, err := st.Profiles().List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(profileIDs(first), profileIDs(second)) {
		t.Fatalf("second seed changed ids: %v vs %v", profileIDs(first), profileIDs(second))
	}
	assertExactBuiltinIDs(t, profileIDs(second))
}

func TestSeeded_EachValidatesAndEmits(t *testing.T) {
	t.Parallel()
	// AC2: each seeded builtin validates against the catalog and would emit
	// after substituting a test SID/hash — pure check, no machine write.
	for _, p := range policyprofile.Builtins() {
		t.Run(p.ID, func(t *testing.T) {
			t.Parallel()
			if err := policyprofile.ValidateProfile(&p); err != nil {
				t.Fatalf("validate: %v", err)
			}
			for i, s := range p.Settings {
				// builtin:games_evening intentionally omits rules (parent fills via
				// override). ValidateProfile already emit-checks with a fixture rule.
				if s.DefinitionID == policycatalog.IDAppLockerBlockAppsScheduled {
					if _, hasRules := s.Params["rules"]; !hasRules {
						continue
					}
				}
				resolved := policyprofile.ResolveParams(s.Params, policyprofile.FixtureChildSID, policyprofile.FixtureExeSHA256)
				raw, err := policycatalog.Emit(s.DefinitionID, resolved)
				if err != nil {
					t.Fatalf("setting[%d] emit: %v", i, err)
				}
				if len(raw) == 0 {
					t.Fatal("empty emit")
				}
			}
		})
	}
}

func TestBuiltinIDs_MatchExpected(t *testing.T) {
	t.Parallel()
	got := append([]string(nil), policyprofile.BuiltinIDs()...)
	sort.Strings(got)
	want := append([]string(nil), policyprofile.ExpectedBuiltinIDs...)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ids=%v want %v", got, want)
	}
}

func profileIDs(profiles []store.Profile) []string {
	out := make([]string, len(profiles))
	for i, p := range profiles {
		out[i] = p.ID
	}
	sort.Strings(out)
	return out
}

func assertExactBuiltinIDs(t *testing.T, got []string) {
	t.Helper()
	want := append([]string(nil), policyprofile.ExpectedBuiltinIDs...)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ids=%v want %v", got, want)
	}
}
