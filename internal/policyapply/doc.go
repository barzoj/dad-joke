// Package policyapply is the LocalSystem policy reconciler.
//
// It is a dumb, idempotent applier of a T-25 PolicyDocument: merge MS-GPREG
// Registry.pol, bump GPT.INI version words, and (when a user hive is loaded)
// write live HKU\<SID> Policies keys. Ordinary machine[] SrpV2 Exe entries are
// also reconciled into effective AppLocker on Pro/Server (AppIDSvc +
// Set-AppLockerPolicy), with a mandatory flush on teardown. extras.logon_hours
// is applied to the local SAM via NetUserGetInfo/NetUserSetInfo (single API;
// Get returns raw GMT; Set converts local→GMT; equal-skip/drift compare GMT;
// removal always writes) and Active/Disc sessions outside the mask are ended with
// WTSLogoffSession (never WTSDisconnectSession; never AutoLogon / LogonUser
// to create a session).
//
// On a fixed interval (default 5 minutes; override via Loop.DriftInterval or
// DAD_JOKE_POLICY_DRIFT_INTERVAL_SECONDS) the same serialized apply path
// compares live effective state for our owned entries (registry .pol + live
// HKLM/HKU when loaded, AppLocker Exe rule IDs, SAM logon hours) against the
// manifest. On drift it re-applies the current desired document and emits one
// policy.drift fact; clean ticks emit nothing. Foreign entries are ignored.
// Registry/AppLocker drift never logs anyone off; only the hours-vs-now rule may.
//
// The session agent never applies policy. Firewall, Home-edition AppLocker
// emulation, and non-Exe collections beyond the Exe safety baseline are out of scope.
package policyapply
