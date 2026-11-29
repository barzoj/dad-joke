// Package policyapply is the LocalSystem policy reconciler.
//
// It is a dumb, idempotent applier of a T-25 PolicyDocument: merge MS-GPREG
// Registry.pol, bump GPT.INI version words, and (when a user hive is loaded)
// write live HKU\<SID> Policies keys. Ordinary machine[] SrpV2 Exe entries are
// also reconciled into effective AppLocker on Pro/Server (AppIDSvc +
// Set-AppLockerPolicy), with a mandatory flush on teardown. The session agent
// never applies policy. extras.logon_hours is ignored (T-28). Firewall,
// Home-edition AppLocker emulation, and non-Exe collections beyond the Exe
// safety baseline are out of scope.
package policyapply
