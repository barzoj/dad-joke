// Package policyapply is the LocalSystem policy reconciler.
//
// It is a dumb, idempotent applier of a T-25 PolicyDocument: merge MS-GPREG
// Registry.pol, bump GPT.INI version words, and (when a user hive is loaded)
// write live HKU\<SID> Policies keys. Ordinary machine[] SrpV2 Exe entries are
// also reconciled into effective AppLocker on Pro/Server (AppIDSvc +
// Set-AppLockerPolicy), with a mandatory flush on teardown. extras.logon_hours
// is applied to the local SAM (net user /times + ADSI LoginHours read) and Active/Disc sessions outside
// the mask are ended with WTSLogoffSession (never WTSDisconnectSession; never
// AutoLogon / LogonUser to create a session). The session agent never applies
// policy. Firewall, Home-edition AppLocker emulation, and non-Exe collections
// beyond the Exe safety baseline are out of scope.
package policyapply
