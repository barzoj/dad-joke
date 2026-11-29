// Package policyapply is the LocalSystem Administrative Templates reconciler.
//
// It is a dumb, idempotent applier of a T-25 PolicyDocument: merge MS-GPREG
// Registry.pol, bump GPT.INI version words, and (when a user hive is loaded)
// write live HKU\<SID> Policies keys. The session agent never applies policy.
// extras.logon_hours is ignored (T-28). AppLocker, logon hours, firewall, and
// a Home-edition apply path are out of scope.
package policyapply
