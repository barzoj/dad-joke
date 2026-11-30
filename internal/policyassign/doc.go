// Package policyassign is the control-plane service that writes machine
// assignments and compiles them into policies via policyresolve.
//
// Preview never writes. policies.version bumps only when the compiled
// document's semantic content changes; assignment.version always bumps
// on a successful non-preview write. Fan-out recompiles machines that
// reference a changed builtin profile after seed.
package policyassign
