// Package policyresolve is the pure assignment → PolicyDocument compiler.
//
// It has no store and no clock. Callers load profiles and pass them in.
// Disabled settings use policycatalog disabled emit; enabled settings use
// Emit. Placeholder substitution uses policyprofile.ResolveParams with
// assignment vars. Conflicts on the same registry/hours slot from two
// profile settings (without an override) fail closed.
package policyresolve
