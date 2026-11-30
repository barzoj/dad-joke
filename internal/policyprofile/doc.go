// Package policyprofile is the product-global builtin policy profile
// (blueprint) catalog: named compositions of policycatalog definition
// settings, seeded as data (source=builtin), with validation that reuses
// policycatalog.Emit (and therefore policy.Validate).
//
// Child-specific params use assignment-time placeholders ($CHILD_SID,
// $EXE_SHA256). Validation substitutes fixture values then calls Emit —
// no duplicated params schema logic. Tenant CRUD is out of scope.
package policyprofile
