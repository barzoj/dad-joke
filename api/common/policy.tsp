import "@typespec/http";
import "@typespec/openapi";

using TypeSpec.Http;
using TypeSpec.OpenAPI;

/**
 * Shared low-level policy document shapes for AgentAPI and ControlAPI.
 * Each service imports this file; OpenAPI outputs remain independent.
 *
 * The document is Windows desired state only (registry policy entries plus
 * SAM logon hours). Product logic (schedules, quotas, interactive flows) is
 * not part of it. Additional properties are forbidden on every object.
 *
 * Registry keys use backslash separators only (not forward slashes). Matching
 * against the allowlist is case-insensitive; keys are stored as sent.
 * Allowed prefixes (key equals the prefix or is a subkey):
 * Software-Policies and Software-Microsoft-Windows-CurrentVersion-Policies
 * (backslash-separated on the wire). Hive prefixes (HKLM, HKEY_*) and
 * parent-directory path components are rejected.
 *
 * REG_MULTI_SZ empty strings are rejected: MS-GPREG encodes MULTI_SZ as a
 * sequence of NUL-terminated UTF-16 strings ended by an extra NUL, so an
 * empty string is indistinguishable from the terminator.
 *
 * hours is standard base64 (RFC 4648 section 4, not URL-safe) of exactly
 * 21 bytes (168 bits). This contract only validates shape. The agent applies
 * the stored mask as-is against standalone SAM local time: bit 0 = Sunday
 * 00:00–00:59, LSB-first within each byte, through Saturday 23:00–23:59.
 * Wall-clock schedule / DST → mask conversion belongs on ControlAPI when the
 * upper layer writes the mask; it is not performed by the agent.
 *
 * Oversized PUT bodies use the existing global 1 MiB MaxBytesReader and
 * return 413 (payload_too_large); there is no tighter policy-specific
 * size limit.
 */
namespace DadJoke.Common;

/** Document schema version. Only `1` is accepted. */
enum PolicySchema {
  V1: 1,
}

/** MS-GPREG registry value types the document may name. */
enum RegistryValueType {
  REG_SZ: "REG_SZ",
  REG_EXPAND_SZ: "REG_EXPAND_SZ",
  REG_DWORD: "REG_DWORD",
  REG_QWORD: "REG_QWORD",
  REG_MULTI_SZ: "REG_MULTI_SZ",
  REG_BINARY: "REG_BINARY",
}

/** MS-GPREG registry instruction operations. */
enum RegistryOp {
  set: "set",
  delete: "delete",
  delete_vals: "delete_vals",
  delete_keys: "delete_keys",
}

/**
 * One MS-GPREG registry instruction.
 * `value` is the value name; the empty string is the default value (allowed
 * where MS-GPREG allows it). `data` is required for `op=set` and must match
 * `type` (server-side): REG_SZ or REG_EXPAND_SZ string, REG_DWORD 32-bit
 * integer, REG_QWORD integer (JSON number or decimal string), REG_MULTI_SZ
 * list of non-empty strings, REG_BINARY standard base64. For delete ops,
 * `data` may be omitted; if present it must still match `type`.
 */
@friendlyName("PolicyRegistryEntry")
model PolicyRegistryEntry {
  /** Registry key path relative to the hive (backslash-separated). */
  key: string;

  /** Value name; empty string means the key's default value. */
  value: string;

  /** MS-GPREG value type. */
  type: RegistryValueType;

  /**
   * Type-specific payload. Required for `set`; optional for delete ops.
   * Validated server-side against `type`.
   */
  data?: unknown;

  /** Instruction: set a value, or delete a value, values, or subkeys. */
  `op`: RegistryOp;
}

/**
 * One SAM logon-hours assignment. `hours` is standard base64 of 21 bytes.
 */
@friendlyName("LogonHoursEntry")
model LogonHoursEntry {
  /** Windows user SID (not a well-known privileged SID). */
  sid: string;

  /** Standard base64 of exactly 21 bytes (168 bits). */
  hours: string;
}

/**
 * Extra desired-state that is not a Policies registry key.
 * Only `logon_hours` is defined (SAM attribute).
 */
@friendlyName("PolicyExtras")
model PolicyExtras {
  /** Per-SID logon-hour bitfields. */
  logon_hours?: LogonHoursEntry[];
}

/** Registry instructions for one user SID. */
alias PolicyUserEntries = PolicyRegistryEntry[];

/**
 * Typed low-level desired-state document the agent will later apply.
 * `users` maps SID → registry entries. Empty `machine` / `users` and omitted
 * `extras` are valid. Unknown fields are rejected.
 */
@friendlyName("PolicyDocument")
model PolicyDocument {
  /** Schema version; must be 1. */
  schema: PolicySchema;

  /** Machine (HKLM) registry instructions. */
  machine: PolicyRegistryEntry[];

  /** Per-user (HKU SID) registry instructions, keyed by SID. */
  users: Record<PolicyUserEntries>;

  /** Non-registry extras (currently logon hours only). */
  extras?: PolicyExtras;
}

/**
 * Versioned low-level desired-state policy for one machine.
 * Product-level quotas are out of scope.
 */
@friendlyName("MachinePolicy")
model MachinePolicy {
  /** Monotonic policy version (1 on first write). */
  @minValue(1)
  version: int32;

  /** Typed low-level desired-state document. */
  document: PolicyDocument;

  /** When this version was written. */
  updated_at: utcDateTime;
}

/**
 * Control-plane request to create or replace a machine's desired policy.
 * `expected_version` must be 0 for the first write, or equal the current
 * stored version for an update (otherwise 409 Conflict).
 */
@friendlyName("PutMachinePolicyRequest")
model PutMachinePolicyRequest {
  /** Expected current version; 0 creates version 1. */
  @minValue(0)
  expected_version: int32;

  /** Typed low-level desired-state document. */
  document: PolicyDocument;
}
