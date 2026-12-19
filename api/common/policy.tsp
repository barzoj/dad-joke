import "@typespec/http";
import "@typespec/openapi";

using TypeSpec.Http;
using TypeSpec.OpenAPI;

/**
 * Shared low-level policy document shapes for AgentAPI and ControlAPI.
 * Each service imports this file; OpenAPI outputs remain independent.
 *
 * The document is desired state for the agent: registry policy entries, SAM
 * logon hours, optional scheduled AppLocker block contracts the agent
 * evaluates locally, and server-stamped daily app quotas (`blocked_date` /
 * `warn_date`) the agent enforces offline. Interactive product flows stay
 * out of it. Additional properties are forbidden on every object.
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
 * 21 bytes (168 bits). This contract only validates shape. Bits are the
 * target machine's local wall-clock: bit 0 = Sunday 00:00–00:59, LSB-first
 * within each byte, through Saturday 23:00–23:59. Writers set those local
 * hours directly; the agent applies the stored mask as-is (no timezone or
 * DST conversion).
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
 * One AppLocker Exe condition set (hash and/or publisher and/or path).
 * At least one of sha256, publisher, path is required. Path-only under a
 * user-writable root is rejected (same rules as builtin:applocker.block_exe).
 * Optional `binary_name` narrows a FilePublisherCondition (requires `publisher`);
 * default / omitted is `"*"` (any binary from that publisher).
 */
@friendlyName("AppLockerExeRule")
model AppLockerExeRule {
  /** SHA256 FileHash Data (optional 0x + 64 hex). */
  sha256?: string;

  /** AppLocker PublisherName (Authenticode subject). */
  publisher?: string;

  /**
   * Optional AppLocker BinaryName for a publisher rule (default `"*"`).
   * Requires `publisher`. Use `"*"` or a clean executable filename (e.g. `cs2.exe`).
   */
  binary_name?: string;

  /** Optional FilePathCondition; must not be user-writable as the only condition. */
  path?: string;

  /** Optional SourceFileName for hash rules. */
  source_file_name?: string;
}

/**
 * One weekly blocked window in machine-local wall-clock time (minute precision).
 * `start`/`end` are `HH:MM`. When start > end the window crosses midnight onto
 * the next calendar day. Days use su|mo|tu|we|th|fr|sa.
 */
@friendlyName("ScheduledBlockWindow")
model ScheduledBlockWindow {
  /** Weekdays this window starts on. */
  days: string[];

  /** Local start time HH:MM (inclusive). */
  start: string;

  /** Local end time HH:MM (exclusive). */
  end: string;
}

/**
 * Scheduled AppLocker Exe block contract. The agent evaluates `blocked` in
 * machine-local time, applies the same SrpV2 Exe rules as block_exe while a
 * window is active (with the T-27 allow baseline), warns `warn_minutes` before
 * start, and terminates matching processes in the target SID's session at start.
 */
@friendlyName("ScheduledAppBlock")
model ScheduledAppBlock {
  /** Target standard-user SID. */
  sid: string;

  /** AppLocker Exe conditions to deny while a window is active. */
  rules: AppLockerExeRule[];

  /** Weekly blocked windows (local wall-clock). */
  blocked: ScheduledBlockWindow[];

  /** Minutes before window start to show a session warning (default 10). */
  @minValue(0)
  warn_minutes?: int32;
}

/**
 * Server-computed daily AppLocker quota contract. The control plane accounts
 * usage and stamps `blocked_date` / `warn_date` (YYYY-MM-DD, machine-local);
 * the agent enforces the stamp offline and auto-expires it at local midnight.
 * Limit minutes and day-of-week filters stay in the assignment — not here.
 */
@friendlyName("DailyAppQuota")
model DailyAppQuota {
  /** Target standard-user SID. */
  sid: string;

  /** AppLocker Exe conditions that share one daily quota pool. */
  rules: AppLockerExeRule[];

  /** Minutes before exhaustion to show a one-time session warning (default 10). */
  @minValue(0)
  warn_minutes?: int32;

  /**
   * Machine-local calendar day (YYYY-MM-DD) when the quota is exhausted.
   * Omitted when not exhausted for the current local day.
   */
  @pattern("^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
  blocked_date?: string;

  /**
   * Machine-local calendar day (YYYY-MM-DD) when a warning was triggered.
   * Omitted when no warning is active for the current local day.
   */
  @pattern("^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
  warn_date?: string;
}

/**
 * Extra desired-state that is not a Policies registry key.
 * `logon_hours` is a SAM attribute; `scheduled_app_blocks` is an agent-local
 * schedule contract that synthesizes AppLocker Exe while active;
 * `daily_app_quotas` carries server-stamped daily quota blocks for the agent.
 */
@friendlyName("PolicyExtras")
model PolicyExtras {
  /** Per-SID logon-hour bitfields. */
  logon_hours?: LogonHoursEntry[];

  /** Scheduled AppLocker Exe blocks (evaluated on the agent). */
  scheduled_app_blocks?: ScheduledAppBlock[];

  /** Daily AppLocker quotas (server-accounted; agent enforces blocked_date). */
  daily_app_quotas?: DailyAppQuota[];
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

  /** Non-registry extras (logon hours, scheduled app blocks, daily quotas). */
  extras?: PolicyExtras;
}

/**
 * Versioned low-level desired-state policy for one machine.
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
 * Raw ControlAPI PUT of a PolicyDocument is removed: the sole writer is the
 * assignment resolver (see assignment.tsp). MachinePolicy remains the read
 * shape for ControlAPI GET and AgentAPI GET.
 */
