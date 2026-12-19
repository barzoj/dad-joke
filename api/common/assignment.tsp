import "@typespec/http";
import "@typespec/openapi";
import "./policy.tsp";
import "./profiles.tsp";

using TypeSpec.Http;
using TypeSpec.OpenAPI;

/**
 * Machine policy assignment: which blueprints (+ definition-level overrides)
 * compile into the stored T-25 PolicyDocument. This is a port of the GPO
 * model (catalog → profile → compiled Registry.pol-equivalent → agent).
 *
 * Placeholder values for `$CHILD_SID` / `$EXE_SHA256` live in `vars`.
 * Overrides use the same `{definition_id, state, params}` shape as profile
 * settings — never raw registry keys. Weekly app-block schedules ride in
 * compiled `extras.scheduled_app_blocks` (agent-local evaluation). Daily
 * app quotas ride in `extras.daily_app_quotas` with server-stamped
 * `blocked_date` / `warn_date`. Plugin gates are out of scope.
 */
namespace DadJoke.Common;

/**
 * Assignment-time placeholder bindings. Keys are `CHILD_SID` and/or
 * `EXE_SHA256` (no `$` prefix). Values must pass the same SID / 64-hex
 * sha256 checks as catalog Emit. Any placeholder left unbound in a
 * referenced profile → 400 and nothing is written.
 */
@friendlyName("AssignmentVars")
model AssignmentVars {
  /** Standard-user child SID substituted for `$CHILD_SID`. */
  CHILD_SID?: string;

  /** SHA-256 file hash (optional `0x` + 64 hex) for `$EXE_SHA256`. */
  EXE_SHA256?: string;
}

/**
 * One machine's blueprint assignment. Compiles to the sole writer of that
 * machine's `policies` document.
 */
@friendlyName("Assignment")
model Assignment {
  /** Machine id (UUIDv4). */
  @format("uuid")
  machine_id: string;

  /** Monotonic assignment version (1 on first write). Always bumps on write. */
  @minValue(1)
  version: int32;

  /** Ordered profile ids (builtins today). Empty is valid (open / no restriction). */
  profile_ids: string[];

  /**
   * Definition-level overrides applied after profiles. Same shape as
   * ProfileSetting — never a registry key.
   */
  overrides: ProfileSetting[];

  /** Placeholder bindings for referenced profiles. */
  vars: AssignmentVars;

  /** When this assignment version was written. */
  updated_at: utcDateTime;
}

/**
 * Create or replace a machine's assignment. Compiles via the pure resolver
 * and writes the resulting PolicyDocument (unless `preview` is true).
 * `expected_version` 0 creates version 1; mismatch → 409.
 */
@friendlyName("PutAssignmentRequest")
model PutAssignmentRequest {
  /** Expected current assignment version; 0 creates version 1. */
  @minValue(0)
  expected_version: int32;

  /** Ordered profile ids to assign. */
  profile_ids: string[];

  /** Definition-level overrides (after profiles). */
  overrides?: ProfileSetting[];

  /** Placeholder bindings (`CHILD_SID`, `EXE_SHA256`). */
  vars?: AssignmentVars;

  /**
   * When true, return the compiled document that would be written and write
   * nothing (assignment and policies versions unchanged).
   */
  preview?: boolean;
}

/**
 * Result of a successful assign (or preview). On preview, `assignment` is
 * the would-be assignment at `expected_version+1` (or 1) and `policy` is the
 * document that would be stored — neither is persisted.
 */
@friendlyName("AssignPolicyResult")
model AssignPolicyResult {
  /** Assignment after write (or would-be on preview). */
  assignment: Assignment;

  /** Compiled T-25 document version after write (or would-be on preview). */
  policy: MachinePolicy;

  /** True when this call wrote nothing. */
  preview: boolean;
}

/**
 * Provenance of a compiled policy document (assignment + profile versions).
 */
@friendlyName("PolicySourceRev")
model PolicySourceRev {
  /** Assignment version used to compile. */
  @minValue(1)
  assignment_version: int32;

  /** Profile id → version map used to compile. */
  profile_versions: Record<int32>;
}

/**
 * Desired vs applied policy status for one machine.
 */
@friendlyName("PolicyStatus")
model PolicyStatus {
  /** Machine id. */
  @format("uuid")
  machine_id: string;

  /** Desired compiled policy version (0 if never assigned). */
  @minValue(0)
  desired_version: int32;

  /** Applied version from the latest heartbeat (0 if never applied). */
  @minValue(0)
  applied_version: int32;

  /** Assignment version when present. */
  assignment_version?: int32;

  /** Provenance of the desired document when present. */
  source_rev?: PolicySourceRev;

  /** Latest `policy.result` fact summary when present. */
  last_result?: PolicyFactSummary;

  /** Latest `policy.drift` fact summary when present. */
  last_drift?: PolicyFactSummary;

  /**
   * Scheduled app-block status derived from the compiled document and the
   * machine's latest heartbeat time zone (empty when no scheduled blocks).
   */
  scheduled_blocks?: ScheduledBlockStatus[];

  /**
   * Daily app-quota status from assignment params, today's fg usage, and
   * durable quota stamps (empty when no daily quotas are assigned).
   */
  daily_app_quotas?: DailyAppQuotaStatus[];
}

/**
 * One daily app quota's usage/status view for policy-status / MCP.
 */
@friendlyName("DailyAppQuotaStatus")
model DailyAppQuotaStatus {
  /** Target child SID. */
  sid: string;

  /** Configured daily limit in minutes. */
  @minValue(1)
  limit_minutes: int32;

  /** Foreground seconds consumed today against this quota's rules. */
  @minValue(0)
  used_seconds: int64;

  /** Seconds remaining before exhaustion (0 when exhausted). */
  @minValue(0)
  remaining_seconds: int64;

  /**
   * Optional day-of-week filter (su|mo|…|sa). Omitted means every day.
   */
  days?: string[];

  /** Warning threshold in minutes (0 = off). */
  @minValue(0)
  warn_minutes: int32;

  /** ok | warning | exhausted | inactive_day */
  state: "ok" | "warning" | "exhausted" | "inactive_day";

  /** Machine-local blocked day (YYYY-MM-DD) when exhausted; omitted otherwise. */
  @pattern("^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
  blocked_date?: string;

  /** Machine-local calendar date used for evaluation (YYYY-MM-DD). */
  @pattern("^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
  local_date: string;
}

/**
 * One scheduled app block's active/next-transition view for policy-status.
 */
@friendlyName("ScheduledBlockStatus")
model ScheduledBlockStatus {
  /** Target child SID. */
  sid: string;

  /** Whether a blocked window covers "now" in the machine's local zone. */
  active: boolean;

  /** Next active↔inactive boundary (RFC 3339 UTC) when known. */
  next_transition_at?: utcDateTime;

  /** Next window start (RFC 3339 UTC) when known. */
  next_start_at?: utcDateTime;

  /** Warning instant (next_start_at - warn_minutes) when in the future. */
  warn_at?: utcDateTime;
}

/** Compact view of a policy.result / policy.drift fact. */
@friendlyName("PolicyFactSummary")
model PolicyFactSummary {
  /** Fact timestamp (agent ts). */
  ts: utcDateTime;

  /** Optional document version from fact data. */
  version?: int32;

  /** Optional ok flag (policy.result). */
  ok?: boolean;

  /** Optional title / error text. */
  title?: string;
}
