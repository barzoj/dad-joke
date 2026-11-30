import "@typespec/http";
import "@typespec/openapi";

using TypeSpec.Http;
using TypeSpec.OpenAPI;

/**
 * Product-global policy profiles (blueprints): named compositions of
 * catalog definition settings. Builtins are data (`source=builtin`), not
 * code. Assignment compiles profiles (+ overrides) into a T-25 document
 * via the pure resolver (see assignment.tsp).
 *
 * Child-specific params (SID, exe hash) use assignment-time placeholders
 * (`$CHILD_SID`, `$EXE_SHA256`) validated by substituting fixtures and
 * calling catalog Emit (which calls policy.Validate). Tenant CRUD is not
 * part of the current design — builtins only.
 */
namespace DadJoke.Common;

/** Who authored the profile. Only `builtin` is seeded today. */
enum ProfileSource {
  builtin: "builtin",
}

/** Whether a setting is active when the profile is assigned later. */
enum ProfileSettingState {
  enabled: "enabled",
  disabled: "disabled",
}

/**
 * One setting inside a profile. References a catalog `definition_id` only —
 * there is no registry `key` field; inventing keys is impossible by type.
 */
@friendlyName("ProfileSetting")
model ProfileSetting {
  /** Catalog definition id (e.g. `builtin:logon_hours`). */
  definition_id: string;

  /** enabled | disabled. */
  state: ProfileSettingState;

  /**
   * Emit params for the definition. May include assignment-time placeholders
   * `$CHILD_SID` / `$EXE_SHA256` for values known only per child.
   */
  params: Record<unknown>;
}

/**
 * One product-global profile (blueprint). No tenant_id for builtins.
 */
@friendlyName("Profile")
model Profile {
  /** Stable profile id (e.g. `builtin:school_hours`). */
  id: string;

  /** Origin of the profile. */
  source: ProfileSource;

  /** Short human-readable name. */
  name: string;

  /** Longer description of what the blueprint does. */
  description: string;

  /**
   * Document version. Builtins seed at version 1; tenant optimistic
   * concurrency is out of scope while only builtins exist.
   */
  @minValue(1)
  version: int32;

  /** Ordered settings (must be non-empty; each validates via catalog Emit). */
  settings: ProfileSetting[];

  /**
   * Builtin seed revision. Upsert by id replaces when import_rev differs;
   * identical rev is a no-op (idempotent startup seed).
   */
  @minValue(1)
  import_rev: int32;
}

/** Wrapper so MCP structuredContent is always a JSON object. */
@friendlyName("ProfileList")
model ProfileList {
  /** Matching profiles (empty list is `[]`, never null). */
  profiles: Profile[];
}
