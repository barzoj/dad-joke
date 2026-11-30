import "@typespec/http";
import "@typespec/openapi";

using TypeSpec.Http;
using TypeSpec.OpenAPI;

/**
 * Product-global policy definition catalog (bricks).
 * Definitions have no tenant_id: the same builtins are visible to every
 * authenticated ControlAPI / MCP caller. Nobody invents registry keys —
 * keys exist only as the emit of a known definition.
 *
 * This contract covers list/get/search of definitions. Compiling profiles
 * and assigning them to machines is out of scope (later tickets).
 */
namespace DadJoke.Common;

/** Who authored the definition. Only `builtin` is seeded today. */
enum PolicyDefinitionSource {
  builtin: "builtin",
}

/**
 * Registry / SAM class the definition primarily targets.
 * `machine` → HKLM / SrpV2 machine[]; `user` → per-SID users / logon hours;
 * `both` when a definition legitimately spans both.
 */
enum PolicyDefinitionClass {
  machine: "machine",
  user: "user",
  both: "both",
}

/**
 * One product-global policy definition (catalog brick).
 * `params_schema` is a JSON Schema object describing Emit params.
 * `emits` names the PolicyDocument sections the emit writes
 * (e.g. `["users"]`, `["machine"]`, `["extras.logon_hours"]`).
 */
@friendlyName("PolicyDefinition")
model PolicyDefinition {
  /** Stable definition id (e.g. `builtin:logon_hours`). */
  id: string;

  /** Origin of the definition. */
  source: PolicyDefinitionSource;

  /** Primary class of OS primitive the emit targets. */
  `class`: PolicyDefinitionClass;

  /** Short human-readable name for search/list UIs. */
  display_name: string;

  /** Longer explanation of what the brick does when applied. */
  explain: string;

  /** JSON Schema object for Emit params (validated server-side on emit). */
  params_schema: Record<unknown>;

  /** PolicyDocument sections this definition's emit writes. */
  emits: string[];

  /**
   * Builtin seed revision. Upsert by id replaces when import_rev differs;
   * identical rev is a no-op (idempotent startup seed).
   */
  @minValue(1)
  import_rev: int32;
}

/** Wrapper so MCP structuredContent is always a JSON object. */
@friendlyName("PolicyDefinitionList")
model PolicyDefinitionList {
  /** Matching definitions (empty list is `[]`, never null). */
  definitions: PolicyDefinition[];
}
