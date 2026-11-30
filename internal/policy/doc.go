// Package policy validates the versioned PolicyDocument contract.
//
// Encoding choices (T-25):
//
//   - Registry keys are backslash-separated and stored as sent. Forward
//     slashes are rejected; case is not rewritten. Matching against the
//     allowlist is case-insensitive.
//   - Allowed key prefixes: Software\Policies and
//     Software\Microsoft\Windows\CurrentVersion\Policies (exact or subkey).
//   - REG_MULTI_SZ empty strings are rejected. MS-GPREG encodes MULTI_SZ as
//     NUL-terminated UTF-16 strings ended by an extra NUL, so an empty
//     string is indistinguishable from the terminator.
//   - hours is standard base64 (RFC 4648 §4), not URL-safe, of exactly 21
//     bytes (168 bits). Validate checks shape only; Decode yields the mask.
//     Bit layout (agent apply): bit 0 = Sunday 00:00–00:59 local wall-clock
//     on a standalone SAM, LSB-first within each byte through Saturday 23:00.
//     Writers set those local hours directly; no timezone/DST conversion.
//   - Additional properties are forbidden on the document and nested objects.
//   - PUT bodies over the existing 1 MiB MaxBytesReader limit return 413;
//     there is no tighter policy-specific size cap.
package policy
