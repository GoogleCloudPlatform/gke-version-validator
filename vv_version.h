/*
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef _VV_VERSION_H_
#define _VV_VERSION_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "vv_strbuf.h"

#ifdef __cplusplus
extern "C" {
#endif

// Maximum number of dot/dash-separated segments a version string is split
// into. Segments beyond this are ignored by vv_parse_version.
#define VV_MAX_PARTS 12

// Maximum length of a single version segment (including NUL). Version segments
// are short tokens such as "535", "gke", or "1001000".
#define VV_MAX_PART_STR 32

// One segment of a parsed version string. A segment that is entirely decimal
// digits compares numerically; anything else compares lexically.
typedef struct {
  bool is_int;
  int64_t int_val;
  char str_val[VV_MAX_PART_STR];
} VvVersionPart;

// Comparison or range operator on a component version.
typedef enum {
  kVvOpUnspecified = 0,
  kVvOpLt = 1,                   // <
  kVvOpLe = 2,                   // <=
  kVvOpEq = 3,                   // ==
  kVvOpGe = 4,                   // >=
  kVvOpGt = 5,                   // >
  kVvOpNe = 6,                   // !=
  kVvOpRangeRightExclusive = 7,  // [version, end_version)
  kVvOpRangeInclusive = 8,       // [version, end_version]
} VvOperator;

// A constraint on a single component's version.
//
// Borrows `version` and `end_version`; the caller must ensure the pointed-to
// strings (typically from a VvPlatformRangeEntry in a VvSpecRegistry) outlive
// the VvRangeSpec. When `end_version` is non-NULL and non-empty, the spec
// denotes the interval [version, end_version], half-open if `op` is
// kVvOpRangeRightExclusive.
typedef struct {
  VvOperator op;
  const char* version;
  const char* end_version;
} VvRangeSpec;

// Parses a version string into up to max_parts segments. Returns part count.
// A single leading 'v' is stripped. '.' and '-' both separate segments.
size_t vv_parse_version(const char* v_str, VvVersionPart* out_parts,
                        size_t max_parts);

// Compares two version strings with `op` (kVvOpEq, kVvOpGe, kVvOpLe, kVvOpGt,
// kVvOpLt, kVvOpNe). Preserves mixed int/str lexical fallback semantics: two
// segments compare numerically only when both are integral, otherwise
// lexically. Missing trailing segments are treated as 0, so "1.2" equals
// "1.2.0".
bool vv_compare_versions(const char* v1, VvOperator op, const char* v2);

// Checks whether actual version satisfies valid_range. The version token is
// first extracted from `actual` with vv_extract_version_token, so decorated
// strings such as "NVIDIA 535.104.05" are accepted.
bool vv_version_in_range(const char* actual, const VvRangeSpec* valid_range);

// Extracts the leading dotted-numeric token from a decorated version string,
// preserving a trailing "-gke.N" suffix. Falls back to copying `actual`
// verbatim when it contains no digit at all.
void vv_extract_version_token(const char* __restrict actual,
                              char* __restrict out, size_t out_size);

// Reports whether s looks like a GIB (GPUDirect-TCPX/RDMA) version, i.e.
// "1.<int>.<int>" optionally followed by an alphanumeric/underscore/dash tag.
bool vv_matches_gib_pattern(const char* s);

// Canonical display strings for unset or non-version probe states.
// Branch on VvProbeState (or compare content with strcmp) rather than
// comparing char* pointers.
extern const char kVvValNotAvailable[];
extern const char kVvValNil[];
extern const char kVvValUnreachable[];
extern const char kVvValDetectedUnknown[];

// Outcome of comparing a discovered component against a version vector spec
// and optional platform range.
typedef enum {
  kVvStatusMatchValid = 0,
  kVvStatusMatchRange,
  kVvStatusMismatch,
  kVvStatusMissing,
  kVvStatusUnreachable,
  kVvStatusNotSpecified,
  kVvStatusNodeValidation,
  kVvStatusMinorCompat,
} VvMatchStatus;

// Returns the Table 1 display string for `status`.
const char* vv_match_status_str(VvMatchStatus status);

// Discovery outcome for a single probed component. Set by vv_probe so
// vv_get_match_status can classify missing, unreachable, and unversioned
// components by enum rather than by substring-matching display text.
typedef enum {
  kVvProbeNotApplicable = 0,  // Absent or not applicable ("N/A", "N/A (...)").
  kVvProbeValid,              // Version string discovered (e.g. "580.95.05").
  kVvProbeDetectedUnknown,    // Artifact present, version unknown.
  kVvProbeMissing,            // Required artifact absent ("MISSING (...)").
  kVvProbeUnreachable,        // Probe source unreachable ("N/A (Unreachable)").
} VvProbeState;

// Component-specific comparison rule used by vv_get_match_status when both an
// expected version and a discovered version are present.
typedef enum {
  // Exact match on `expected` yields kVvStatusMatchValid; otherwise
  // `valid_range` is checked for kVvStatusMatchRange.
  kVvPolicyExactOrRange = 0,
  // GPU driver rule: exact match yields kVvStatusMatchValid; any version >=
  // `expected` (or within `valid_range`) yields kVvStatusMatchRange.
  kVvPolicyDriverGeOrRange,
  // Container / SM-architecture rule: substring containment of `expected` in
  // `actual_version` yields kVvStatusMatchValid; otherwise `valid_range` is
  // checked.
  kVvPolicySubstringOrRange,
} VvMatchPolicy;

// Evaluates a discovered component (`actual_state` + `actual_version`) against
// `expected` and `valid_range` under `policy`.
// kVvStatusNotSpecified means neither `expected` nor `valid_range` constrains
// the component, so the discovered value is informational.
VvMatchStatus vv_get_match_status(VvMatchPolicy policy, const char* expected,
                                  VvProbeState actual_state,
                                  const char* actual_version,
                                  const VvRangeSpec* valid_range);

// Formats the expected version or range string for Table 1 display. The
// concrete expectation is shown for an exact kVvStatusMatchValid (and for
// kVvStatusNodeValidation / kVvStatusUnreachable); any other status shows the
// range, if there is one.
void vv_format_expected_display(const char* __restrict expected,
                                const VvRangeSpec* valid_range,
                                VvMatchStatus status, char* __restrict out_buf,
                                size_t out_size);

#ifdef __cplusplus
}  // extern "C"
#endif

#endif  // _VV_VERSION_H_
