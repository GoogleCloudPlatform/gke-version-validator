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

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "vv_version.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "vv_strbuf.h"

const char kVvValNotAvailable[] = "N/A";
const char kVvValNil[] = "nil";
const char kVvValUnreachable[] = "N/A (Unreachable)";
const char kVvValDetectedUnknown[] = "Detected (Version Unknown)";

static const char kVvStatusStrMatchValid[] = "MATCH_VALID";
static const char kVvStatusStrMatchRange[] = "MATCH_RANGE";
static const char kVvStatusStrMismatch[] = "MISMATCH";
static const char kVvStatusStrMissing[] = "MISSING";
static const char kVvStatusStrUnreachable[] = "UNREACHABLE";
static const char kVvStatusStrNotSpecified[] = "NOT_SPECIFIED";
static const char kVvStatusStrNodeValidation[] = "NODE_VALIDATION";
static const char kVvStatusStrMinorCompat[] = "MINOR_COMPAT";

static bool is_empty_str(const char* s) { return !s || s[0] == '\0'; }

static bool is_unset_version(const char* s) {
  return is_empty_str(s) || strcmp(s, kVvValNotAvailable) == 0 ||
         strcmp(s, kVvValNil) == 0;
}

// Parses a non-empty string of pure ASCII decimal digits into *out. Rejects
// leading signs ('+'/'-'), whitespace, and values that overflow int64_t.
static bool parse_nonneg_int64(const char* s, int64_t* out) {
  if (is_empty_str(s)) return false;
  uint64_t acc = 0;
  for (const char* p = s; *p != '\0'; ++p) {
    if (*p < '0' || *p > '9') return false;
    uint64_t digit = (uint64_t)(*p - '0');
    if (acc > ((uint64_t)INT64_MAX - digit) / 10) return false;
    acc = acc * 10 + digit;
  }
  *out = (int64_t)acc;
  return true;
}

void vv_extract_version_token(const char* __restrict actual,
                              char* __restrict out, size_t out_size) {
  if (!actual || !out || out_size == 0) return;
  const char* s = strpbrk(actual, "0123456789");
  if (!s) {
    vv_str_copy(out, out_size, actual);
    return;
  }
  size_t len = strspn(s, "0123456789.");
  while (len > 0 && s[len - 1] == '.') --len;
  if (strncmp(s + len, "-gke.", 5) == 0 && s[len + 5] >= '0' &&
      s[len + 5] <= '9') {
    len += 5 + strspn(s + len + 5, "0123456789");
  }
  if (len >= out_size) len = out_size - 1;
  memcpy(out, s, len);
  out[len] = '\0';
}

bool vv_matches_gib_pattern(const char* s) {
  // Avoiding sscanf and derivatives to avoid matching negative numbers and
  // whitespaces.
  if (!s || strncmp(s, "1.", 2) != 0) return false;
  const char* p = s + 2;
  size_t d1 = strspn(p, "0123456789");
  if (d1 == 0 || p[d1] != '.') return false;
  p += d1 + 1;
  size_t d2 = strspn(p, "0123456789");
  if (d2 == 0) return false;
  p += d2;
  return p[strspn(p,
                  "abcdefghijklmnopqrstuvwxyz"
                  "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")] == '\0';
}

size_t vv_parse_version(const char* v_str, VvVersionPart* out_parts,
                        size_t max_parts) {
  if (!v_str || !out_parts || max_parts == 0) return 0;
  if (v_str[0] == 'v') ++v_str;

  char norm[VV_MAX_STR];
  vv_str_copy(norm, sizeof(norm), v_str);

  size_t count = 0;
  char* saveptr = NULL;
  for (char* tok = strtok_r(norm, ".-", &saveptr); tok && count < max_parts;
       tok = strtok_r(NULL, ".-", &saveptr)) {
    VvVersionPart* p = &out_parts[count++];
    if (parse_nonneg_int64(tok, &p->int_val)) {
      p->is_int = true;
      const char* norm_digits = tok;
      while (norm_digits[0] == '0' && norm_digits[1] != '\0') ++norm_digits;
      vv_str_copy(p->str_val, sizeof(p->str_val), norm_digits);
    } else {
      p->is_int = false;
      p->int_val = 0;
      vv_str_copy(p->str_val, sizeof(p->str_val), tok);
    }
  }
  return count;
}

bool vv_compare_versions(const char* v1, VvOperator op, const char* v2) {
  VvVersionPart p1[VV_MAX_PARTS];
  VvVersionPart p2[VV_MAX_PARTS];
  size_t n1 = vv_parse_version(v1 ? v1 : "", p1, VV_MAX_PARTS);
  size_t n2 = vv_parse_version(v2 ? v2 : "", p2, VV_MAX_PARTS);
  size_t max_len = (n1 > n2) ? n1 : n2;

  static const VvVersionPart kZeroPart = {true, 0, "0"};
  int res = 0;
  for (size_t idx = 0; idx < max_len; ++idx) {
    const VvVersionPart* a = (idx < n1) ? &p1[idx] : &kZeroPart;
    const VvVersionPart* b = (idx < n2) ? &p2[idx] : &kZeroPart;

    if (a->is_int && b->is_int) {
      if (a->int_val != b->int_val) {
        res = (a->int_val < b->int_val) ? -1 : 1;
        break;
      }
    } else {
      int cmp = strcmp(a->str_val, b->str_val);
      if (cmp != 0) {
        res = (cmp < 0) ? -1 : 1;
        break;
      }
    }
  }

  switch (op) {
    case kVvOpEq:
      return res == 0;
    case kVvOpGe:
      return res >= 0;
    case kVvOpLe:
      return res <= 0;
    case kVvOpGt:
      return res > 0;
    case kVvOpLt:
      return res < 0;
    case kVvOpNe:
      return res != 0;
    default:
      return false;
  }
}

bool vv_version_in_range(const char* actual, const VvRangeSpec* valid_range) {
  if (!actual || !valid_range || is_empty_str(valid_range->version)) {
    return false;
  }
  char ver[VV_MAX_STR];
  vv_extract_version_token(actual, ver, sizeof(ver));

  if (is_empty_str(valid_range->end_version)) {
    VvOperator op = valid_range->op;
    switch (op) {
      case kVvOpEq:
      case kVvOpGe:
      case kVvOpLe:
      case kVvOpGt:
      case kVvOpLt:
      case kVvOpNe:
        break;
      default:
        op = kVvOpGe;
        break;
    }
    return vv_compare_versions(ver, op, valid_range->version);
  }

  VvOperator right_op =
      (valid_range->op == kVvOpRangeRightExclusive) ? kVvOpLt : kVvOpLe;
  return vv_compare_versions(ver, kVvOpGe, valid_range->version) &&
         vv_compare_versions(ver, right_op, valid_range->end_version);
}

const char* vv_match_status_str(VvMatchStatus status) {
  switch (status) {
    case kVvStatusMatchValid:
      return kVvStatusStrMatchValid;
    case kVvStatusMatchRange:
      return kVvStatusStrMatchRange;
    case kVvStatusMismatch:
      return kVvStatusStrMismatch;
    case kVvStatusMissing:
      return kVvStatusStrMissing;
    case kVvStatusUnreachable:
      return kVvStatusStrUnreachable;
    case kVvStatusNotSpecified:
      return kVvStatusStrNotSpecified;
    case kVvStatusNodeValidation:
      return kVvStatusStrNodeValidation;
    case kVvStatusMinorCompat:
      return kVvStatusStrMinorCompat;
    default:
      return kVvStatusStrMismatch;
  }
}

VvMatchStatus vv_get_match_status(VvMatchPolicy policy, const char* expected_in,
                                  VvProbeState actual_state,
                                  const char* actual_version,
                                  const VvRangeSpec* valid_range) {
  const char* expected =
      !is_empty_str(expected_in) ? expected_in : kVvValNotAvailable;
  const bool exp_unset = is_unset_version(expected);
  const bool has_range = valid_range && !is_empty_str(valid_range->version);

  switch (actual_state) {
    case kVvProbeUnreachable:
      return kVvStatusUnreachable;
    case kVvProbeDetectedUnknown:
      return (exp_unset && !has_range) ? kVvStatusNotSpecified
                                       : kVvStatusMatchValid;
    case kVvProbeMissing:
      return exp_unset ? kVvStatusMatchValid : kVvStatusMissing;
    case kVvProbeNotApplicable:
      return exp_unset ? kVvStatusMatchValid : kVvStatusMismatch;
    case kVvProbeValid:
      break;
    default:
      return exp_unset ? kVvStatusMatchValid : kVvStatusMismatch;
  }

  if (is_empty_str(actual_version)) {
    return exp_unset ? kVvStatusMatchValid : kVvStatusMismatch;
  }

  // Neither the spec nor the platform constrains this component, so a
  // discovered value cannot be wrong. Calling it MISMATCH flagged, for
  // example, every node's Mellanox firmware on platforms that do not pin one.
  if (exp_unset && !has_range) {
    return kVvStatusNotSpecified;
  }

  switch (policy) {
    case kVvPolicyDriverGeOrRange:
      if (!exp_unset) {
        if (strcmp(actual_version, expected) == 0) return kVvStatusMatchValid;
        if (vv_compare_versions(actual_version, kVvOpGe, expected) ||
            (has_range && vv_version_in_range(actual_version, valid_range))) {
          return kVvStatusMatchRange;
        }
        return kVvStatusMismatch;
      }
      break;

    case kVvPolicySubstringOrRange:
      if (!exp_unset && strstr(actual_version, expected) != NULL) {
        return kVvStatusMatchValid;
      }
      break;

    case kVvPolicyExactOrRange:
    default:
      if (!exp_unset && strcmp(expected, actual_version) == 0) {
        return kVvStatusMatchValid;
      }
      break;
  }

  return (has_range && vv_version_in_range(actual_version, valid_range))
             ? kVvStatusMatchRange
             : kVvStatusMismatch;
}

void vv_format_expected_display(const char* __restrict expected_in,
                                const VvRangeSpec* valid_range,
                                VvMatchStatus status, char* __restrict out_buf,
                                size_t out_size) {
  const char* expected =
      !is_empty_str(expected_in) ? expected_in : kVvValNotAvailable;
  if (!valid_range || is_empty_str(valid_range->version)) {
    vv_str_copy(out_buf, out_size, expected);
    return;
  }

  if (status == kVvStatusNodeValidation || status == kVvStatusUnreachable) {
    vv_str_copy(out_buf, out_size, expected);
    return;
  }

  // The concrete expectation is shown only when the discovered value matched
  // it exactly. Otherwise the range is what the value was judged against: a
  // MISMATCH with a range means the value fell outside the whole range, and
  // printing one pinned version from the spec instead suggested that only
  // that exact version was acceptable.
  if (!is_unset_version(expected) && status == kVvStatusMatchValid) {
    vv_str_copy(out_buf, out_size, expected);
    return;
  }

  VvStrBuf b;
  vv_buf_init(&b, out_buf, out_size);
  if (!is_empty_str(valid_range->end_version)) {
    vv_buf_append(&b, "[");
    vv_buf_append(&b, valid_range->version);
    vv_buf_append(&b, ", ");
    vv_buf_append(&b, valid_range->end_version);
    vv_buf_append(&b,
                  (valid_range->op == kVvOpRangeRightExclusive) ? ")" : "]");
    return;
  }

  const char* prefix = ">=";
  switch (valid_range->op) {
    case kVvOpGt:
      prefix = ">";
      break;
    case kVvOpLe:
      prefix = "<=";
      break;
    case kVvOpLt:
      prefix = "<";
      break;
    case kVvOpEq:
      prefix = "==";
      break;
    case kVvOpNe:
      prefix = "!=";
      break;
    default:
      prefix = ">=";
      break;
  }
  vv_buf_append(&b, prefix);
  vv_buf_append(&b, " ");
  vv_buf_append(&b, valid_range->version);
}
