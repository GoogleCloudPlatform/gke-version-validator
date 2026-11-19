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

// Rendering of the version vector validation report.
//
// This file is a pure function of its two inputs: a spec registry and a
// snapshot of the discovered system. It performs no I/O and no discovery, so
// unit tests can pin the exact rendered bytes against synthetic registries. Anything that needs to touch the node belongs in the probe side
// (vv_validator.c), not here.
//
// NO HEAP, NO STDIO STREAMS: this is reached from an open() interceptor on an
// arbitrary workload thread. All formatting goes through vv_strbuf into
// caller-owned storage. Do not introduce malloc or anything that takes a stdio
// stream lock.
#include "vv_report.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "vv_spec.h"
#include "vv_strbuf.h"
#include "vv_system.h"
#include "vv_version.h"

// Maximum distinct values collapsed into a single tree cell, e.g. the GPU
// driver or NCCL versions behind one "(v1, v2, ...)" label. If more than
// VV_MAX_SET_VALS distinct versions collapse into one cell, the newest
// VV_MAX_SET_VALS are kept and the report warns that older ones were omitted.
#define VV_MAX_SET_VALS 16

// Table 1 column widths. Expected and Actual are minimums: vv_render_report()
// widens either to fit its longest cell. With fixed widths, a long value --
// e.g. a GKE range such as "[1.34.9-gke.1001000, 1.36.2-gke.1000000]", or
// "Unknown (<GPU model name>)" -- pushed the rest of its row out of line.
enum {
  kVvComponentColWidth = 22,
  kVvExpectedColMinWidth = 26,
  kVvActualColMinWidth = 32,
  kVvStatusColWidth = 18,
  kVvColSeparatorWidth = 3,  // " | "
};

// Width of the rendered report's rule lines and centred header text when every
// Table 1 cell fits its column's minimum width (107).
static const size_t kTableWidth =
    kVvComponentColWidth + kVvExpectedColMinWidth + kVvActualColMinWidth +
    kVvStatusColWidth + 3 * kVvColSeparatorWidth;

// ---------------------------------------------------------------------------
// Column partition
// ---------------------------------------------------------------------------
//
// Every column is either a static constraint (identical across all supported
// vectors for the platform, so it is printed once above the tree) or a dynamic
// one (it varies, so it becomes a level of the tree). The two lists below must
// partition the enum; the asserts that follow are what keeps them honest when
// someone adds a column.

static const VvColumn kStaticCols[] = {
    kVvColTargetSmArch,
    kVvColAsapd,
    kVvColGvnic,
    kVvColMlxFirmware,
};

// Order here is the nesting order of the tree, outermost level first. It is
// chosen for readability of the output, not to match the enum.
static const VvColumn kDynCols[] __attribute__((unused)) = {
    kVvColGke,
    kVvColGpuDriver,
    kVvColCuda,
    kVvColNetPlugin,
    kVvColNccl,
    kVvColPytorchContainer,
    kVvColUnrestrictedContainer,
    kVvColJax,
    kVvColLibtpu,
};

static const VvColumn kGpuTableCols[] = {
    kVvColGpuDriver,
    kVvColCuda,
    kVvColNccl,
    kVvColPytorchContainer,
    kVvColUnrestrictedContainer,
    kVvColTargetSmArch,
    kVvColNetPlugin,
    kVvColGke,
    kVvColAsapd,
    kVvColGvnic,
    kVvColMlxFirmware,
};

static const VvColumn kGpuDynCols[] = {
    kVvColGke,
    kVvColGpuDriver,
    kVvColCuda,
    kVvColNetPlugin,
    kVvColNccl,
    kVvColPytorchContainer,
    kVvColUnrestrictedContainer,
};

static const VvColumn kTpuTableCols[] = {
    kVvColJax,
    kVvColLibtpu,
    kVvColGke,
};

static const VvColumn kTpuDynCols[] = {
    kVvColGke,
    kVvColJax,
    kVvColLibtpu,
};

#define VV_NUM_STATIC_COLS (sizeof(kStaticCols) / sizeof(kStaticCols[0]))
#define VV_NUM_DYN_COLS (sizeof(kDynCols) / sizeof(kDynCols[0]))
#define VV_NUM_GPU_TABLE_COLS \
  (sizeof(kGpuTableCols) / sizeof(kGpuTableCols[0]))
#define VV_NUM_GPU_DYN_COLS (sizeof(kGpuDynCols) / sizeof(kGpuDynCols[0]))
#define VV_NUM_GPU_SCORED_COLS 8u
#define VV_NUM_TPU_TABLE_COLS \
  (sizeof(kTpuTableCols) / sizeof(kTpuTableCols[0]))
#define VV_NUM_TPU_DYN_COLS (sizeof(kTpuDynCols) / sizeof(kTpuDynCols[0]))
#define VV_NUM_TPU_SCORED_COLS 3u

#define VV_COL_BIT(c) (1u << (unsigned)(c))
#define VV_STATIC_COL_MASK                                    \
  (VV_COL_BIT(kVvColTargetSmArch) | VV_COL_BIT(kVvColAsapd) | \
   VV_COL_BIT(kVvColGvnic) | VV_COL_BIT(kVvColMlxFirmware))
#define VV_DYN_COL_MASK                                                  \
  (VV_COL_BIT(kVvColGke) | VV_COL_BIT(kVvColGpuDriver) |                 \
   VV_COL_BIT(kVvColCuda) | VV_COL_BIT(kVvColNetPlugin) |                \
   VV_COL_BIT(kVvColNccl) | VV_COL_BIT(kVvColPytorchContainer) |         \
   VV_COL_BIT(kVvColUnrestrictedContainer) | VV_COL_BIT(kVvColJax) |     \
   VV_COL_BIT(kVvColLibtpu))

_Static_assert((VV_STATIC_COL_MASK & VV_DYN_COL_MASK) == 0,
               "A column may not be both a static constraint and a tree "
               "level.");
_Static_assert((VV_STATIC_COL_MASK | VV_DYN_COL_MASK) ==
                   (VV_COL_BIT(kVvNumColumns) - 1u),
               "Every column must appear in exactly one of kStaticCols / "
               "kDynCols; a new column was added without classifying it.");
_Static_assert(VV_NUM_STATIC_COLS + VV_NUM_DYN_COLS == (size_t)kVvNumColumns,
               "kStaticCols / kDynCols contain a duplicate entry.");
_Static_assert(VV_SCORED_COLUMN_COUNT <= (size_t)kVvNumColumns,
               "Scored columns must be a prefix of the column enum.");


// ---------------------------------------------------------------------------
// Small ordered string set, used to collapse equivalent specs
// ---------------------------------------------------------------------------

typedef struct {
  const char* items[VV_MAX_SET_VALS];
  size_t count;
} VvStrSet;

// Compares two version strings in version order (so "12.8" sorts before "12.10"
// and "580.95.05" before "580.126.09"), falling back to strcmp as a
// deterministic tie-breaker.
static int vv_cmp_version_str(const char* a, const char* b) {
  if (!a) a = "";
  if (!b) b = "";
  if (vv_compare_versions(a, kVvOpLt, b)) return -1;
  if (vv_compare_versions(a, kVvOpGt, b)) return 1;
  return strcmp(a, b);
}

// Adds val to the set, keeping it sorted in-place without calling qsort (which
// can allocate on the heap in glibc). If the set is already full, keeps the
// VV_MAX_SET_VALS newest versions (evicting items[0] when val is newer) and
// returns false so callers accumulate the overflow into the tree's
// incompleteness warning.
static bool vv_set_add(VvStrSet* s, const char* val) {
  if (!val || val[0] == '\0') val = kVvValNil;
  for (size_t i = 0; i < s->count; ++i) {
    if (strcmp(s->items[i], val) == 0) return true;
  }
  if (s->count >= VV_MAX_SET_VALS) {
    if (vv_cmp_version_str(val, s->items[0]) > 0) {
      size_t pos = 0;
      while (pos + 1 < s->count &&
             vv_cmp_version_str(val, s->items[pos + 1]) > 0) {
        s->items[pos] = s->items[pos + 1];
        ++pos;
      }
      s->items[pos] = val;
    }
    return false;
  }
  size_t pos = s->count;
  while (pos > 0 && vv_cmp_version_str(val, s->items[pos - 1]) < 0) {
    s->items[pos] = s->items[pos - 1];
    --pos;
  }
  s->items[pos] = val;
  ++s->count;
  return true;
}

static bool vv_set_equals(const VvStrSet* a, const VvStrSet* b) {
  if (a->count != b->count) return false;
  for (size_t i = 0; i < a->count; ++i) {
    if (strcmp(a->items[i], b->items[i]) != 0) return false;
  }
  return true;
}

static int vv_cmp_set(const VvStrSet* a, const VvStrSet* b) {
  size_t n = (a->count < b->count) ? a->count : b->count;
  for (size_t i = 0; i < n; ++i) {
    int cmp = vv_cmp_version_str(a->items[i], b->items[i]);
    if (cmp != 0) return cmp;
  }
  return (a->count > b->count) - (a->count < b->count);
}

static void vv_buf_append_set(VvStrBuf* out, const VvStrSet* s) {
  if (s->count == 0) {
    vv_buf_append(out, kVvValNotAvailable);
    return;
  }
  if (s->count == 1) {
    vv_buf_append(out, s->items[0]);
    return;
  }
  vv_buf_append(out, "(");
  for (size_t i = 0; i < s->count; ++i) {
    if (i > 0) vv_buf_append(out, ", ");
    vv_buf_append(out, s->items[i]);
  }
  vv_buf_append(out, ")");
}

typedef struct {
  VvStrSet cols[kVvNumColumns];
} VvCollapsedVec;

static int vv_cmp_collapsed_cuda(const VvCollapsedVec* va,
                                 const VvCollapsedVec* vb) {
  if (va->cols[kVvColCuda].count > 0 || vb->cols[kVvColCuda].count > 0) {
    const char* ca =
        (va->cols[kVvColCuda].count > 0) ? va->cols[kVvColCuda].items[0] : "";
    const char* cb =
        (vb->cols[kVvColCuda].count > 0) ? vb->cols[kVvColCuda].items[0] : "";
    return vv_cmp_version_str(ca, cb);
  }
  const char* ga =
      (va->cols[kVvColGke].count > 0) ? va->cols[kVvColGke].items[0] : "";
  const char* gb =
      (vb->cols[kVvColGke].count > 0) ? vb->cols[kVvColGke].items[0] : "";
  int cmp = vv_cmp_version_str(ga, gb);
  if (cmp != 0) return cmp;
  const char* ja =
      (va->cols[kVvColJax].count > 0) ? va->cols[kVvColJax].items[0] : "";
  const char* jb =
      (vb->cols[kVvColJax].count > 0) ? vb->cols[kVvColJax].items[0] : "";
  cmp = vv_cmp_version_str(ja, jb);
  if (cmp != 0) return cmp;
  const char* la =
      (va->cols[kVvColLibtpu].count > 0) ? va->cols[kVvColLibtpu].items[0] : "";
  const char* lb =
      (vb->cols[kVvColLibtpu].count > 0) ? vb->cols[kVvColLibtpu].items[0] : "";
  return vv_cmp_version_str(la, lb);
}

// ---------------------------------------------------------------------------
// Version vector tree
// ---------------------------------------------------------------------------

// Node budget for the rendered tree. Derived, not chosen: each collapsed
// vector contributes at most one node per tree level, collapsing only ever
// reduces the vector count, and there are at most VV_MAX_SPECS_PER_PLATFORM of
// them to begin with -- plus the root. The pool therefore cannot overflow.
//
// That is the whole point of deriving it. A hand-picked literal silently
// prunes branches the moment the spec cap grows past it, and unlike the spec
// and range caps there is no build-time assert that would catch it.
#define VV_MAX_TREE_NODES (1 + VV_MAX_SPECS_PER_PLATFORM * (int)VV_NUM_DYN_COLS)

// Left-child / right-sibling tree node pointing directly at the VvStrSet inside
// `collapsed` (which outlives the tree). Both `first_child` and `next_sibling`
// are indices into `tree_pool`, or -1 when absent.
typedef struct {
  const char* key;
  const VvStrSet* vals;
  int16_t first_child;
  int16_t next_sibling;
} VvTreeNode;

_Static_assert(VV_MAX_TREE_NODES <= INT16_MAX,
               "VvTreeNode links index the pool with an int16_t; the pool has "
               "outgrown that.");

// Inserts one collapsed vector as a root-to-leaf path, creating nodes as
// needed and keeping sibling lists sorted by version. Returns false if the
// node pool is exhausted.
static bool vv_tree_insert(VvTreeNode* pool, size_t* pool_count, int root_idx,
                           const VvCollapsedVec* spec,
                           const VvColumn* dyn_col_indices,
                           const char* const* dyn_keys, size_t num_dyn,
                           size_t depth) {
  if (depth >= num_dyn) return true;
  size_t col_idx = (size_t)dyn_col_indices[depth];
  const VvStrSet* vals = &spec->cols[col_idx];

  int child_idx = -1;
  for (int c = pool[root_idx].first_child; c != -1; c = pool[c].next_sibling) {
    if (vv_set_equals(pool[c].vals, vals)) {
      child_idx = c;
      break;
    }
  }
  if (child_idx == -1) {
    if (*pool_count >= (size_t)VV_MAX_TREE_NODES) {
      return false;
    }
    child_idx = (int)(*pool_count)++;
    pool[child_idx] = (VvTreeNode){
        .key = dyn_keys[depth],
        .vals = vals,
        .first_child = -1,
        .next_sibling = -1,
    };
    int16_t* link = &pool[root_idx].first_child;
    while (*link != -1 && vv_cmp_set(pool[*link].vals, vals) < 0) {
      link = &pool[*link].next_sibling;
    }
    pool[child_idx].next_sibling = *link;
    *link = (int16_t)child_idx;
  }
  return vv_tree_insert(pool, pool_count, child_idx, spec, dyn_col_indices,
                        dyn_keys, num_dyn, depth + 1);
}

static const char* vv_friendly_tree_name(const char* key) {
  if (strcmp(key, "COMPONENT_GKE") == 0) return "GKE Node/Control";
  if (strcmp(key, "COMPONENT_GPU_DRIVER") == 0) return "GPU Driver";
  if (strcmp(key, "COMPONENT_CUDA") == 0) return "CUDA Toolkit";
  if (strcmp(key, "COMPONENT_TCPX") == 0) return "TCPX Driver";
  if (strcmp(key, "COMPONENT_TCPXO") == 0) return "TCPXO Driver";
  if (strcmp(key, "COMPONENT_GIB") == 0) return "GIB Driver";
  if (strcmp(key, "COMPONENT_NCCL") == 0) return "NCCL";
  if (strcmp(key, "COMPONENT_PYTORCH_CONTAINER") == 0)
    return "PyTorch Container";
  if (strcmp(key, "COMPONENT_UNRESTRICTED_CONTAINER") == 0)
    return "Unrestricted Container";
  if (strcmp(key, "COMPONENT_JAX") == 0) return "JAX";
  if (strcmp(key, "COMPONENT_LIBTPU") == 0) return "libtpu";
  return key;
}

static void vv_report_fmt_err(VvStrBuf* out) {
  vv_buf_append(out, "\nERROR: invalid report format string.\n");
}

static void vv_print_tree_ascii(const VvTreeNode* pool, int node_idx,
                                const char* indent, bool is_last,
                                VvStrBuf* out) {
  const VvTreeNode* node = &pool[node_idx];
  char next_indent[128];
  if (node->key != NULL) {
    if (!vv_buf_appendf(out, "%s%s%s: ", indent, is_last ? "└── " : "├── ",
                        vv_friendly_tree_name(node->key))) {
      vv_report_fmt_err(out);
    }
    vv_buf_append_set(out, node->vals);
    vv_buf_append(out, "\n");
    VvStrBuf indent_buf;
    vv_buf_init(&indent_buf, next_indent, sizeof(next_indent));
    vv_buf_append(&indent_buf, indent);
    vv_buf_append(&indent_buf, is_last ? "    " : "│   ");
  } else {
    vv_str_copy(next_indent, sizeof(next_indent), indent);
  }

  for (int c = node->first_child; c != -1; c = pool[c].next_sibling) {
    vv_print_tree_ascii(pool, c, next_indent, (pool[c].next_sibling == -1),
                        out);
  }
}

// ---------------------------------------------------------------------------
// Spec lookup
// ---------------------------------------------------------------------------

static const char* vv_lookup_spec_comp(const VvVectorSpecEntry* s,
                                       const char* key) {
  if (strcmp(key, "target_sm_architecture") == 0) {
    return (s->target_sm_architecture && s->target_sm_architecture[0] != '\0')
               ? s->target_sm_architecture
               : kVvValNotAvailable;
  }
  for (size_t i = 0; i < s->num_components; ++i) {
    if (strcmp(s->expected_components[i].component, key) == 0) {
      return s->expected_components[i].version;
    }
  }
  return kVvValNotAvailable;
}

static const VvRangeSpec* vv_lookup_range(const VvRangeSpec* ranges,
                                          const char* const* range_keys,
                                          size_t num_ranges, const char* key) {
  for (size_t i = 0; i < num_ranges; ++i) {
    if (strcmp(range_keys[i], key) == 0) return &ranges[i];
  }
  return NULL;
}

typedef struct {
  int matches;        // Scored columns with kVvStatusMatchValid or kVvStatusMatchRange.
  int exact_matches;  // Scored columns with kVvStatusMatchValid and a non-N/A spec pin.
  bool validated;     // s->validated.
  const char* driver_floor;  // cur_exp[kVvColGpuDriver] when matched via >=.
} VvSpecScore;

static bool vv_is_unset_spec_version(const char* s) {
  return !s || s[0] == '\0' || strcmp(s, kVvValNotAvailable) == 0 ||
         strcmp(s, kVvValNil) == 0;
}

static bool vv_spec_score_better(VvSpecScore a, VvSpecScore b) {
  if (a.matches != b.matches) return a.matches > b.matches;
  if (a.exact_matches != b.exact_matches) {
    return a.exact_matches > b.exact_matches;
  }
  if (a.validated != b.validated) return a.validated;
  if ((a.driver_floor[0] != '\0') != (b.driver_floor[0] != '\0')) {
    return a.driver_floor[0] != '\0';
  }
  if (a.driver_floor[0] != '\0') {
    return vv_compare_versions(a.driver_floor, kVvOpGt, b.driver_floor);
  }
  return false;
}

// Renders the "no basis for validation" banner. Split out because both
// fail-open exits below need it and they must stay textually identical for
// anything downstream that greps the report.
static void vv_render_unknown_platform(VvStrBuf* out, const char* platform,
                                       const char* machine_type) {
  vv_buf_append_line(out, '=', kTableWidth);
  if (platform && platform[0] != '\0') {
    if (!vv_buf_appendf(out, "VERSION VECTOR VALIDATION REPORT (PLATFORM: %s)\n",
                        platform)) {
      vv_report_fmt_err(out);
    }
  } else {
    vv_buf_append(out, "VERSION VECTOR VALIDATION REPORT\n");
  }
  vv_buf_append(out, "STATUS: UNKNOWN_PLATFORM (validation skipped)\n");
  vv_buf_append_line(out, '=', kTableWidth);

  if (platform && platform[0] != '\0') {
    if (!vv_buf_appendf(
            out,
            "\nPlatform %s is not present in the compiled-in version "
            "vector spec registry",
            platform)) {
      vv_report_fmt_err(out);
    }
    if (machine_type && machine_type[0] != '\0') {
      if (!vv_buf_appendf(out, " (machine type '%s')", machine_type)) {
        vv_report_fmt_err(out);
      }
    }
    vv_buf_append(out, ".\n");
  } else if (machine_type && machine_type[0] != '\0') {
    if (!vv_buf_appendf(
            out, "\nPlatform could not be inferred from machine type '%s'.\n",
            machine_type)) {
      vv_report_fmt_err(out);
    }
  } else {
    vv_buf_append(
        out,
        "\nPlatform could not be inferred (machine type unavailable).\n");
  }
  vv_buf_append(
      out,
      "No version validation was performed. The workload is allowed to run.\n");
}

// Minimum Linux GPU driver for any CUDA 12.x toolkit, per the "CUDA Toolkit
// and Minimum Required Driver Version for CUDA Minor Version Compatibility"
// table in the CUDA release notes. Below it, 12.x cannot run at all, even under
// minor version compatibility.
static const char kVvCuda12MinDriver[] = "525.60.13";

// Outcome of checking the CUDA toolkit against the installed GPU driver.
typedef struct {
  // The toolkit's major version is newer than the driver's maximum supported
  // major. Minor version compatibility never spans majors, so this cannot run.
  bool major_gap;
  // Same major, newer minor. This runs under CUDA minor version compatibility,
  // minus PTX JIT and any feature newer than the driver, so it is advisory.
  bool minor_newer;
  // A CUDA 12.x toolkit on a driver older than kVvCuda12MinDriver.
  bool below_minimum;
} VvCudaCompat;

// Reports whether a discovered component holds a usable version string.
static bool vv_is_discovered(const VvDiscoveredField* f) {
  return f && f->state == kVvProbeValid && f->value[0] != '\0';
}

// Parses the leading "major.minor" of v. Returns false unless both segments
// are integers.
static bool vv_parse_major_minor(const char* v, int64_t* major,
                                 int64_t* minor) {
  VvVersionPart parts[2];
  if (vv_parse_version(v, parts, 2) < 2 || !parts[0].is_int ||
      !parts[1].is_int) {
    return false;
  }
  *major = parts[0].int_val;
  *minor = parts[1].int_val;
  return true;
}

// Checks the discovered CUDA toolkit against the driver. Any input that is
// missing or does not parse leaves the corresponding flag false: an unknown
// version is never evidence of incompatibility.
static VvCudaCompat vv_check_cuda_compat(const VvDiscoveredSystem* sys) {
  VvCudaCompat compat = {false, false, false};
  int64_t t_major, t_minor;
  if (!vv_is_discovered(&sys->cuda_toolkit) ||
      !vv_parse_major_minor(sys->cuda_toolkit.value, &t_major, &t_minor)) {
    return compat;
  }

  int64_t d_major, d_minor;
  if (vv_is_discovered(&sys->cuda_driver_max) &&
      vv_parse_major_minor(sys->cuda_driver_max.value, &d_major, &d_minor)) {
    compat.major_gap = t_major > d_major;
    compat.minor_newer = t_major == d_major && t_minor > d_minor;
  }

  if (t_major == 12 && vv_is_discovered(&sys->gpu_driver)) {
    char drv[VV_MAX_STR];
    vv_extract_version_token(sys->gpu_driver.value, drv, sizeof(drv));
    // vv_extract_version_token copies its input verbatim when it finds no
    // version in it; only compare when it actually produced one.
    if (drv[0] >= '0' && drv[0] <= '9') {
      compat.below_minimum =
          vv_compare_versions(drv, kVvOpLt, kVvCuda12MinDriver);
    }
  }
  return compat;
}

bool vv_render_report(const VvSpecRegistry* reg, const VvDiscoveredSystem* sys,
                      char* report_out, size_t report_cap) {
  // STACK BUDGET: the large working arrays below (collapsed, tree_pool,
  // exp_disp) total roughly 150 KB and are declared `static` for that reason
  // alone. This function runs on whatever workload thread happened to call
  // open(); we do not own that thread and cannot assume the 8 MB default. JNI
  // threads get 512 KB, Python threads get whatever threading.stack_size() was
  // set to, and a stack overflow here would surface as an unattributable
  // SIGSEGV in the customer's job.
  //
  // The cost is that this function is NOT reentrant and NOT thread-safe; see
  // the contract in vv_report.h. Every static is fully reinitialised on entry,
  // so repeated calls are still independent.
  VvStrBuf out;
  vv_buf_init(&out, report_out, report_cap);

  // Fail open: no platform means no basis for validation, not a reason to kill
  // the workload. Report the raw machine type so the gap is diagnosable.
  if (!sys || sys->platform[0] == '\0') {
    vv_render_unknown_platform(&out, NULL, sys ? sys->machine_type : NULL);
    return true;
  }

  // Both loops count every matching registry entry but store only as many as
  // fit. The difference is surfaced in the report below: a dropped spec lowers
  // the best achievable score and would otherwise turn a valid node into an
  // inexplicable PARTIAL_MATCH. The counts are also checked at build time
  // against the generated header (see the _Static_asserts in
  // vv_spec_builtin.c).
  const VvVectorSpecEntry* platform_specs[VV_MAX_SPECS_PER_PLATFORM];
  size_t num_specs = 0;
  size_t total_specs = 0;
  const size_t reg_num_specs = reg ? reg->num_specs : 0;
  for (size_t i = 0; i < reg_num_specs; ++i) {
    if (strcmp(sys->platform, reg->specs[i].platform) != 0) continue;
    ++total_specs;
    if (num_specs < VV_MAX_SPECS_PER_PLATFORM) {
      platform_specs[num_specs++] = &reg->specs[i];
    }
  }
  // Fail open: a platform absent from the spec registry means our table lagged
  // the fleet, which is our problem, not the workload's. See the policy note on
  // this function in vv_report.h.
  if (num_specs == 0) {
    vv_render_unknown_platform(&out, sys->platform, sys->machine_type);
    return true;
  }

  // Automatic (not static) so that the borrowed version and end_version
  // pointers live only for the duration of this call and never outlive the
  // VvPlatformRangeEntry array in reg->ranges.
  VvRangeSpec current_ranges[VV_MAX_RANGES_PER_PLATFORM];
  const char* range_keys[VV_MAX_RANGES_PER_PLATFORM];
  size_t num_ranges = 0;
  size_t total_ranges = 0;
  const size_t reg_num_ranges = reg ? reg->num_ranges : 0;
  for (size_t i = 0; i < reg_num_ranges; ++i) {
    if (strcmp(sys->platform, reg->ranges[i].platform) != 0) continue;
    ++total_ranges;
    if (num_ranges >= VV_MAX_RANGES_PER_PLATFORM) continue;
    range_keys[num_ranges] = reg->ranges[i].component;
    current_ranges[num_ranges].op = reg->ranges[i].op;
    current_ranges[num_ranges].version = reg->ranges[i].version;
    current_ranges[num_ranges].end_version = reg->ranges[i].end_version;
    ++num_ranges;
  }

  const VvDiscoveredField default_unreachable = {
      kVvProbeUnreachable,
      "N/A (Unreachable)",
  };
  const VvDiscoveredField default_unrestricted = {
      kVvProbeValid,
      "latest",
  };
  const VvDiscoveredField* gke_field =
      (sys->gke_version.value[0] != '\0') ? &sys->gke_version
                                          : &default_unreachable;
  const char* gke_ver = gke_field->value;
  const char* cos_ver = sys->cos_version.value;
  if (!vv_is_discovered(&sys->cos_version)) {
    cos_ver = kVvValNotAvailable;
    const size_t reg_num_gke_cos = reg ? reg->num_gke_cos : 0;
    for (size_t i = 0; i < reg_num_gke_cos; ++i) {
      if (strcmp(gke_ver, reg->gke_cos_map[i].gke_version) == 0) {
        cos_ver = reg->gke_cos_map[i].cos_version;
        break;
      }
    }
  }

  const char* net_friendly = "GIB Driver";
  const char* net_key = "COMPONENT_GIB";
  if (strcmp(sys->platform, "PLATFORM_A3_HIGH") == 0 ||
      strcmp(sys->platform, "PLATFORM_A3_EDGE") == 0) {
    net_friendly = "TCPX Driver";
    net_key = "COMPONENT_TCPX";
  } else if (strcmp(sys->platform, "PLATFORM_A3_MEGA") == 0) {
    net_friendly = "TCPXO Driver";
    net_key = "COMPONENT_TCPXO";
  }

  // Indexed by VvColumn. Keeping the four arrays in one place, each element
  // tagged with its column, is what the enum buys us: a mismatch between a
  // component's name, policy and the value printed under it used to be
  // invisible.
  const char* all_keys[kVvNumColumns] = {
      [kVvColGpuDriver] = "COMPONENT_GPU_DRIVER",
      [kVvColCuda] = "COMPONENT_CUDA",
      [kVvColNccl] = "COMPONENT_NCCL",
      [kVvColPytorchContainer] = "COMPONENT_PYTORCH_CONTAINER",
      [kVvColUnrestrictedContainer] = "COMPONENT_UNRESTRICTED_CONTAINER",
      [kVvColJax] = "COMPONENT_JAX",
      [kVvColLibtpu] = "COMPONENT_LIBTPU",
      [kVvColTargetSmArch] = "target_sm_architecture",
      [kVvColNetPlugin] = net_key,
      [kVvColGke] = "COMPONENT_GKE",
      [kVvColAsapd] = "COMPONENT_ASAPD",
      [kVvColGvnic] = "COMPONENT_GVNIC_DRIVER",
      [kVvColMlxFirmware] = "COMPONENT_MLX_NIC_FIRMWARE",
  };

  static const VvMatchPolicy kColPolicies[kVvNumColumns] = {
      [kVvColGpuDriver] = kVvPolicyDriverGeOrRange,
      [kVvColCuda] = kVvPolicyExactOrRange,
      [kVvColNccl] = kVvPolicyExactOrRange,
      [kVvColPytorchContainer] = kVvPolicySubstringOrRange,
      [kVvColUnrestrictedContainer] = kVvPolicySubstringOrRange,
      [kVvColJax] = kVvPolicyExactOrRange,
      [kVvColLibtpu] = kVvPolicyExactOrRange,
      [kVvColTargetSmArch] = kVvPolicySubstringOrRange,
      [kVvColNetPlugin] = kVvPolicyExactOrRange,
      [kVvColGke] = kVvPolicyExactOrRange,
      [kVvColAsapd] = kVvPolicyExactOrRange,
      [kVvColGvnic] = kVvPolicyExactOrRange,
      [kVvColMlxFirmware] = kVvPolicyExactOrRange,
  };

  const char* all_friendly[kVvNumColumns] = {
      [kVvColGpuDriver] = "GPU Driver",
      [kVvColCuda] = "CUDA Toolkit",
      [kVvColNccl] = "NCCL",
      [kVvColPytorchContainer] = "PyTorch Container",
      [kVvColUnrestrictedContainer] = "Unrestricted Container",
      [kVvColJax] = "JAX",
      [kVvColLibtpu] = "libtpu",
      [kVvColTargetSmArch] = "Target SM Arch",
      [kVvColNetPlugin] = net_friendly,
      [kVvColGke] = "GKE Node/Control",
      [kVvColAsapd] = "ASAPD Daemon",
      [kVvColGvnic] = "gVNIC Driver",
      [kVvColMlxFirmware] = "Mellanox Firmware",
  };

  const VvDiscoveredField* all_actual[kVvNumColumns] = {
      [kVvColGpuDriver] = &sys->gpu_driver,
      [kVvColCuda] = &sys->cuda_toolkit,
      [kVvColNccl] = &sys->nccl,
      [kVvColPytorchContainer] = &sys->pytorch_container,
      [kVvColUnrestrictedContainer] =
          (sys->unrestricted_container.value[0] != '\0')
              ? &sys->unrestricted_container
              : &default_unrestricted,
      [kVvColJax] = &sys->jax,
      [kVvColLibtpu] = &sys->libtpu,
      [kVvColTargetSmArch] = &sys->target_sm_arch,
      [kVvColNetPlugin] = &sys->net_plugin_version,
      [kVvColGke] = gke_field,
      [kVvColAsapd] = (sys->asapd.value[0] != '\0') ? &sys->asapd
                                                    : &default_unreachable,
      [kVvColGvnic] = (sys->gvnic.value[0] != '\0') ? &sys->gvnic
                                                    : &default_unreachable,
      [kVvColMlxFirmware] = (sys->mlx_firmware.value[0] != '\0')
                                ? &sys->mlx_firmware
                                : &default_unreachable,
  };

  const bool is_tpu = vv_is_tpu_platform(sys->platform);
  const VvColumn* const table_cols = is_tpu ? kTpuTableCols : kGpuTableCols;
  const size_t num_table_cols =
      is_tpu ? VV_NUM_TPU_TABLE_COLS : VV_NUM_GPU_TABLE_COLS;
  const size_t scored_col_count =
      is_tpu ? VV_NUM_TPU_SCORED_COLS : VV_NUM_GPU_SCORED_COLS;
  const VvColumn* const static_cols = is_tpu ? NULL : kStaticCols;
  const size_t num_static_cols = is_tpu ? 0 : VV_NUM_STATIC_COLS;
  const VvColumn* const dyn_cols = is_tpu ? kTpuDynCols : kGpuDynCols;
  const size_t num_dyn_cols =
      is_tpu ? VV_NUM_TPU_DYN_COLS : VV_NUM_GPU_DYN_COLS;

  // The only rules that can abort the workload. They are enforced only when
  // the toolkit version was read from the libcudart loaded in this process;
  // a version taken from image metadata is reported but never enforced.
  const VvCudaCompat cuda = vv_check_cuda_compat(sys);
  const bool cuda_abort = (cuda.major_gap || cuda.below_minimum) &&
                          sys->cuda_toolkit_from_runtime;

  const VvVectorSpecEntry* best_spec = NULL;
  VvSpecScore best_score = {-1, -1, false, ""};
  const char* best_exp[kVvNumColumns];
  VvMatchStatus best_status[kVvNumColumns];
  memset(best_exp, 0, sizeof(best_exp));
  memset(best_status, 0, sizeof(best_status));

  for (size_t s_idx = 0; s_idx < num_specs; ++s_idx) {
    const VvVectorSpecEntry* s = platform_specs[s_idx];
    VvSpecScore cur_score = {0, 0, s->validated, ""};
    const char* cur_exp[kVvNumColumns];
    VvMatchStatus cur_status[kVvNumColumns];
    memset(cur_exp, 0, sizeof(cur_exp));
    memset(cur_status, 0, sizeof(cur_status));

    for (size_t ti = 0; ti < num_table_cols; ++ti) {
      size_t k = (size_t)table_cols[ti];
      cur_exp[k] = vv_lookup_spec_comp(s, all_keys[k]);
      cur_status[k] = vv_get_match_status(
          kColPolicies[k], cur_exp[k], all_actual[k]->state,
          all_actual[k]->value,
          vv_lookup_range(current_ranges, range_keys, num_ranges, all_keys[k]));
      if (k < VV_SCORED_COLUMN_COUNT) {
        if (cur_status[k] == kVvStatusMatchValid ||
            cur_status[k] == kVvStatusMatchRange) {
          ++cur_score.matches;
        }
        if (cur_status[k] == kVvStatusMatchValid &&
            !vv_is_unset_spec_version(cur_exp[k])) {
          ++cur_score.exact_matches;
        }
      }
    }
    if (!is_tpu && cur_status[kVvColGpuDriver] == kVvStatusMatchRange &&
        !vv_is_unset_spec_version(cur_exp[kVvColGpuDriver]) &&
        all_actual[kVvColGpuDriver]->state == kVvProbeValid &&
        vv_compare_versions(all_actual[kVvColGpuDriver]->value, kVvOpGe,
                            cur_exp[kVvColGpuDriver])) {
      cur_score.driver_floor = cur_exp[kVvColGpuDriver];
    }

    if (vv_spec_score_better(cur_score, best_score)) {
      best_score = cur_score;
      best_spec = s;
      for (size_t ti = 0; ti < num_table_cols; ++ti) {
        size_t k = (size_t)table_cols[ti];
        best_exp[k] = cur_exp[k];
        best_status[k] = cur_status[k];
      }
    }
  }

  const int best_matches = best_score.matches;

  // Percentage in tenths, computed in integers. The old code carried a double
  // score purely to print "%.1f%%", which pulled glibc's floating-point
  // formatter into a library that has no other use for it, and compared that
  // double against 1.0 for exact equality.
  int pct_tenths = (best_matches > 0 && scored_col_count > 0)
                       ? (int)((best_matches * 1000) / (int)scored_col_count)
                       : 0;
  char status_str[64];
  VvStrBuf status_buf;
  vv_buf_init(&status_buf, status_str, sizeof(status_str));
  if (cuda_abort && cuda.major_gap) {
    vv_buf_append(&status_buf, "MISMATCH (CUDA Toolkit > Driver Max)");
  } else if (cuda_abort) {
    vv_buf_append(&status_buf, "MISMATCH (GPU Driver < CUDA 12.x Minimum)");
  } else if ((size_t)best_matches == scored_col_count) {
    if (best_spec && best_spec->validated) {
      vv_buf_append(&status_buf, "VALIDATED");
    } else if (!vv_buf_appendf(&status_buf, "FULL_MATCH (%d.%d%%)",
                               pct_tenths / 10, pct_tenths % 10)) {
      vv_report_fmt_err(&out);
    }
  } else if (best_matches > 0) {
    if (!vv_buf_appendf(&status_buf, "PARTIAL_MATCH (%d.%d%%)", pct_tenths / 10,
                        pct_tenths % 10)) {
      vv_report_fmt_err(&out);
    }
  } else {
    if (!vv_buf_appendf(&status_buf, "NO_MATCH (%d.%d%%)", pct_tenths / 10,
                        pct_tenths % 10)) {
      vv_report_fmt_err(&out);
    }
  }

  // Build every Table 1 cell before printing anything, so the Expected and
  // Actual columns -- and with them the rule lines and header centring -- can
  // widen to the longest cell. Static for the same stack-budget reason as the
  // working arrays above.
  static char exp_disp[kVvNumColumns][VV_MAX_STR];
  const char* act_disp[kVvNumColumns];
  const char* status_disp[kVvNumColumns];
  memset(exp_disp, 0, sizeof(exp_disp));
  memset(act_disp, 0, sizeof(act_disp));
  memset(status_disp, 0, sizeof(status_disp));
  size_t exp_width = kVvExpectedColMinWidth;
  size_t act_width = kVvActualColMinWidth;
  for (size_t ti = 0; ti < num_table_cols; ++ti) {
    size_t k = (size_t)table_cols[ti];
    vv_format_expected_display(
        best_exp[k],
        vv_lookup_range(current_ranges, range_keys, num_ranges, all_keys[k]),
        best_status[k], exp_disp[k], sizeof(exp_disp[k]));
    if (best_status[k] == kVvStatusUnreachable) {
      act_disp[k] = "";
      status_disp[k] = vv_match_status_str(kVvStatusNodeValidation);
    } else {
      act_disp[k] = all_actual[k]->value;
      status_disp[k] = vv_match_status_str(best_status[k]);
    }
    if (strlen(exp_disp[k]) > exp_width) exp_width = strlen(exp_disp[k]);
    if (strlen(act_disp[k]) > act_width) act_width = strlen(act_disp[k]);
  }

  // The driver's maximum supported CUDA version is not a spec'd component --
  // it is a property of the installed driver -- but it feeds the only checks
  // that can abort the workload, so it is printed immediately under the
  // driver on GPU platforms.
  char max_exp[VV_MAX_STR];
  VvStrBuf max_exp_buf;
  vv_buf_init(&max_exp_buf, max_exp, sizeof(max_exp));
  if (vv_is_discovered(&sys->cuda_toolkit)) {
    vv_buf_append(&max_exp_buf, ">= ");
    vv_buf_append(&max_exp_buf, sys->cuda_toolkit.value);
  } else {
    vv_buf_append(&max_exp_buf, kVvValNotAvailable);
  }
  VvMatchStatus max_status = kVvStatusMatchValid;
  if (!vv_is_discovered(&sys->cuda_driver_max)) {
    max_status = kVvStatusNodeValidation;
  } else if (cuda.major_gap) {
    max_status = kVvStatusMismatch;
  } else if (cuda.minor_newer) {
    max_status = kVvStatusMinorCompat;
  }
  if (!is_tpu) {
    if (strlen(max_exp) > exp_width) exp_width = strlen(max_exp);
    if (strlen(sys->cuda_driver_max.value) > act_width) {
      act_width = strlen(sys->cuda_driver_max.value);
    }
  }

  const size_t table_width = kTableWidth + (exp_width - kVvExpectedColMinWidth) +
                             (act_width - kVvActualColMinWidth);

  char h1[128], h2[128], h3[128];
  VvStrBuf h_buf;
  vv_buf_init(&h_buf, h1, sizeof(h1));
  if (!vv_buf_appendf(&h_buf,
                      "VERSION VECTOR VALIDATION REPORT (PLATFORM: %s)",
                      sys->platform)) {
    vv_report_fmt_err(&out);
  }
  vv_buf_init(&h_buf, h2, sizeof(h2));
  if (!vv_buf_appendf(&h_buf, "GKE VERSION: %s | COS VERSION: %s", gke_ver,
                      cos_ver)) {
    vv_report_fmt_err(&out);
  }
  vv_buf_init(&h_buf, h3, sizeof(h3));
  if (!vv_buf_appendf(&h_buf, "STATUS: %s", status_str)) {
    vv_report_fmt_err(&out);
  }

  vv_buf_append_line(&out, '=', table_width);
  if (!vv_buf_appendf(
          &out, "%*s%s\n",
          (int)((strlen(h1) < table_width) ? (table_width - strlen(h1)) / 2 : 0),
          "", h1)) {
    vv_report_fmt_err(&out);
  }
  if (!vv_buf_appendf(
          &out, "%*s%s\n",
          (int)((strlen(h2) < table_width) ? (table_width - strlen(h2)) / 2 : 0),
          "", h2)) {
    vv_report_fmt_err(&out);
  }
  if (!vv_buf_appendf(
          &out, "%*s%s\n",
          (int)((strlen(h3) < table_width) ? (table_width - strlen(h3)) / 2 : 0),
          "", h3)) {
    vv_report_fmt_err(&out);
  }
  vv_buf_append_line(&out, '=', table_width);

  // If we could not hold every registry entry for this platform, say so. The
  // dropped entries may include the one that would have matched, so the score
  // and the tree below are both understated.
  if (total_specs > num_specs) {
    if (!vv_buf_appendf(
            &out,
            "\nWARNING: spec registry truncated -- %zu of %zu entries "
            "for this platform were evaluated. The match score above "
            "may be understated, and the Supported Version Vectors Tree "
            "below does not list every supported combination.\n",
            num_specs, total_specs)) {
      vv_report_fmt_err(&out);
    }
  }
  if (total_ranges > num_ranges) {
    if (!vv_buf_appendf(
            &out,
            "\nWARNING: version ranges truncated -- %zu of %zu ranges "
            "for this platform were applied.\n",
            num_ranges, total_ranges)) {
      vv_report_fmt_err(&out);
    }
  }

  vv_buf_append(&out,
                "\nTable 1: Current Discovery vs Best Matching Vector Spec\n");
  vv_buf_append_line(&out, '-', table_width);

  const int ew = (int)exp_width;
  const int aw = (int)act_width;
  if (!vv_buf_appendf(&out, "%-22s | %-*s | %-*s | %-18s\n", "Component", ew,
                      "Expected (Spec)", aw, "Actual (Discovered)", "Status")) {
    vv_report_fmt_err(&out);
  }
  vv_buf_append_line(&out, '-', table_width);

  for (size_t ti = 0; ti < num_table_cols; ++ti) {
    size_t k = (size_t)table_cols[ti];
    if (!vv_buf_appendf(&out, "%-22s | %-*s | %-*s | %-18s\n", all_friendly[k],
                        ew, exp_disp[k], aw, act_disp[k], status_disp[k])) {
      vv_report_fmt_err(&out);
    }
    if (k == (size_t)kVvColGpuDriver) {
      if (!vv_buf_appendf(&out, "%-22s | %-*s | %-*s | %-18s\n",
                          "CUDA Max Version", ew, max_exp, aw,
                          sys->cuda_driver_max.value,
                          vv_match_status_str(max_status))) {
        vv_report_fmt_err(&out);
      }
    }
  }
  vv_buf_append_line(&out, '-', table_width);

  static VvCollapsedVec collapsed[VV_MAX_SPECS_PER_PLATFORM];

  // Set true if any value or branch had to be dropped for want of capacity.
  // Unlike the spec and range caps above, these overflows produce a tree that
  // looks perfectly well-formed while quietly omitting supported combinations,
  // so the reader has to be told.
  bool tree_incomplete = false;

  size_t num_collapsed = num_specs;
  for (size_t i = 0; i < num_specs; ++i) {
    memset(&collapsed[i], 0, sizeof(collapsed[i]));
    for (size_t ti = 0; ti < num_table_cols; ++ti) {
      size_t k = (size_t)table_cols[ti];
      if (!vv_set_add(&collapsed[i].cols[k],
                      vv_lookup_spec_comp(platform_specs[i], all_keys[k]))) {
        tree_incomplete = true;
      }
    }
  }

  // Repeatedly merge any two vectors that differ in at most one column, so the
  // tree below shows "NCCL: (2.25.1, 2.26.2)" instead of two near-identical
  // branches, and deduplicates identical vectors before merging neighbours.
  bool changed = true;
  while (changed) {
    changed = false;
    int merge_i = -1, merge_j = -1;
    for (size_t i = 0; i < num_collapsed && merge_i == -1; ++i) {
      for (size_t j = i + 1; j < num_collapsed; ++j) {
        int diff_count = 0;
        for (size_t ti = 0; ti < num_table_cols; ++ti) {
          size_t k = (size_t)table_cols[ti];
          if (!vv_set_equals(&collapsed[i].cols[k], &collapsed[j].cols[k])) {
            ++diff_count;
          }
        }
        if (diff_count <= 1) {
          merge_i = (int)i;
          merge_j = (int)j;
          break;
        }
      }
    }
    if (merge_i != -1) {
      for (size_t ti = 0; ti < num_table_cols; ++ti) {
        size_t k = (size_t)table_cols[ti];
        for (size_t v = 0; v < collapsed[merge_j].cols[k].count; ++v) {
          if (!vv_set_add(&collapsed[merge_i].cols[k],
                          collapsed[merge_j].cols[k].items[v])) {
            tree_incomplete = true;
          }
        }
      }
      static VvCollapsedVec merged;
      merged = collapsed[merge_i];
      for (size_t idx = (size_t)merge_j; idx + 1 < num_collapsed; ++idx) {
        collapsed[idx] = collapsed[idx + 1];
      }
      --num_collapsed;
      for (size_t idx = (size_t)merge_i; idx + 1 < num_collapsed; ++idx) {
        collapsed[idx] = collapsed[idx + 1];
      }
      collapsed[num_collapsed - 1] = merged;
      changed = true;
    }
  }

  // In-place insertion sort over at most VV_MAX_SPECS_PER_PLATFORM (64)
  // elements. Avoids glibc's qsort(), which calls malloc() when sorting
  // VvCollapsedVec entries.
  for (size_t i = 1; i < num_collapsed; ++i) {
    static VvCollapsedVec cur;
    cur = collapsed[i];
    size_t j = i;
    while (j > 0 && vv_cmp_collapsed_cuda(&cur, &collapsed[j - 1]) < 0) {
      collapsed[j] = collapsed[j - 1];
      --j;
    }
    collapsed[j] = cur;
  }

  vv_buf_append(&out, "\nSupported Version Vectors Tree\n");
  vv_buf_append_line(&out, '-', table_width);
  vv_buf_append(&out, "Static Constraints (Common to all options):\n");

  for (size_t s = 0; s < num_static_cols; ++s) {
    size_t col = (size_t)static_cols[s];
    VvStrSet union_set = {{0}, 0};
    for (size_t i = 0; i < num_collapsed; ++i) {
      for (size_t v = 0; v < collapsed[i].cols[col].count; ++v) {
        if (!vv_set_add(&union_set, collapsed[i].cols[col].items[v])) {
          tree_incomplete = true;
        }
      }
    }
    if (union_set.count == 1) {
      if (!vv_buf_appendf(&out, "  ├── %s: %s\n", all_friendly[col],
                          union_set.items[0])) {
        vv_report_fmt_err(&out);
      }
    }
  }
  vv_buf_append(&out, "  │\n");

  // Tree levels come straight from dyn_cols, and their labels from the same
  // all_keys array the table above used -- including the platform-dependent
  // network plugin key.
  const char* dyn_keys[VV_NUM_DYN_COLS];
  for (size_t i = 0; i < num_dyn_cols; ++i) {
    dyn_keys[i] = all_keys[dyn_cols[i]];
  }

  static VvTreeNode tree_pool[VV_MAX_TREE_NODES];
  tree_pool[0] = (VvTreeNode){
      .key = NULL,
      .vals = NULL,
      .first_child = -1,
      .next_sibling = -1,
  };
  size_t pool_count = 1;
  for (size_t i = 0; i < num_collapsed; ++i) {
    if (!vv_tree_insert(tree_pool, &pool_count, 0, &collapsed[i], dyn_cols,
                        dyn_keys, num_dyn_cols, 0)) {
      tree_incomplete = true;
    }
  }

  vv_buf_append(&out, "  └── Version Vector Paths:\n");
  vv_print_tree_ascii(tree_pool, 0, "      ", true, &out);
  if (tree_incomplete) {
    vv_buf_append(&out,
                  "\nWARNING: version vector tree incomplete -- this platform "
                  "has more distinct component versions than the report can "
                  "render, so some supported combinations are missing above. "
                  "Consult the version vector registry for the full list.\n");
  }
  vv_buf_append_line(&out, '-', table_width);

  if (cuda.major_gap && sys->cuda_toolkit_from_runtime) {
    vv_buf_append(&out,
                  "\nERROR: CUDA Toolkit version is newer than the maximum "
                  "version supported by the GPU driver!\n"
                  "Please upgrade your GPU driver or downgrade your CUDA "
                  "toolkit/workload container.\n");
  } else if (cuda.major_gap) {
    vv_buf_append(&out,
                  "\nWARNING: CUDA Toolkit major version is newer than the "
                  "maximum version supported by the GPU driver. Not enforced: "
                  "the toolkit version was not read from a loaded libcudart, "
                  "so it may not be the runtime the workload uses.\n");
  }
  if (cuda.below_minimum && sys->cuda_toolkit_from_runtime) {
    if (!vv_buf_appendf(&out,
                        "\nERROR: CUDA 12.x requires GPU driver %s or newer!\n"
                        "Please upgrade your GPU driver or downgrade your CUDA "
                        "toolkit/workload container.\n",
                        kVvCuda12MinDriver)) {
      vv_report_fmt_err(&out);
    }
  } else if (cuda.below_minimum) {
    if (!vv_buf_appendf(&out,
                        "\nWARNING: CUDA 12.x requires GPU driver %s or newer. "
                        "Not enforced: the toolkit version was not read from a "
                        "loaded libcudart, so it may not be the runtime the "
                        "workload uses.\n",
                        kVvCuda12MinDriver)) {
      vv_report_fmt_err(&out);
    }
  } else if (cuda.minor_newer) {
    // Chained onto `cuda.below_minimum` so a driver below the CUDA 12.x floor
    // (which cannot run 12.x at all) does not also emit a contradictory note
    // claiming it runs under minor version compatibility.
    vv_buf_append(&out,
                  "\nNOTE: CUDA Toolkit is a minor version newer than the "
                  "maximum version supported by the GPU driver. It runs under "
                  "CUDA minor version compatibility, without PTX JIT and "
                  "without features that need a newer driver.\n");
  }
  return !cuda_abort;
}
