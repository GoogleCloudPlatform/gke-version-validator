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

#ifndef _VV_REPORT_H_
#define _VV_REPORT_H_

#include <stdbool.h>
#include <stddef.h>

#include "vv_spec.h"
#include "vv_system.h"

#ifdef __cplusplus
extern "C" {
#endif

// Capacity callers should give vv_render_report. Large enough for the header,
// the full component table and a spec tree for the widest platform in the
// registry.
#define VV_REPORT_BUF_SIZE 32768

// Columns of the report's component table, in render order.
//
// This enum replaces what used to be raw indices into four parallel arrays
// (keys, friendly names, discovered values, and the two tree column lists).
// Those indices were hand-aligned, and nothing caught a mismatch: getting one
// wrong silently reports one component's version under another's name.
//
// Order is load-bearing in two ways, both enforced below:
//   * the scored columns are exactly the ones before kVvColAsapd;
//   * every column appears in exactly one of kStaticCols / kDynCols.
typedef enum {
  kVvColGpuDriver = 0,
  kVvColCuda,
  kVvColNccl,
  kVvColPytorchContainer,
  kVvColUnrestrictedContainer,
  kVvColJax,
  kVvColLibtpu,
  kVvColTargetSmArch,
  kVvColNetPlugin,
  kVvColGke,
  // Everything from here down is node state the workload cannot influence, so
  // it is reported but does not count towards the match score.
  kVvColAsapd,
  kVvColGvnic,
  kVvColMlxFirmware,
  kVvNumColumns,
} VvColumn;

// Number of leading columns that contribute to the match score. Derived from
// the enum rather than written as a literal, so reordering the columns cannot
// silently change what gets scored.
#define VV_SCORED_COLUMN_COUNT ((size_t)kVvColAsapd)

// Evaluates `sys` against `reg` and renders the full ASCII validation report
// (header banner + component table + supported version vector tree) into
// report_out. A report is always produced, on success and on failure alike.
//
// Returns true if the workload is allowed to run, false if it must be aborted.
//
// NOT REENTRANT, NOT THREAD-SAFE. Its ~150 KB of working storage lives in
// function-local statics rather than on the stack, because it is called from
// inside an open() interceptor on a workload thread whose stack size we do not
// control. Concurrent calls will corrupt each other's state. libvv_hook.c
// serialises all callers on validation_mutex; tests must call it from a single
// thread.
//
// POLICY: this function FAILS OPEN. Returning false terminates the caller's
// workload, so it is reserved for configurations we can locally prove are
// broken. As of today there are exactly two such conditions, and both are
// enforced only when sys->cuda_toolkit_from_runtime is set:
//   * a CUDA toolkit whose MAJOR version is newer than the maximum the
//     installed GPU driver supports (minor version compatibility never spans
//     majors);
//   * a CUDA 12.x toolkit on a GPU driver older than 525.60.13.
// A toolkit only a minor version newer than the driver's maximum runs under
// CUDA minor version compatibility and gets a NOTE. The same two conditions on
// a toolkit version from image metadata, an unknown driver version, an
// uninferrable platform, a platform missing from the spec registry, and every
// MISMATCH / PARTIAL_MATCH / NO_MATCH component status are advisory: they are
// rendered prominently in the report and return true.
//
// Before adding a new `return false` here, note that you are adding a
// workload-kill switch, and update this comment.
bool vv_render_report(const VvSpecRegistry* reg, const VvDiscoveredSystem* sys,
                      char* report_out, size_t report_cap);

#ifdef __cplusplus
}  // extern "C"
#endif

#endif  // _VV_REPORT_H_
