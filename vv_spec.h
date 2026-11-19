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

#ifndef _VV_SPEC_H_
#define _VV_SPEC_H_

#include <stdbool.h>
#include <stddef.h>

#include "vv_version.h"

#ifdef __cplusplus
extern "C" {
#endif

// Shape of the compiled-in version vector spec registry.
//
// The DATA lives in validate_vectors_data.h; these TYPES are hand-written and
// live here so that consumers -- and synthetic-registry tests -- do not have to
// include the generated table header directly.

// Maximum number of specs the report will evaluate for a single platform.
// Entries past this are dropped, which both lowers the best achievable match
// score and leaves branches out of the rendered vector tree, so
// vv_spec_builtin.c asserts at build time that the generated registry fits and
// the report warns at runtime if it ever does not.
//
// Sized at roughly 2.5x the busiest platform in the registry today. The
// headroom is deliberate and close to free: the cap's only real cost is the
// report's `VvCollapsedVec collapsed[VV_MAX_SPECS_PER_PLATFORM]`, which lives
// in .bss and so occupies no space in the shipped libvv_hook.so. The cost of
// running out, by contrast, is a compile-time _Static_assert failure in
// vv_spec_builtin.c whenever validate_vectors_data.h grows past the cap.
#define VV_MAX_SPECS_PER_PLATFORM 64

// Maximum number of version ranges applied for a single platform.
#define VV_MAX_RANGES_PER_PLATFORM 16

typedef struct {
  const char* gke_version;
  const char* cos_version;
} VvGkeCosEntry;

typedef struct {
  const char* platform;
  const char* component;
  VvOperator op;
  const char* version;
  const char* end_version;
} VvPlatformRangeEntry;

typedef struct {
  const char* component;
  const char* version;
} VvComponentPair;

typedef struct {
  const char* platform;
  const char* target_sm_architecture;
  const char* status;
  bool validated;
  const VvComponentPair* expected_components;
  size_t num_components;
} VvVectorSpecEntry;

// A complete spec registry. Borrows all three tables; the caller owns them and
// must keep them alive for as long as the registry is used.
//
// Parameterising the report on this rather than reaching directly for the
// generated globals is what makes the renderer testable: a test can hand it a
// handful of synthetic specs and assert on the exact rendered output, which is
// impossible against a registry that changes every time the fleet does.
typedef struct {
  const VvVectorSpecEntry* specs;
  size_t num_specs;
  const VvPlatformRangeEntry* ranges;
  size_t num_ranges;
  const VvGkeCosEntry* gke_cos_map;
  size_t num_gke_cos;
} VvSpecRegistry;

#ifdef __cplusplus
}  // extern "C"
#endif

#endif  // _VV_SPEC_H_
