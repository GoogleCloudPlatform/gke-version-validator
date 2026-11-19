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

// The sole translation unit that includes the generated spec tables. Everything
// else in this library talks to the registry through VvSpecRegistry, which is
// what makes the report renderer testable against synthetic data.
#include "vv_spec_builtin.h"

#include <stddef.h>

#include "validate_vectors_data.h"
#include "vv_spec.h"

// The generated registry is compiled in, so its shape is known at build time.
// Catching an overflow here beats discovering it in a customer's report: a
// dropped spec lowers the best achievable match score and turns a perfectly
// valid node into an inexplicable PARTIAL_MATCH. vv_report.c also warns at
// runtime, which covers synthetic registries that never pass through this file.
_Static_assert(VV_OBSERVED_MAX_SPECS_PER_PLATFORM <= VV_MAX_SPECS_PER_PLATFORM,
               "A platform has more version vector specs than "
               "VV_MAX_SPECS_PER_PLATFORM; raise the cap.");
_Static_assert(
    VV_OBSERVED_MAX_RANGES_PER_PLATFORM <= VV_MAX_RANGES_PER_PLATFORM,
    "A platform has more version ranges than VV_MAX_RANGES_PER_PLATFORM; "
    "raise the cap.");

void vv_spec_registry_builtin(VvSpecRegistry* out) {
  if (!out) return;
  out->specs = kVvVectorSpecs;
  out->num_specs = kVvVectorSpecsCount;
  out->ranges = kVvPlatformRanges;
  out->num_ranges = kVvPlatformRangesCount;
  out->gke_cos_map = kVvGkeCosMap;
  out->num_gke_cos = kVvGkeCosMapCount;
}
