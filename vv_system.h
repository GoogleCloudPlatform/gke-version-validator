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

#ifndef _VV_SYSTEM_H_
#define _VV_SYSTEM_H_

#include <stdbool.h>

#include "vv_strbuf.h"
#include "vv_version.h"

#ifdef __cplusplus
extern "C" {
#endif

// Tells Clang's ControlFlowIntegrity sanitizer not to instrument a function
// that makes indirect calls through dlsym()-resolved function pointers across
// DSO boundaries.
#if defined(__has_attribute)
#define VV_HAVE_ATTRIBUTE(x) __has_attribute(x)
#else
#define VV_HAVE_ATTRIBUTE(x) 0
#endif

#if VV_HAVE_ATTRIBUTE(no_sanitize) && defined(__llvm__)
#if defined(__clang__) && !defined(__apple_build_version__) && \
    __clang_major__ >= 16
#define VV_ATTRIBUTE_NO_SANITIZE_CFI \
  __attribute__((no_sanitize("cfi", "kcfi")))
#else
#define VV_ATTRIBUTE_NO_SANITIZE_CFI __attribute__((no_sanitize("cfi")))
#endif
#else
#define VV_ATTRIBUTE_NO_SANITIZE_CFI
#endif

// A single discovered component: its semantic probe state paired with the
// human-readable string (version or diagnostic note) rendered in Table 1.
typedef struct {
  VvProbeState state;
  char value[VV_MAX_STR];
} VvDiscoveredField;

// Populates `field` with `state` and a NUL-terminated copy of `val`.
static inline void vv_field_set(VvDiscoveredField* field, VvProbeState state,
                                const char* val) {
  if (!field) return;
  field->state = state;
  vv_str_copy(field->value, sizeof(field->value), val ? val : "");
}

// Reports whether `platform` is a TPU platform identifier (PLATFORM_TPU_*).
static inline bool vv_is_tpu_platform(const char* platform) {
  return platform && vv_starts_with(platform, "PLATFORM_TPU_");
}

// Reports whether `platform` is a GPU platform identifier (PLATFORM_A* or
// PLATFORM_G*).
static inline bool vv_is_gpu_platform(const char* platform) {
  return platform && (vv_starts_with(platform, "PLATFORM_A") ||
                      vv_starts_with(platform, "PLATFORM_G"));
}

// The versions discovered on the live node.
//
// This is the data model shared between the probe side (which fills it in by
// reading procfs, sysfs, the metadata server and already-resident CUDA/NCCL
// libraries) and the report side (which is a pure function of it). It lives in
// its own header so neither side has to depend on the other.
//
// Every field uses a fixed-capacity, NUL-terminated buffer; there is no heap
// anywhere in this library. Probed components carry an explicit VvProbeState
// alongside their display string so the report and version matcher never need
// to reverse-parse display text.
typedef struct {
  char platform[VV_MAX_STR];
  // Raw GCE machine type the platform was inferred from (may be empty). Kept
  // so the report can show what was actually discovered when the platform
  // cannot be mapped to a known PLATFORM_* value.
  char machine_type[VV_MAX_STR];
  VvDiscoveredField gke_version;
  VvDiscoveredField cos_version;
  VvDiscoveredField gpu_driver;
  VvDiscoveredField cuda_toolkit;
  // True only when cuda_toolkit was read from the libcudart already loaded in
  // this process, i.e. it is the runtime the workload will actually use. Any
  // other source (version.json, CUDA_VERSION, torch's version.py) describes
  // what the image was built with, which is not proof of what will run, so the
  // report never aborts a workload on such a value.
  bool cuda_toolkit_from_runtime;
  VvDiscoveredField cuda_driver_max;
  VvDiscoveredField nccl;
  VvDiscoveredField pytorch_container;
  VvDiscoveredField unrestricted_container;
  VvDiscoveredField jax;
  VvDiscoveredField libtpu;
  VvDiscoveredField target_sm_arch;
  VvDiscoveredField asapd;
  VvDiscoveredField gvnic;
  VvDiscoveredField mlx_firmware;
  VvDiscoveredField net_plugin_version;
} VvDiscoveredSystem;

#ifdef __cplusplus
}  // extern "C"
#endif

#endif  // _VV_SYSTEM_H_
