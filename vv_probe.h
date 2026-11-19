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

#ifndef _VV_PROBE_H_
#define _VV_PROBE_H_

#include <stdbool.h>
#include <stddef.h>

#include "vv_spec.h"
#include "vv_system.h"

#ifdef __cplusplus
extern "C" {
#endif

// Live node discovery: everything in this library that touches the outside
// world. procfs, sysfs, the GCE metadata server, and the dynamic loader are all
// reached from here and nowhere else.
//
// Isolating them in one translation unit is the point. This is the only code in
// the validator that can block, deadlock the loader, or observe state that
// differs between two runs on the same node -- so it is the only code that
// needs auditing for those hazards. Everything else (vv_strbuf, vv_version,
// vv_report) is a pure function of its arguments.

// Where the probe looks, and what it is allowed to do while looking.
//
// Every one of these exists because the probe would otherwise be untestable:
// it hardcoded /proc, /sys, /usr/local, and the metadata server's link-local
// address, so there was no way to exercise ~600 lines of parsing without
// running on a real GPU node.
typedef struct {
  // Prefix applied to every filesystem path this library hardcodes. Empty (the
  // default) means the real root; a test can point it at a synthetic directory
  // tree.
  const char* root;

  // Dotted-quad address of the GCE metadata server. An empty string skips the
  // metadata probe entirely, which is what a test wants: the link-local address
  // is routable from a test runner and would otherwise answer with the runner's
  // own machine type, or hang.
  const char* metadata_ip;
  int metadata_port;
  // Total budget for the whole metadata exchange -- connect, request and
  // response together, not per step -- since all of it runs inside the
  // workload's open().
  int metadata_timeout_ms;

  // Whether the probe may call dlsym()/dlopen(RTLD_NOLOAD) to read CUDA and
  // NCCL versions out of already-resident libraries.
  //
  // Tests set this false. Not because the calls are unsafe there, but because
  // the answer would depend on whatever the test runner itself has loaded,
  // making the result of every CUDA/NCCL test a property of the build
  // environment rather than of the code under test.
  bool allow_dynamic_symbols;
} VvProbeConfig;

// Fills cfg with the production settings: real root, the GCE metadata server at
// 169.254.169.254:80 with a 2 s total deadline, dynamic symbol lookup enabled.
void vv_probe_config_defaults(VvProbeConfig* cfg);

// Collects all live system versions into out_sys without heap allocations.
//
// `reg` supplies the GKE->COS table used when the node image does not export
// COS_VERSION; only that one field of the registry is read. Passing the
// registry rather than reaching for the generated globals keeps this library
// free of the generated header, and mirrors vv_render_report's signature. A
// NULL reg simply skips the fallback.
//
// This performs blocking I/O: a deadline-bounded HTTP request to the metadata
// server, directory scans under /proc and /sys, and RTLD_NOLOAD lookups of
// already-resident CUDA/NCCL libraries. It never loads a library that is not
// already mapped into the process.
//
// NOT REENTRANT: the path, directory, and file-scanning scratch buffers are
// function-local statics, so that discovery keeps every stack frame small on
// whatever workload thread happened to enter the open() interceptor.
void vv_discover_system(const VvProbeConfig* cfg, const VvSpecRegistry* reg,
                        VvDiscoveredSystem* out_sys);

#ifdef __cplusplus
}  // extern "C"
#endif

#endif  // _VV_PROBE_H_
