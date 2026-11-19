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

#ifndef _VV_SPEC_BUILTIN_H_
#define _VV_SPEC_BUILTIN_H_

#include "vv_spec.h"

#ifdef __cplusplus
extern "C" {
#endif

// Fills out with the spec registry compiled into this binary, generated from
// the version vector registry at build time.
//
// This is the only way to reach the generated tables. It is deliberately
// separate from vv_spec.h so that the report renderer -- and its tests, which
// supply synthetic registries -- depend on the registry's *shape* without
// dragging in a multi-thousand-line generated header that changes every time
// the fleet does.
//
// The returned registry borrows static storage with program lifetime; the
// caller must not free or mutate it.
void vv_spec_registry_builtin(VvSpecRegistry* out);

#ifdef __cplusplus
}  // extern "C"
#endif

#endif  // _VV_SPEC_BUILTIN_H_
