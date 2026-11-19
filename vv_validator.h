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

#ifndef _VV_VALIDATOR_H_
#define _VV_VALIDATOR_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Writes len bytes of buf to stderr with raw write(2), retrying on EINTR and
// short writes. No stdio stream, buffer or lock is involved, so this is safe
// on an arbitrary workload thread inside open().
void vv_write_stderr(const char* buf, size_t len);

// Purges stale .vv_success* and .vv_lock* files from the `num_dirs` temporary
// directories in `dirs` (NULL, empty, duplicate, and non-writable entries are
// skipped): every marker whose newer of atime and mtime is more than
// `ttl_seconds` old is unlinked.
//
// NOT REENTRANT, NOT THREAD-SAFE: directory listings and paths go through
// static buffers. vv_run_validation() calls it under validation_mutex.
void vv_cleanup_stale_cache(const char* const* dirs, size_t num_dirs,
                            int64_t ttl_seconds);

// Main in-process validation entrypoint called by libvv_hook.so. Discovers the
// live system (vv_probe.h), renders the report against the compiled-in spec
// registry (vv_report.h), writes it to stderr, and returns the verdict. A
// report is emitted on success and on failure alike.
//
// NOT REENTRANT, NOT THREAD-SAFE, for the same reason as vv_render_report; see
// the contract in vv_report.h.
bool vv_run_validation(void);

// Reports whether the platform discovered by the most recent
// vv_run_validation() call was a Cloud TPU platform (1), a GPU platform (0), or
// unknown / not yet discovered (-1). Same locking contract as
// vv_run_validation(): callers must hold validation_mutex.
int vv_last_discovered_platform_is_tpu(void);

// Returns the "STATUS: <value>" text (e.g. "VALIDATED", "PARTIAL_MATCH
// (66.6%)") rendered by the most recent vv_run_validation() call. Same locking
// rules as vv_last_discovered_platform_is_tpu().
const char* vv_last_validation_status(void);

#ifdef __cplusplus
}  // extern "C"
#endif

#endif  // _VV_VALIDATOR_H_
