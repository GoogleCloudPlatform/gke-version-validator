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

// GKE version vector validation entrypoint, run in-process from the open()
// interceptors in libvv_hook.c.
//
// This file is deliberately thin. All node discovery lives in vv_probe.c and
// all rendering in vv_report.c; what remains here is the cache-marker lifecycle
// and the three-step sequence that wires the two together against the
// compiled-in spec registry.
//
// RE-ENTRANCY: the open() calls below bind back through the PLT to
// the interceptors, because this translation unit is linked into libvv_hook.so
// and the interceptors are the exported definitions of open/openat/...
// Recursion is prevented solely by the thread-local `in_hook` flag in
// libvv_hook.c. Read the comment at the top of that file before restructuring
// anything here, and in particular before moving any of this work onto a
// helper thread.
//
// NO HEAP, NO STDIO STREAMS: this runs on an arbitrary workload thread,
// frequently while the workload's own allocator or the dynamic loader is
// mid-flight. Diagnostics go out through write(2), string formatting goes
// through VvStrBuf into caller-owned buffers, and directory walks use raw
// SYS_getdents64 rather than opendir()/readdir() (which allocate a ~32 KiB
// DIR buffer via malloc). Do not introduce malloc, opendir, fprintf, or
// anything that touches stdio streams or the heap.
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "vv_validator.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "vv_probe.h"
#include "vv_report.h"
#include "vv_spec.h"
#include "vv_spec_builtin.h"
#include "vv_strbuf.h"
#include "vv_system.h"

// Kernel ABI for getdents64(2). Defined locally because glibc's opendir()
// allocates a ~32 KiB DIR buffer via malloc(), and glibc's getdents64() wrapper
// requires GLIBC_2.30 (above our GLIBC_2.6 ceiling).
struct vv_linux_dirent64 {
  uint64_t d_ino;
  int64_t d_off;
  unsigned short d_reclen;
  unsigned char d_type;
  char d_name[];
};

static void vv_write_all(const char* buf, size_t len) {
  size_t total = 0;
  while (total < len) {
    ssize_t n = write(STDERR_FILENO, buf + total, len - total);
    if (n > 0) {
      total += (size_t)n;
    } else if (n < 0 && errno == EINTR) {
      continue;
    } else {
      break;
    }
  }
}

// Container stderr is usually a pipe, and pipe writes are only atomic up to
// PIPE_BUF (4096) bytes, so a multi-kilobyte report written in one call can be
// interleaved with workload threads' output. Emit one write(2) per line
// instead, each prefixed with "[vv_hook] " (unless already present) and capped
// below PIPE_BUF, so any interleaving happens on whole, attributable lines.
void vv_write_stderr(const char* buf, size_t len) {
  static const char kPrefix[] = "[vv_hook] ";
  const size_t plen = sizeof(kPrefix) - 1;
  char line[4096];
  size_t pos = 0;
  while (pos < len) {
    const char* start = buf + pos;
    const char* nl = memchr(start, '\n', len - pos);
    size_t llen = nl ? (size_t)(nl - start) : len - pos;
    pos += llen + (nl ? 1 : 0);
    size_t out = 0;
    if (llen < plen || memcmp(start, kPrefix, plen) != 0) {
      memcpy(line, kPrefix, plen);
      out = plen;
    }
    if (llen > sizeof(line) - 1 - out) llen = sizeof(line) - 1 - out;
    memcpy(line + out, start, llen);
    out += llen;
    line[out++] = '\n';
    vv_write_all(line, out);
  }
}

// Writes a three-part diagnostic line (prefix + val + suffix) to stderr
// without touching stdio streams or the heap.
static void vv_log_stderr_msg(const char* prefix, const char* val,
                              const char* suffix) {
  char line[VV_MAX_STR * 3];
  VvStrBuf b;
  vv_buf_init(&b, line, sizeof(line));
  vv_buf_append(&b, prefix);
  vv_buf_append(&b, val);
  vv_buf_append(&b, suffix);
  vv_write_stderr(b.data, b.len);
}

void vv_cleanup_stale_cache(const char* const* dirs, size_t num_dirs,
                            int64_t ttl_seconds) {
  if (!dirs || num_dirs == 0) return;
  time_t now = time(NULL);

  // Static, like the working storage in vv_run_validation(): this runs on a
  // workload thread whose stack size we do not control, beneath the PATH_MAX
  // buffers perform_validation_check() already holds. Not reentrant; see the
  // header.
  static _Alignas(struct vv_linux_dirent64) char dent_buf[4096];
  static char fpath[PATH_MAX];

  for (size_t d = 0; d < num_dirs; ++d) {
    const char* tdir = dirs[d];
    if (!tdir || tdir[0] == '\0' || access(tdir, W_OK) != 0) continue;
    bool dup = false;
    for (size_t prev = 0; prev < d; ++prev) {
      if (dirs[prev] && strcmp(dirs[prev], tdir) == 0) {
        dup = true;
        break;
      }
    }
    if (dup) continue;

    int dir_fd = open(tdir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir_fd < 0) continue;
    size_t tdir_len = strlen(tdir);
    for (;;) {
      long nread = syscall(SYS_getdents64, dir_fd, dent_buf, sizeof(dent_buf));
      if (nread < 0) {
        if (errno == EINTR) continue;
        break;
      }
      if (nread == 0) break;
      for (long pos = 0; pos < nread;) {
        const struct vv_linux_dirent64* dp =
            (const struct vv_linux_dirent64*)(dent_buf + pos);
        if (dp->d_reclen == 0) break;
        const char* fname = dp->d_name;
        pos += dp->d_reclen;
        if (!vv_starts_with(fname, ".vv_success") &&
            !vv_starts_with(fname, ".vv_lock")) {
          continue;
        }
        // Skip, never truncate: unlink() on a truncated join would remove
        // whatever file the shorter path happens to name.
        if (tdir_len + 1 + strlen(fname) >= sizeof(fpath)) continue;
        VvStrBuf pb;
        vv_buf_init(&pb, fpath, sizeof(fpath));
        vv_buf_append(&pb, tdir);
        vv_buf_append(&pb, "/");
        vv_buf_append(&pb, fname);

        struct stat st;
        if (stat(fpath, &st) == 0) {
          time_t last_used =
              (st.st_atime > st.st_mtime) ? st.st_atime : st.st_mtime;
          if ((int64_t)(now - last_used) > ttl_seconds) {
            vv_log_stderr_msg(
                "[vv_hook] Evicted stale cache marker (>12h inactive): ",
                fname, "\n");
            unlink(fpath);
          }
        }
      }
    }
    close(dir_fd);
  }
}

static int last_discovered_platform_is_tpu = -1;
static char last_validation_status[VV_MAX_STR] = "";

bool vv_run_validation(void) {
  const char* env_dir = getenv("VERSION_VECTOR_TMP_DIR");
  if (env_dir && env_dir[0] != '\0') {
    vv_cleanup_stale_cache(&env_dir, 1, 43200);
  } else {
    const char* const dirs[3] = {
        getenv("TMPDIR"),
        "/dev/shm",
        "/tmp",
    };
    vv_cleanup_stale_cache(dirs, 3, 43200);
  }

  // Static for the same reason as the arrays in vv_render_report(): together
  // these are ~34 KB and this runs on a workload thread whose stack size we do
  // not control. Callers are serialised by validation_mutex in libvv_hook.c and
  // this runs at most once per process.
  static VvDiscoveredSystem sys;
  static char report_buf[VV_REPORT_BUF_SIZE];

  // One registry, both consumers: the probe reads its GKE->COS table, the
  // renderer scores against its specs. This is the only translation unit that
  // knows the built-in registry exists.
  VvSpecRegistry reg;
  vv_spec_registry_builtin(&reg);

  VvProbeConfig cfg;
  vv_probe_config_defaults(&cfg);

  memset(&sys, 0, sizeof(sys));
  vv_discover_system(&cfg, &reg, &sys);
  last_discovered_platform_is_tpu = vv_is_tpu_platform(sys.platform)   ? 1
                                    : vv_is_gpu_platform(sys.platform) ? 0
                                                                       : -1;
  if (sys.platform[0] != '\0') {
    vv_log_stderr_msg("Inferred platform ", sys.platform,
                      " from instance metadata.\n");
  }

  bool ok = vv_render_report(&reg, &sys, report_buf, sizeof(report_buf));
  last_validation_status[0] = '\0';
  const char* status = strstr(report_buf, "STATUS: ");
  if (status) {
    status += sizeof("STATUS: ") - 1;
    size_t slen = strcspn(status, "\r\n");
    if (slen >= sizeof(last_validation_status)) {
      slen = sizeof(last_validation_status) - 1;
    }
    memcpy(last_validation_status, status, slen);
    last_validation_status[slen] = '\0';
  }

  size_t rlen = strlen(report_buf);
  if (rlen > 0) {
    vv_write_stderr(report_buf, rlen);
  }
  return ok;
}

int vv_last_discovered_platform_is_tpu(void) {
  return last_discovered_platform_is_tpu;
}

const char* vv_last_validation_status(void) { return last_validation_status; }
