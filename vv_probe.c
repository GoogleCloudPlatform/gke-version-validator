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

// Live node discovery for the version vector validator.
//
// RE-ENTRANCY: every open() below binds back through the PLT to the
// interceptors in libvv_hook.c, because this translation unit is linked into
// libvv_hook.so and those interceptors are the exported definitions of
// open/openat/... Recursion is prevented solely by the thread-local `in_hook`
// flag in libvv_hook.c. Read the comment at the top of that file before
// restructuring anything here, and in particular before moving any of this work
// onto a helper thread.
//
// NO HEAP, NO STDIO STREAMS: this runs on an arbitrary workload thread,
// frequently while the workload's own allocator or the dynamic loader is
// mid-flight. String building and formatting go through VvStrBuf into
// caller-owned buffers, and directory walks use raw SYS_getdents64 rather than
// opendir()/readdir() (which allocate a ~32 KiB DIR buffer via malloc). Do not
// introduce malloc, opendir, sscanf, fprintf, or anything that touches stdio
// streams or the heap.
//
// EVERY HARDCODED PATH GOES THROUGH vv_probe_path(). That is what makes
// fake-rootfs unit testing possible; a probe that opens a literal "/proc/..."
// is silently untestable, so do not add one.
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "vv_probe.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <link.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "vv_spec.h"
#include "vv_strbuf.h"
#include "vv_system.h"
#include "vv_version.h"

// Capacity for a rooted path. Larger than the 512 used for the unrooted
// literals so a temporary test-root directory prefix fits comfortably.
#define VV_PROBE_PATH_MAX 1024

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

void vv_probe_config_defaults(VvProbeConfig* cfg) {
  if (!cfg) return;
  cfg->root = "";
  cfg->metadata_ip = "169.254.169.254";
  cfg->metadata_port = 80;
  cfg->metadata_timeout_ms = 2000;
  cfg->allow_dynamic_symbols = true;
}

// Rewrites a path hardcoded in this file to sit under cfg->root. Returns false
// (and empties out) if the combined path does not fit in out_size.
static bool vv_probe_path(const VvProbeConfig* cfg, const char* abs_path,
                          char* out, size_t out_size) {
  if (!out || out_size == 0) return false;
  out[0] = '\0';
  if (!abs_path) return false;
  const char* root = (cfg && cfg->root) ? cfg->root : "";
  size_t root_len = strlen(root);
  size_t path_len = strlen(abs_path);
  if (root_len + path_len >= out_size) return false;
  VvStrBuf b;
  vv_buf_init(&b, out, out_size);
  vv_buf_append(&b, root);
  vv_buf_append(&b, abs_path);
  return true;
}

// ---------------------------------------------------------------------------
// File primitives
// ---------------------------------------------------------------------------

// Opens an already-resolved path for reading iff it is a regular file. Returns
// the fd, or -1.
//
// Every path this file reads is named by whoever built the workload image, so
// none of them can be trusted to be a regular file. A FIFO named METADATA or
// version.py would block a plain open() until a writer appears -- forever,
// inside the workload's open() -- and a character device would feed read()
// whatever it likes. O_NONBLOCK makes the open itself return at once for a
// FIFO; the fstat() then rejects everything that is not S_ISREG. O_NONBLOCK
// has no effect on reads from a regular file, procfs and sysfs files included.
static int vv_open_regular_file(const char* path) {
  int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
  if (fd < 0) return -1;
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    close(fd);
    return -1;
  }
  return fd;
}

// Reads up to buf_size-1 bytes of an already-resolved path. Returns false if
// the file is not a regular file, could not be opened, encountered a read
// error, or was empty.
static bool vv_read_file(const char* path, char* buf, size_t buf_size) {
  if (!path || !buf || buf_size == 0) return false;
  buf[0] = '\0';
  int fd = vv_open_regular_file(path);
  if (fd < 0) return false;
  size_t total = 0;
  while (total + 1 < buf_size) {
    ssize_t n = read(fd, buf + total, buf_size - 1 - total);
    if (n > 0) {
      total += (size_t)n;
    } else if (n == 0) {
      break;
    } else if (errno == EINTR) {
      continue;
    } else {
      close(fd);
      buf[0] = '\0';
      return false;
    }
  }
  close(fd);
  buf[total] = '\0';
  return total > 0;
}

// vv_read_file for a path hardcoded in this file.
static bool vv_probe_read_file(const VvProbeConfig* cfg, const char* abs_path,
                               char* buf, size_t buf_size) {
  static char rooted[VV_PROBE_PATH_MAX];
  if (!vv_probe_path(cfg, abs_path, rooted, sizeof(rooted))) return false;
  return vv_read_file(rooted, buf, buf_size);
}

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

// Return true to keep walking, false to stop early.
typedef bool (*VvDirVisitor)(const char* name, void* ctx);

// How deep vv_probe_walk_dir() calls may nest. Discovery nests exactly once:
// the pythonX.Y walk of a lib root (vv_py_pkg_dir_visitor) reads each
// interpreter's site-packages, which walks that directory for *.dist-info
// (vv_read_py_pkg_from_site_dir).
#define VV_PROBE_WALK_MAX_DEPTH 2

// Invokes `visitor` for each non-dot entry in `abs_dir` (rooted under
// cfg->root) until the directory ends or `visitor` returns false.
//
// Visitors may start one nested walk. Each nesting level has its own static
// getdents64 buffer: when every level shared one, the inner walk overwrote the
// listing the outer walk was still parsing, which silently ended the outer
// walk. A walk that would nest deeper than VV_PROBE_WALK_MAX_DEPTH visits
// nothing at all rather than reuse a buffer that is in use.
//
// NOT REENTRANT across threads: the buffers are static so that a walk does not
// put 5 KiB per level on the workload thread's stack. All callers are
// serialised by validation_mutex.
static void vv_probe_walk_dir(const VvProbeConfig* cfg, const char* abs_dir,
                              VvDirVisitor visitor, void* ctx) {
  static _Alignas(struct vv_linux_dirent64) char
      dent_bufs[VV_PROBE_WALK_MAX_DEPTH][4096];
  static char rooted_bufs[VV_PROBE_WALK_MAX_DEPTH][VV_PROBE_PATH_MAX];
  static int depth = 0;

  if (!abs_dir || !visitor || depth >= VV_PROBE_WALK_MAX_DEPTH) return;
  char* rooted = rooted_bufs[depth];
  if (!vv_probe_path(cfg, abs_dir, rooted, VV_PROBE_PATH_MAX)) return;
  int fd = open(rooted, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NONBLOCK);
  if (fd < 0) return;

  char* dent_buf = dent_bufs[depth];
  ++depth;
  bool keep_going = true;
  while (keep_going) {
    long nread = syscall(SYS_getdents64, fd, dent_buf, sizeof(dent_bufs[0]));
    if (nread < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (nread == 0) break;
    for (long pos = 0; pos < nread && keep_going;) {
      const struct vv_linux_dirent64* d =
          (const struct vv_linux_dirent64*)(dent_buf + pos);
      if (d->d_reclen == 0 || pos + d->d_reclen > nread) break;
      if (d->d_name[0] != '.') {
        keep_going = visitor(d->d_name, ctx);
      }
      pos += d->d_reclen;
    }
  }
  --depth;
  close(fd);
}

// stat() regular-file existence check for a path hardcoded in this file.
static bool vv_probe_exists(const VvProbeConfig* cfg, const char* abs_path) {
  static char rooted[VV_PROBE_PATH_MAX];
  if (!vv_probe_path(cfg, abs_path, rooted, sizeof(rooted))) return false;
  struct stat st;
  return stat(rooted, &st) == 0 && S_ISREG(st.st_mode);
}

// Return true to keep scanning, false to stop early.
typedef bool (*VvStringVisitor)(const char* s, void* ctx);

// Most bytes vv_scan_file_strings() reads from one file. Version banners sit
// in .rodata, well inside this in every plugin seen so far; the cap bounds the
// time spent inside the workload's open() if the path names something huge.
#define VV_SCAN_FILE_MAX_BYTES (64u << 20)

// Invokes `visitor` once for every run of >= min_len printable ASCII bytes in
// the first VV_SCAN_FILE_MAX_BYTES of `filepath` until EOF or `visitor` returns
// false. Used to pull version strings out of stripped binaries. Does nothing
// unless `filepath` is a regular file.
//
// NOT REENTRANT: the scratch buffers are function-local statics so that this
// does not put ~9 KB on the stack of whatever workload thread happened to
// enter the interceptor. All callers are serialised by validation_mutex, and
// no visitor may call back into this function.
static void vv_scan_file_strings(const char* filepath, size_t min_len,
                                 VvStringVisitor visitor, void* ctx) {
  if (!filepath || !visitor) return;
  int fd = vv_open_regular_file(filepath);
  if (fd < 0) return;

  static char buf[8192];
  static char cur[1024];

  size_t cur_len = 0;
  size_t scanned = 0;
  bool keep_going = true;
  while (keep_going && scanned < VV_SCAN_FILE_MAX_BYTES) {
    ssize_t n = read(fd, buf, sizeof(buf));
    if (n < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (n == 0) break;
    scanned += (size_t)n;
    for (ssize_t i = 0; i < n && keep_going; ++i) {
      unsigned char c = (unsigned char)buf[i];
      if (c >= 0x20 && c <= 0x7E) {
        if (cur_len + 1 < sizeof(cur)) cur[cur_len++] = (char)c;
      } else {
        if (cur_len >= min_len) {
          cur[cur_len] = '\0';
          keep_going = visitor(cur, ctx);
        }
        cur_len = 0;
      }
    }
  }
  if (keep_going && cur_len >= min_len) {
    cur[cur_len] = '\0';
    (void)visitor(cur, ctx);
  }
  close(fd);
}

// ---------------------------------------------------------------------------
// Dynamic symbol lookup
// ---------------------------------------------------------------------------

typedef struct {
  const char* const* prefixes;
  size_t num_prefixes;
  char path[VV_PROBE_PATH_MAX];
} VvResidentSoCtx;

static int vv_find_resident_so_visitor(struct dl_phdr_info* info, size_t size,
                                       void* raw_ctx) {
  (void)size;
  if (!info || !info->dlpi_name || info->dlpi_name[0] == '\0') return 0;
  const char* slash = strrchr(info->dlpi_name, '/');
  const char* base = slash ? (slash + 1) : info->dlpi_name;
  VvResidentSoCtx* ctx = (VvResidentSoCtx*)raw_ctx;
  for (size_t i = 0; i < ctx->num_prefixes; ++i) {
    if (vv_starts_with(base, ctx->prefixes[i])) {
      if (strlen(info->dlpi_name) >= sizeof(ctx->path)) return 0;
      vv_str_copy(ctx->path, sizeof(ctx->path), info->dlpi_name);
      return 1;
    }
  }
  return 0;
}

// Resolves `symbol` from a shared library whose basename starts with one of
// `prefixes` iff that library is ALREADY mapped into the process. Never loads
// anything, never allocates on the heap, never touches the filesystem, and
// leaves the caller's pending dlerror() state untouched. Does nothing at all
// when cfg->allow_dynamic_symbols is false.
//
// This runs inside an open() interceptor, on an arbitrary workload thread,
// frequently while libcuda.so.1 is initialising. A real dlopen() there maps
// files, allocates TLS, and -- worst of all -- runs the new library's ELF
// constructors at that arbitrary point in the workload's execution. Even
// dlopen(..., RTLD_NOLOAD) and dlsym(RTLD_DEFAULT, ...) are unsafe to call
// speculatively:
//   * On every failed dlopen() or dlsym(), glibc's _dl_signal_error /
//     _dlerror_run allocates an exception string on the heap, and draining
//     dlerror() calls __asprintf() -- violating our zero-heap contract and
//     wiping any pending dlerror() message the workload has not read yet.
//   * When a library is not loaded, glibc's _dl_map_object searches the
//     filesystem (ld.so.cache, LD_LIBRARY_PATH, default lib dirs) and opens
//     candidate files before checking RTLD_NOLOAD.
//
// Asking dl_iterate_phdr() first avoids both hazards: it walks the loader's
// link_map in memory without allocating or touching disk. Only when a matching
// library is already resident do we pass its exact dlpi_name to
// dlopen(RTLD_NOLOAD | RTLD_LAZY) + dlsym(handle, ...), which succeed without
// entering the error path, and then dlclose(handle) to drop our reference so
// the library's refcount is unchanged (it was already resident, so our balanced
// dlclose decrements the count back to >= 1 and never unloads it).
static void* vv_probe_resident_dlsym(const VvProbeConfig* cfg,
                                     const char* const* prefixes,
                                     size_t num_prefixes, const char* symbol) {
  if (!cfg || !cfg->allow_dynamic_symbols || !prefixes || num_prefixes == 0 ||
      !symbol) {
    return NULL;
  }
  static VvResidentSoCtx ctx;
  ctx.prefixes = prefixes;
  ctx.num_prefixes = num_prefixes;
  ctx.path[0] = '\0';
  if (dl_iterate_phdr(vv_find_resident_so_visitor, &ctx) == 0 ||
      ctx.path[0] == '\0') {
    return NULL;
  }
  void* handle = dlopen(ctx.path, RTLD_NOLOAD | RTLD_LAZY);
  if (!handle) return NULL;
  void* sym = dlsym(handle, symbol);
  dlclose(handle);
  return sym;
}

// ---------------------------------------------------------------------------
// Platform
// ---------------------------------------------------------------------------

static void vv_map_machine_type_to_platform(const char* machine_type_raw,
                                            char* out, size_t out_size) {
  if (!out || out_size == 0) return;
  out[0] = '\0';
  char mt[VV_MAX_STR];
  vv_str_trim(mt, sizeof(mt), machine_type_raw);
  const char* slash = strrchr(mt, '/');
  const char* base = slash ? (slash + 1) : mt;
  if (vv_starts_with(base, "a3-high")) {
    vv_str_copy(out, out_size, "PLATFORM_A3_HIGH");
  } else if (vv_starts_with(base, "a3-edge")) {
    vv_str_copy(out, out_size, "PLATFORM_A3_EDGE");
  } else if (vv_starts_with(base, "a3-mega")) {
    vv_str_copy(out, out_size, "PLATFORM_A3_MEGA");
  } else if (vv_starts_with(base, "a3-ultra")) {
    vv_str_copy(out, out_size, "PLATFORM_A3_ULTRA");
  } else if (vv_starts_with(base, "a4x-max") ||
             vv_starts_with(base, "a4xmax-")) {
    vv_str_copy(out, out_size, "PLATFORM_A4X_MAX");
  } else if (vv_starts_with(base, "a4x-")) {
    vv_str_copy(out, out_size, "PLATFORM_A4X");
  } else if (vv_starts_with(base, "a4-")) {
    vv_str_copy(out, out_size, "PLATFORM_A4");
  } else if (vv_starts_with(base, "a5x-max") ||
             vv_starts_with(base, "a5xmax-")) {
    vv_str_copy(out, out_size, "PLATFORM_A5X_MAX");
  } else if (vv_starts_with(base, "a5x-")) {
    vv_str_copy(out, out_size, "PLATFORM_A5X");
  } else if (vv_starts_with(base, "ct4p-") || vv_starts_with(base, "ct4l-")) {
    vv_str_copy(out, out_size, "PLATFORM_TPU_V4");
  } else if (vv_starts_with(base, "ct5l-") || vv_starts_with(base, "ct5lp-")) {
    vv_str_copy(out, out_size, "PLATFORM_TPU_V5E");
  } else if (vv_starts_with(base, "ct5p-")) {
    vv_str_copy(out, out_size, "PLATFORM_TPU_V5P");
  } else if (vv_starts_with(base, "ct6e-") || vv_starts_with(base, "ct6ea-")) {
    vv_str_copy(out, out_size, "PLATFORM_TPU_V6E");
  } else if (vv_starts_with(base, "tpu7x-") || vv_starts_with(base, "tpu7-")) {
    vv_str_copy(out, out_size, "PLATFORM_TPU_V7X");
  }
  // Deliberately no catch-all. This previously mapped every unrecognised
  // machine type to PLATFORM_TPU_GEN7, which is not present in the generated
  // spec registry at all -- so real GPU shapes such as a2-highgpu-8g and
  // g2-standard-* were scored against a nonexistent platform. Leaving `out`
  // empty routes to the "platform could not be inferred" path, which reports
  // the raw machine type and permits the workload to run.
}

// Milliseconds on the monotonic clock, or -1 if it cannot be read.
//
// Goes through syscall() rather than clock_gettime(): on x86-64 the latter is
// versioned GLIBC_2.17, above the GLIBC_2.6 ceiling libvv_hook.so holds to
// (enforced by `make test`). Skipping the vDSO costs nothing at a handful of
// calls per validation.
//
// `ts` is zero-initialised before the raw syscall() because MemorySanitizer
// does not intercept variadic syscall(SYS_clock_gettime, ...) to unpoison `ts`.
static int64_t vv_monotonic_ms(void) {
  struct timespec ts = {0, 0};
  if (syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &ts) != 0) return -1;
  return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

// Waits until sock is ready for `events`. Returns false once deadline_ms (on
// the vv_monotonic_ms clock) has passed, or on a poll error.
static bool vv_poll_until(int sock, short events, int64_t deadline_ms) {
  for (;;) {
    int64_t now = vv_monotonic_ms();
    if (now < 0 || now >= deadline_ms) return false;
    int64_t remaining = deadline_ms - now;
    int timeout_ms = (remaining > INT_MAX) ? INT_MAX : (int)remaining;
    struct pollfd pfd = {sock, events, 0};
    int pr = poll(&pfd, 1, timeout_ms);
    // POLLERR and POLLHUP count as ready: the next socket call reports them.
    if (pr > 0) return true;
    if (pr == 0 || errno != EINTR) return false;
  }
}

// Connects to addr before deadline_ms and leaves sock NON-BLOCKING, so that
// every later step of the exchange is bounded by the same deadline. A plain
// blocking connect() cannot be bounded at all: SO_SNDTIMEO does not apply to
// connect() on Linux, so a blackholed metadata server would stall here for the
// kernel's full SYN retry budget (tcp_syn_retries=6, roughly 127 seconds) --
// inside the workload's open().
static bool vv_connect_until(int sock, const struct sockaddr_in* addr,
                             int64_t deadline_ms) {
  int flags = fcntl(sock, F_GETFL, 0);
  if (flags < 0 || fcntl(sock, F_SETFL, flags | O_NONBLOCK) < 0) return false;
  if (connect(sock, (const struct sockaddr*)addr, sizeof(*addr)) == 0) {
    return true;
  }
  if (errno != EINPROGRESS) return false;
  if (!vv_poll_until(sock, POLLOUT, deadline_ms)) return false;
  int so_error = 0;
  socklen_t len = sizeof(so_error);
  return getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_error, &len) == 0 &&
         so_error == 0;
}

// Sends all len bytes of buf on the non-blocking sock before deadline_ms.
//
// MSG_NOSIGNAL is load-bearing: without it, a metadata server that resets the
// connection turns this send() into a SIGPIPE, whose default action kills the
// workload that merely called open().
static bool vv_send_until(int sock, const char* buf, size_t len,
                          int64_t deadline_ms) {
  size_t sent = 0;
  while (sent < len) {
    ssize_t n = send(sock, buf + sent, len - sent, MSG_NOSIGNAL);
    if (n > 0) {
      sent += (size_t)n;
    } else if (n < 0 && errno == EINTR) {
      continue;
    } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) &&
               vv_poll_until(sock, POLLOUT, deadline_ms)) {
      continue;
    } else {
      return false;
    }
  }
  return true;
}

// Reads from the non-blocking sock into buf until clean EOF (recv == 0) before
// deadline_ms, NUL-terminates buf, and returns true when at least one byte was
// received. Returns false on socket error, deadline expiry, an empty response,
// or if the response fills cap bytes without reaching EOF, so a truncated body
// (e.g. "a4x-" cut off before "maxgpu-4g") is never mistaken for a complete
// machine type.
static bool vv_recv_until(int sock, char* buf, size_t cap,
                          int64_t deadline_ms) {
  if (!buf || cap == 0) return false;
  size_t total = 0;
  while (total < cap - 1) {
    ssize_t n = recv(sock, buf + total, cap - 1 - total, 0);
    if (n > 0) {
      total += (size_t)n;
    } else if (n == 0) {
      buf[total] = '\0';
      return total > 0;
    } else if (errno == EINTR) {
      continue;
    } else if ((errno == EAGAIN || errno == EWOULDBLOCK) &&
               vv_poll_until(sock, POLLIN, deadline_ms)) {
      continue;
    } else {
      buf[0] = '\0';
      return false;
    }
  }
  buf[0] = '\0';
  return false;
}

// Asks the GCE metadata server for this instance's machine type.
//
// cfg->metadata_timeout_ms bounds the WHOLE exchange -- connect, send and
// every recv -- not each step. Per-call timeouts (SO_RCVTIMEO) restart on every
// byte, so a server dribbling a byte just inside the timeout could hold the
// workload's open() for far longer than the configured budget.
static void vv_fetch_machine_type(const VvProbeConfig* cfg, char* out,
                                  size_t out_size) {
  if (!out || out_size == 0) return;
  out[0] = '\0';
  if (!cfg || !cfg->metadata_ip || cfg->metadata_ip[0] == '\0') return;
  if (cfg->metadata_port <= 0 || cfg->metadata_port > 65535 ||
      cfg->metadata_timeout_ms <= 0) {
    return;
  }

  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons((uint16_t)cfg->metadata_port);
  if (inet_pton(AF_INET, cfg->metadata_ip, &addr.sin_addr) != 1) return;

  const int64_t start_ms = vv_monotonic_ms();
  if (start_ms < 0) return;
  const int64_t deadline_ms = start_ms + cfg->metadata_timeout_ms;

  // SOCK_CLOEXEC: a workload thread that fork+execs while we are waiting must
  // not inherit this descriptor.
  int sock = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (sock < 0) return;

  const char kReq[] =
      "GET /computeMetadata/v1/instance/machine-type HTTP/1.0\r\n"
      "Host: metadata.google.internal\r\n"
      "Metadata-Flavor: Google\r\n"
      "Connection: close\r\n\r\n";
  static char resp[1024];
  const bool ok = vv_connect_until(sock, &addr, deadline_ms) &&
                  vv_send_until(sock, kReq, sizeof(kReq) - 1, deadline_ms) &&
                  vv_recv_until(sock, resp, sizeof(resp), deadline_ms);
  close(sock);
  if (!ok) return;

  const char* body = strstr(resp, "\r\n\r\n");
  if ((vv_starts_with(resp, "HTTP/1.0 200") ||
       vv_starts_with(resp, "HTTP/1.1 200")) &&
      body != NULL) {
    vv_str_trim(out, out_size, body + 4);
  }
}

// Resolves the platform, and reports the raw machine type it was derived from
// in machine_type_out (may be left empty). machine_type_out is populated even
// when the platform cannot be mapped, so the report can show what was found.
static void vv_get_platform(const VvProbeConfig* cfg, char* out,
                            size_t out_size, char* machine_type_out,
                            size_t machine_type_size) {
  if (!out || out_size == 0) return;
  out[0] = '\0';
  if (machine_type_out && machine_type_size > 0) machine_type_out[0] = '\0';

  const char* env_plat = getenv("VV_PLATFORM");
  if (env_plat && env_plat[0] != '\0') {
    if (machine_type_out) {
      vv_str_copy(machine_type_out, machine_type_size, env_plat);
    }
    if (vv_starts_with(env_plat, "PLATFORM_")) {
      vv_str_copy(out, out_size, env_plat);
      return;
    }
    vv_map_machine_type_to_platform(env_plat, out, out_size);
    return;
  }

  char machine_type[VV_MAX_STR];
  vv_fetch_machine_type(cfg, machine_type, sizeof(machine_type));
  if (machine_type[0] == '\0') return;
  if (machine_type_out) {
    vv_str_copy(machine_type_out, machine_type_size, machine_type);
  }
  vv_map_machine_type_to_platform(machine_type, out, out_size);
}

// ---------------------------------------------------------------------------
// GPU driver, CUDA, NCCL
// ---------------------------------------------------------------------------

static void vv_get_driver_version(const VvProbeConfig* cfg,
                                  VvDiscoveredField* out) {
  static char buf[1024];
  if (vv_probe_read_file(cfg, "/sys/module/nvidia/version", buf, sizeof(buf))) {
    vv_str_trim(out->value, sizeof(out->value), buf);
    if (out->value[0] != '\0') {
      out->state = kVvProbeValid;
      return;
    }
  }
  if (vv_probe_read_file(cfg, "/proc/driver/nvidia/version", buf,
                         sizeof(buf))) {
    static const char kKernelModule[] = "Kernel Module";
    const char* km = strstr(buf, kKernelModule);
    if (km && vv_first_token(out->value, sizeof(out->value),
                             km + sizeof(kKernelModule) - 1)) {
      out->state = kVvProbeValid;
      return;
    }
  }

  vv_field_set(out, kVvProbeNotApplicable, "N/A (No GPU/driver on node)");
}


static VV_ATTRIBUTE_NO_SANITIZE_CFI void vv_get_cuda_driver_max_version(
    const VvProbeConfig* cfg, VvDiscoveredField* out) {
  typedef int (*CuDriverGetVersionFn)(int*);
  static const char* const kLibCudaPrefixes[] = {"libcuda.so"};
  void* sym = vv_probe_resident_dlsym(cfg, kLibCudaPrefixes, 1,
                                      "cuDriverGetVersion");
  int ver = 0;
  if (sym && ((CuDriverGetVersionFn)sym)(&ver) == 0 && ver > 0) {
    out->state = kVvProbeValid;
    VvStrBuf b;
    vv_buf_init(&b, out->value, sizeof(out->value));
    vv_buf_appendf(&b, "%d.%d", ver / 1000, (ver % 1000) / 10);
    return;
  }
  vv_field_set(out, kVvProbeNotApplicable, kVvValNotAvailable);
}

// Reads a quoted string assignment out of a Python version.py file, e.g.
// `__version__ = '2.4.0+cu121'`, `cuda = '12.1'`, or JAX's wheel-stamped
// `_release_version: str = '0.9.1'` / `_version = "0.9.1"` (where
// `__version__ = _get_version_string()` is not a literal). Writes to `out` and
// returns true only when a non-empty, non-"None" quoted value is found.
static bool vv_read_torch_field_from_file(const VvProbeConfig* cfg,
                                          const char* abs_path,
                                          const char* field_name, char* out,
                                          size_t out_size) {
  static char content[8192];
  if (!vv_probe_read_file(cfg, abs_path, content, sizeof(content))) {
    return false;
  }
  const bool want_version = (strcmp(field_name, "__version__") == 0);
  char fallback_ver[128] = "";
  char* saveptr = NULL;
  for (char* line = strtok_r(content, "\n", &saveptr); line;
       line = strtok_r(NULL, "\n", &saveptr)) {
    char trimmed[256];
    vv_str_trim(trimmed, sizeof(trimmed), line);
    char* eq = strchr(trimmed, '=');
    if (!eq) continue;
    *eq = '\0';
    char* colon = strchr(trimmed, ':');
    if (colon) *colon = '\0';
    char lhs[64];
    vv_str_trim(lhs, sizeof(lhs), trimmed);
    bool exact_match = (strcmp(lhs, field_name) == 0) ||
                       (want_version && strcmp(lhs, "_release_version") == 0);
    bool fallback_match = want_version && (strcmp(lhs, "_version") == 0);
    if (!exact_match && !fallback_match) continue;
    char rhs[128];
    vv_str_trim(rhs, sizeof(rhs), eq + 1);
    size_t rlen = strlen(rhs);
    if (rlen >= 2 && ((rhs[0] == '\'' && rhs[rlen - 1] == '\'') ||
                      (rhs[0] == '"' && rhs[rlen - 1] == '"'))) {
      rhs[rlen - 1] = '\0';
      if (strcmp(rhs + 1, "None") != 0 && rhs[1] != '\0') {
        if (exact_match) {
          vv_str_copy(out, out_size, rhs + 1);
          return true;
        }
        vv_str_copy(fallback_ver, sizeof(fallback_ver), rhs + 1);
      }
    }
  }
  if (fallback_ver[0] != '\0') {
    vv_str_copy(out, out_size, fallback_ver);
    return true;
  }
  return false;
}

static bool vv_ascii_name_eq(const char* a, const char* b, size_t n) {
  for (size_t i = 0; i < n; ++i) {
    unsigned char ca = (unsigned char)a[i];
    unsigned char cb = (unsigned char)b[i];
    if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca - 'A' + 'a');
    if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb - 'A' + 'a');
    if (ca != cb) return false;
  }
  return a[n] == '\0';
}

// Reads the `Version:` RFC 822 header from a wheel's `.dist-info/METADATA`
// file, verifying that any `Name:` header matches the package named by
// `dist_info_prefix` (e.g. "libtpu-" -> "libtpu"). Sets `*name_mismatch` to
// true if a `Name:` header is present and names a different package.
static bool vv_read_dist_info_metadata_version(const VvProbeConfig* cfg,
                                               const char* abs_path,
                                               const char* dist_info_prefix,
                                               bool* name_mismatch, char* out,
                                               size_t out_size) {
  if (name_mismatch) *name_mismatch = false;
  static char content[4096];
  if (!vv_probe_read_file(cfg, abs_path, content, sizeof(content))) {
    return false;
  }
  size_t pkg_len = dist_info_prefix ? strlen(dist_info_prefix) : 0;
  if (pkg_len > 0 && dist_info_prefix[pkg_len - 1] == '-') {
    --pkg_len;
  }
  char version[VV_MAX_STR] = "";
  char* saveptr = NULL;
  for (char* line = strtok_r(content, "\n", &saveptr); line;
       line = strtok_r(NULL, "\n", &saveptr)) {
    char trimmed[256];
    vv_str_trim(trimmed, sizeof(trimmed), line);
    if (vv_starts_with(trimmed, "Name:")) {
      char pkg_name[128];
      vv_str_trim(pkg_name, sizeof(pkg_name), trimmed + sizeof("Name:") - 1);
      if (pkg_len > 0 &&
          !vv_ascii_name_eq(pkg_name, dist_info_prefix, pkg_len)) {
        if (name_mismatch) *name_mismatch = true;
        return false;
      }
      continue;
    }
    if (vv_starts_with(trimmed, "Version:") && version[0] == '\0') {
      vv_str_trim(version, sizeof(version), trimmed + sizeof("Version:") - 1);
    }
  }
  if (version[0] != '\0') {
    vv_str_copy(out, out_size, version);
    return true;
  }
  return false;
}

typedef struct {
  const VvProbeConfig* cfg;
  const char* site_dir;
  const char* dist_info_prefix;
  char* out;
  size_t out_size;
} VvDistInfoWalkCtx;

static bool vv_dist_info_dir_visitor(const char* name, void* raw_ctx) {
  VvDistInfoWalkCtx* ctx = (VvDistInfoWalkCtx*)raw_ctx;
  if (!ctx->dist_info_prefix || !vv_starts_with(name, ctx->dist_info_prefix)) {
    return true;
  }
  static const char kSuffix[] = ".dist-info";
  const size_t suffix_len = sizeof(kSuffix) - 1;
  size_t name_len = strlen(name);
  size_t prefix_len = strlen(ctx->dist_info_prefix);
  if (name_len <= prefix_len + suffix_len ||
      !isdigit((unsigned char)name[prefix_len]) ||
      strcmp(name + name_len - suffix_len, kSuffix) != 0) {
    return true;
  }

  static char meta_path[VV_PROBE_PATH_MAX];
  VvStrBuf pb;
  vv_buf_init(&pb, meta_path, sizeof(meta_path));
  vv_buf_append(&pb, ctx->site_dir);
  vv_buf_append(&pb, "/");
  vv_buf_append(&pb, name);
  vv_buf_append(&pb, "/METADATA");
  bool name_mismatch = false;
  if (vv_read_dist_info_metadata_version(ctx->cfg, meta_path,
                                         ctx->dist_info_prefix, &name_mismatch,
                                         ctx->out, ctx->out_size)) {
    return false;
  }
  if (name_mismatch) {
    return true;
  }

  size_t ver_len = name_len - prefix_len - suffix_len;
  if (ver_len > 0 && ver_len < ctx->out_size) {
    memcpy(ctx->out, name + prefix_len, ver_len);
    ctx->out[ver_len] = '\0';
    return false;
  }
  return true;
}

static bool vv_read_py_pkg_from_site_dir(const VvProbeConfig* cfg,
                                         const char* site_dir,
                                         const char* pkg_version_rel,
                                         const char* dist_info_prefix,
                                         const char* field_name, char* out,
                                         size_t out_size) {
  if (pkg_version_rel && pkg_version_rel[0] != '\0') {
    static char path[VV_PROBE_PATH_MAX];
    VvStrBuf pb;
    vv_buf_init(&pb, path, sizeof(path));
    vv_buf_append(&pb, site_dir);
    vv_buf_append(&pb, "/");
    vv_buf_append(&pb, pkg_version_rel);
    if (vv_read_torch_field_from_file(cfg, path, field_name, out, out_size)) {
      return true;
    }
  }
  if (dist_info_prefix && dist_info_prefix[0] != '\0') {
    VvDistInfoWalkCtx dctx = {cfg, site_dir, dist_info_prefix, out, out_size};
    vv_probe_walk_dir(cfg, site_dir, vv_dist_info_dir_visitor, &dctx);
    if (out[0] != '\0') return true;
  }
  return false;
}

typedef struct {
  int major;
  int minor;
  char suffix[16];
} VvPyDirVer;

// Parses the "<major>[.<minor>][<suffix>]" tail of a "python..." directory
// name (e.g. "3.13", "3.13t", "3.10"). Leading digits of each numeric segment
// are parsed as integers rather than via vv_compare_versions(), which falls
// back to lexical strcmp whenever a segment has a non-digit suffix like "13t"
// (causing "9" > "13t" > "12" > "9").
static bool vv_parse_py_dir_ver(const char* s, VvPyDirVer* out) {
  if (!s || s[0] < '0' || s[0] > '9' || !out) return false;
  int major = 0;
  const char* p = s;
  while (*p >= '0' && *p <= '9') {
    if (major > (INT_MAX - (*p - '0')) / 10) return false;
    major = major * 10 + (*p - '0');
    ++p;
  }
  int minor = -1;
  if (*p == '.') {
    ++p;
    if (*p < '0' || *p > '9') return false;
    minor = 0;
    while (*p >= '0' && *p <= '9') {
      if (minor > (INT_MAX - (*p - '0')) / 10) return false;
      minor = minor * 10 + (*p - '0');
      ++p;
    }
  }
  out->major = major;
  out->minor = minor;
  vv_str_copy(out->suffix, sizeof(out->suffix), p);
  return true;
}

// Compares two parsed pythonX.Y directory versions numerically on (major,
// minor), ranking a plain release (empty suffix, e.g. "3.13") just above a
// tagged variant of the same release (e.g. free-threaded "3.13t").
static int vv_cmp_py_dir_ver(const VvPyDirVer* a, const VvPyDirVer* b) {
  if (a->major != b->major) return (a->major < b->major) ? -1 : 1;
  if (a->minor != b->minor) return (a->minor < b->minor) ? -1 : 1;
  const bool a_plain = (a->suffix[0] == '\0');
  const bool b_plain = (b->suffix[0] == '\0');
  if (a_plain != b_plain) return a_plain ? 1 : -1;
  int scmp = strcmp(a->suffix, b->suffix);
  return (scmp < 0) ? -1 : (scmp > 0 ? 1 : 0);
}

typedef struct {
  const VvProbeConfig* cfg;
  const char* lib_root;
  const char* pkg_version_rel;
  const char* dist_info_prefix;
  const char* field_name;
  bool has_best;
  VvPyDirVer best_py_ver;
  char* out;
  size_t out_size;
} VvPyPkgWalkCtx;

static bool vv_py_pkg_dir_visitor(const char* name, void* raw_ctx) {
  VvPyPkgWalkCtx* ctx = (VvPyPkgWalkCtx*)raw_ctx;
  if (!vv_starts_with(name, "python") || strlen(name) > 32) {
    return true;
  }
  VvPyDirVer py_ver;
  if (!vv_parse_py_dir_ver(name + 6, &py_ver)) {
    return true;
  }
  // Reject versions <= the best match seen so far before calling open(), so
  // any match below is strictly newer than ctx->best_py_ver.
  if (ctx->has_best && vv_cmp_py_dir_ver(&py_ver, &ctx->best_py_ver) <= 0) {
    return true;
  }
  static const char* const kSiteDirs[] = {
      "/dist-packages",
      "/site-packages",
  };
  for (size_t i = 0; i < sizeof(kSiteDirs) / sizeof(kSiteDirs[0]); ++i) {
    static char site_dir[VV_PROBE_PATH_MAX];
    VvStrBuf pb;
    vv_buf_init(&pb, site_dir, sizeof(site_dir));
    vv_buf_append(&pb, ctx->lib_root);
    vv_buf_append(&pb, "/");
    vv_buf_append(&pb, name);
    vv_buf_append(&pb, kSiteDirs[i]);
    char candidate[VV_MAX_STR] = "";
    if (vv_read_py_pkg_from_site_dir(ctx->cfg, site_dir, ctx->pkg_version_rel,
                                     ctx->dist_info_prefix, ctx->field_name,
                                     candidate, sizeof(candidate))) {
      vv_str_copy(ctx->out, ctx->out_size, candidate);
      ctx->best_py_ver = py_ver;
      ctx->has_best = true;
      // Stop checking site-packages for this pythonX.Y, but return true so
      // vv_probe_walk_dir continues scanning ctx->lib_root in case a higher
      // pythonX.Y appears later in getdents64 order.
      return true;
    }
  }
  return true;
}

// Walks /usr/local/lib/python*, /opt/conda/lib/python*, and /usr/lib/python*
// to read `field_name` out of `<pkg_version_rel>` (e.g. "torch/version.py" or
// "jax/version.py") or `<dist_info_prefix>*.dist-info/METADATA`, preferring
// earlier roots, higher pythonX.Y versions over lower ones, and dist-packages
// over site-packages. Also checks Debian's shared /usr/lib/python3/dist-packages.
// Leaves `out` empty when absent, unquoted, or None.
static void vv_read_py_pkg_version_field(const VvProbeConfig* cfg,
                                         const char* pkg_version_rel,
                                         const char* dist_info_prefix,
                                         const char* field_name, char* out,
                                         size_t out_size) {
  if (!out || out_size == 0) return;
  out[0] = '\0';
  static const char* const kLibRoots[] = {
      "/usr/local/lib",
      "/opt/conda/lib",
      "/usr/lib",
  };
  for (size_t i = 0; i < sizeof(kLibRoots) / sizeof(kLibRoots[0]); ++i) {
    VvPyPkgWalkCtx ctx = {cfg,
                          kLibRoots[i],
                          pkg_version_rel,
                          dist_info_prefix,
                          field_name,
                          false,
                          {0, 0, ""},
                          out,
                          out_size};
    vv_probe_walk_dir(cfg, kLibRoots[i], vv_py_pkg_dir_visitor, &ctx);
    if (out[0] != '\0') return;
  }
  (void)vv_read_py_pkg_from_site_dir(cfg, "/usr/lib/python3/dist-packages",
                                     pkg_version_rel, dist_info_prefix,
                                     field_name, out, out_size);
}

static void vv_read_torch_version_field(const VvProbeConfig* cfg,
                                         const char* field_name, char* out,
                                         size_t out_size) {
  vv_read_py_pkg_version_field(cfg, "torch/version.py", NULL, field_name, out,
                               out_size);
}

static void vv_normalize_tpu_pkg_version(const char* raw, char* out,
                                         size_t out_size) {
  vv_str_trim(out, out_size, raw);
  char* plus = strchr(out, '+');
  if (plus) *plus = '\0';
}

#define VV_MAX_TPU_SITE_PREFIXES 4

typedef struct {
  char prefixes[VV_MAX_TPU_SITE_PREFIXES][VV_PROBE_PATH_MAX];
  size_t count;
} VvTpuPhdrCtx;

static const char* vv_strrstr(const char* haystack, const char* needle) {
  if (!haystack || !needle || needle[0] == '\0') return NULL;
  const char* last = NULL;
  for (const char* p = strstr(haystack, needle); p != NULL;
       p = strstr(p + 1, needle)) {
    last = p;
  }
  return last;
}

// Inspects loaded shared libraries for a path containing "/libtpu/", "/jaxlib/"
// or "/jax/". When a JAX TPU workload opens /dev/vfio/*, libtpu.so or jaxlib's
// C++ extensions are already mapped into the process from the active Python
// environment's site-packages directory, so "<site-packages>" identifies the
// exact JAX and libtpu installation in use even inside a custom virtualenv.
//
// Only records candidate site-packages prefixes here; the filesystem probe runs
// after dl_iterate_phdr() returns so we do not perform open()/read()/getdents64
// while holding the dynamic loader's dl_load_write_lock.
static int vv_tpu_phdr_visitor(struct dl_phdr_info* info, size_t size,
                               void* raw_ctx) {
  (void)size;
  if (!info || !info->dlpi_name || info->dlpi_name[0] == '\0') return 0;
  static const char* const kMarkers[] = {"/libtpu/", "/jaxlib/", "/jax/"};
  const char* marker = NULL;
  for (size_t i = 0; i < sizeof(kMarkers) / sizeof(kMarkers[0]); ++i) {
    const char* m = vv_strrstr(info->dlpi_name, kMarkers[i]);
    if (m && (!marker || m > marker)) {
      marker = m;
    }
  }
  if (!marker) return 0;

  size_t prefix_len = (size_t)(marker - info->dlpi_name);
  if (prefix_len == 0 || prefix_len + 64 >= VV_PROBE_PATH_MAX) {
    return 0;
  }

  VvTpuPhdrCtx* ctx = (VvTpuPhdrCtx*)raw_ctx;
  for (size_t i = 0; i < ctx->count; ++i) {
    if (strncmp(ctx->prefixes[i], info->dlpi_name, prefix_len) == 0 &&
        ctx->prefixes[i][prefix_len] == '\0') {
      return 0;
    }
  }
  if (ctx->count >= VV_MAX_TPU_SITE_PREFIXES) return 1;
  memcpy(ctx->prefixes[ctx->count], info->dlpi_name, prefix_len);
  ctx->prefixes[ctx->count][prefix_len] = '\0';
  ++ctx->count;
  return (ctx->count >= VV_MAX_TPU_SITE_PREFIXES) ? 1 : 0;
}

static void vv_get_tpu_py_pkg_version(const VvProbeConfig* cfg,
                                      const char* pkg_version_rel,
                                      const char* dist_info_prefix,
                                      const char* env_var_name,
                                      VvDiscoveredField* out) {
  char raw[VV_MAX_STR] = "";
  if (cfg && cfg->allow_dynamic_symbols &&
      (!cfg->root || cfg->root[0] == '\0')) {
    static VvTpuPhdrCtx phdr_ctx;
    phdr_ctx.count = 0;
    dl_iterate_phdr(vv_tpu_phdr_visitor, &phdr_ctx);
    VvProbeConfig real_cfg;
    vv_probe_config_defaults(&real_cfg);
    for (size_t i = 0; i < phdr_ctx.count; ++i) {
      if (vv_read_py_pkg_from_site_dir(&real_cfg, phdr_ctx.prefixes[i],
                                       pkg_version_rel, dist_info_prefix,
                                       "__version__", raw, sizeof(raw))) {
        break;
      }
    }
  }
  if (raw[0] == '\0') {
    const char* venv = getenv("VIRTUAL_ENV");
    if (venv && venv[0] != '\0') {
      static char venv_lib[VV_PROBE_PATH_MAX];
      VvStrBuf vb;
      vv_buf_init(&vb, venv_lib, sizeof(venv_lib));
      vv_buf_append(&vb, venv);
      vv_buf_append(&vb, "/lib");
      VvPyPkgWalkCtx ctx = {cfg,
                            venv_lib,
                            pkg_version_rel,
                            dist_info_prefix,
                            "__version__",
                            false,
                            {0, 0, ""},
                            raw,
                            sizeof(raw)};
      vv_probe_walk_dir(cfg, venv_lib, vv_py_pkg_dir_visitor, &ctx);
    }
  }
  if (raw[0] == '\0') {
    vv_read_py_pkg_version_field(cfg, pkg_version_rel, dist_info_prefix,
                                 "__version__", raw, sizeof(raw));
  }
  if (raw[0] == '\0' && env_var_name) {
    const char* env_val = getenv(env_var_name);
    if (env_val && env_val[0] != '\0') {
      vv_str_copy(raw, sizeof(raw), env_val);
    }
  }
  if (raw[0] != '\0') {
    vv_normalize_tpu_pkg_version(raw, out->value, sizeof(out->value));
    if (out->value[0] != '\0') {
      out->state = kVvProbeValid;
      return;
    }
  }
  vv_field_set(out, kVvProbeNotApplicable, kVvValNotAvailable);
}

static void vv_get_jax_version(const VvProbeConfig* cfg,
                               VvDiscoveredField* out) {
  vv_get_tpu_py_pkg_version(cfg, "jax/version.py", "jax-", "JAX_VERSION", out);
}

// Truncates a dotted version string in place to `max_segments` dot-separated
// segments when any trailing segment(s) consist solely of ASCII decimal digits
// (e.g. "0.0.46.3" -> "0.0.46" for max_segments == 3), while preserving
// pre-release or developmental suffixes such as "0.0.35.dev20260520".
static void vv_truncate_version_segments(char* version, size_t max_segments) {
  if (!version || max_segments == 0) return;
  size_t seen = 0;
  for (char* p = version; *p != '\0'; ++p) {
    if (*p == '.' && ++seen == max_segments) {
      const char* q = p + 1;
      if (*q == '\0') return;
      for (; *q != '\0'; ++q) {
        if (*q == '.') {
          if (q == p + 1 || *(q + 1) == '\0') return;
          continue;
        }
        if (!isdigit((unsigned char)*q)) return;
      }
      *p = '\0';
      return;
    }
  }
}

static void vv_get_libtpu_version(const VvProbeConfig* cfg,
                                  VvDiscoveredField* out) {
  vv_get_tpu_py_pkg_version(cfg, "libtpu/version.py", "libtpu-",
                            "LIBTPU_VERSION", out);
  // jax[tpu] pins a libtpu series (`libtpu==0.0.X.*`), and PyPI ships
  // 4-segment hotfix wheels within a series (e.g. 0.0.46.3). The registry
  // records the 3-segment series, so compare on major.minor.patch only.
  if (out->state == kVvProbeValid) {
    vv_truncate_version_segments(out->value, 3);
  }
}

// Normalises a CUDA version string (e.g. "12.4.131" or "12.8") to
// "major.minor" when its first two segments are integral; otherwise copies
// the trimmed raw string.
static void vv_normalize_cuda_major_minor(const char* raw, char* out,
                                          size_t out_size) {
  VvVersionPart parts[3];
  size_t n = vv_parse_version(raw, parts, 3);
  if (n >= 2 && parts[0].is_int && parts[1].is_int) {
    VvStrBuf b;
    vv_buf_init(&b, out, out_size);
    vv_buf_appendf(&b, "%lld.%lld", (long long)parts[0].int_val,
                   (long long)parts[1].int_val);
    return;
  }
  vv_str_trim(out, out_size, raw);
}

// Extracts and normalises `"cuda": { ... "version": "..." }` from a CUDA
// version.json file. Writes to `out` and returns true only on success.
static bool vv_read_cuda_version_json(const VvProbeConfig* cfg,
                                      const char* abs_path, char* out,
                                      size_t out_size) {
  static char json_buf[4096];
  if (!vv_probe_read_file(cfg, abs_path, json_buf, sizeof(json_buf))) {
    return false;
  }
  const char* cuda_pos = strstr(json_buf, "\"cuda\"");
  const char* ver_pos = cuda_pos ? strstr(cuda_pos, "\"version\"") : NULL;
  const char* colon = ver_pos ? strchr(ver_pos, ':') : NULL;
  const char* q1 = colon ? strchr(colon, '"') : NULL;
  const char* q2 = q1 ? strchr(q1 + 1, '"') : NULL;
  if (!q1 || !q2) return false;
  char full_ver[64];
  size_t len = (size_t)(q2 - (q1 + 1));
  if (len >= sizeof(full_ver)) len = sizeof(full_ver) - 1;
  memcpy(full_ver, q1 + 1, len);
  full_ver[len] = '\0';
  char norm[VV_MAX_STR];
  vv_normalize_cuda_major_minor(full_ver, norm, sizeof(norm));
  if (norm[0] == '\0') return false;
  vv_str_copy(out, out_size, norm);
  return true;
}

typedef struct {
  const VvProbeConfig* cfg;
  char best_dir_ver[32];
  char* out;
  size_t out_size;
} VvCudaJsonWalkCtx;

static bool vv_cuda_json_dir_visitor(const char* name, void* raw_ctx) {
  VvCudaJsonWalkCtx* ctx = (VvCudaJsonWalkCtx*)raw_ctx;
  if (!vv_starts_with(name, "cuda-") || name[5] < '0' || name[5] > '9' ||
      strlen(name) > 32) {
    return true;
  }
  const char* dir_ver = name + 5;
  // Reject versions <= the best match seen so far before calling open(), so
  // any match below is strictly newer than ctx->best_dir_ver.
  if (ctx->best_dir_ver[0] != '\0' &&
      vv_compare_versions(dir_ver, kVvOpLe, ctx->best_dir_ver)) {
    return true;
  }
  static char path[VV_PROBE_PATH_MAX];
  VvStrBuf pb;
  vv_buf_init(&pb, path, sizeof(path));
  vv_buf_append(&pb, "/usr/local/");
  vv_buf_append(&pb, name);
  vv_buf_append(&pb, "/version.json");
  if (vv_read_cuda_version_json(ctx->cfg, path, ctx->out, ctx->out_size)) {
    vv_str_copy(ctx->best_dir_ver, sizeof(ctx->best_dir_ver), dir_ver);
  }
  // Return true so vv_probe_walk_dir continues scanning /usr/local in case a
  // higher cuda-X.Y directory appears later in getdents64 order.
  return true;
}

// Writes the CUDA toolkit version into out and returns true iff it was read
// from the libcudart already loaded in this process -- the runtime the workload
// will actually use. The fallbacks (version.json, CUDA_VERSION, torch's
// version.py) describe the image, not the process, and return false.
static VV_ATTRIBUTE_NO_SANITIZE_CFI bool vv_get_cuda_toolkit_version(
    const VvProbeConfig* cfg, VvDiscoveredField* out) {
  typedef int (*CudaRuntimeGetVersionFn)(int*);
  static const char* const kLibCudartPrefixes[] = {"libcudart.so"};
  void* sym = vv_probe_resident_dlsym(cfg, kLibCudartPrefixes, 1,
                                      "cudaRuntimeGetVersion");
  int ver = 0;
  if (sym && ((CudaRuntimeGetVersionFn)sym)(&ver) == 0 && ver > 0) {
    out->state = kVvProbeValid;
    VvStrBuf b;
    vv_buf_init(&b, out->value, sizeof(out->value));
    vv_buf_appendf(&b, "%d.%d", ver / 1000, (ver % 1000) / 10);
    return true;
  }

  if (vv_read_cuda_version_json(cfg, "/usr/local/cuda/version.json", out->value,
                                sizeof(out->value))) {
    out->state = kVvProbeValid;
    return false;
  }
  VvCudaJsonWalkCtx cuda_ctx = {cfg, "", out->value, sizeof(out->value)};
  vv_probe_walk_dir(cfg, "/usr/local", vv_cuda_json_dir_visitor, &cuda_ctx);
  if (out->value[0] != '\0') {
    out->state = kVvProbeValid;
    return false;
  }

  const char* env_cuda = getenv("CUDA_VERSION");
  if (env_cuda && env_cuda[0] != '\0') {
    vv_normalize_cuda_major_minor(env_cuda, out->value, sizeof(out->value));
    if (out->value[0] != '\0') {
      out->state = kVvProbeValid;
      return false;
    }
  }

  vv_read_torch_version_field(cfg, "cuda", out->value, sizeof(out->value));
  if (out->value[0] != '\0') {
    out->state = kVvProbeValid;
  } else {
    vv_field_set(out, kVvProbeNotApplicable, kVvValNotAvailable);
  }
  return false;
}

static VV_ATTRIBUTE_NO_SANITIZE_CFI void vv_get_nccl_version(const VvProbeConfig* cfg,
                                                   VvDiscoveredField* out) {
  typedef int (*NcclGetVersionFn)(int*);
  // NCCL is frequently NOT yet loaded at cuInit() time, and that is fine: we
  // deliberately do not force-load it. Doing so would execute NCCL's ELF
  // constructors inside the workload's open(), and would report the on-disk
  // version rather than the one the workload ends up using. The NCCL_VERSION
  // env var and the soname readlink below cover that case instead.
  static const char* const kLibNcclPrefixes[] = {"libnccl.so"};
  void* sym =
      vv_probe_resident_dlsym(cfg, kLibNcclPrefixes, 1, "ncclGetVersion");
  int ver = 0;
  if (sym && ((NcclGetVersionFn)sym)(&ver) == 0 && ver > 0) {
    int major = (ver >= 10000) ? (ver / 10000) : (ver / 1000);
    int minor = (ver >= 10000) ? ((ver % 10000) / 100) : ((ver % 1000) / 100);
    out->state = kVvProbeValid;
    VvStrBuf b;
    vv_buf_init(&b, out->value, sizeof(out->value));
    vv_buf_appendf(&b, "%d.%d.%d", major, minor, ver % 100);
    return;
  }

  const char* env_nccl = getenv("NCCL_VERSION");
  if (env_nccl && env_nccl[0] != '\0') {
    out->state = kVvProbeValid;
    vv_str_trim(out->value, sizeof(out->value), env_nccl);
    char* dash = strchr(out->value, '-');
    if (dash) *dash = '\0';
    return;
  }

  static const char* const kSonamePaths[] = {
      "/usr/lib/x86_64-linux-gnu/libnccl.so.2",
      "/usr/lib/aarch64-linux-gnu/libnccl.so.2",
      "/usr/local/cuda/lib64/libnccl.so.2",
      "/usr/local/nvidia/lib64/libnccl.so.2",
  };
  for (size_t i = 0; i < sizeof(kSonamePaths) / sizeof(kSonamePaths[0]); ++i) {
    static char rooted[VV_PROBE_PATH_MAX];
    if (!vv_probe_path(cfg, kSonamePaths[i], rooted, sizeof(rooted))) continue;
    char target[256];
    ssize_t len = readlink(rooted, target, sizeof(target) - 1);
    if (len > 0) {
      target[len] = '\0';
      static const char kSoname[] = "libnccl.so.";
      const char* sub = strstr(target, kSoname);
      if (sub) {
        vv_field_set(out, kVvProbeValid, sub + sizeof(kSoname) - 1);
        return;
      }
    }
  }
  vv_field_set(out, kVvProbeNotApplicable, "N/A (NCCL inactive/no GPU)");
}

static void vv_get_workload_container_version(const VvProbeConfig* cfg,
                                              VvDiscoveredField* out) {
  const char* ngc_ver = getenv("NVIDIA_PYTORCH_VERSION");
  if (ngc_ver && ngc_ver[0] != '\0') {
    vv_field_set(out, kVvProbeValid, ngc_ver);
    return;
  }
  const char* pt_ver = getenv("PYTORCH_VERSION");
  if (pt_ver && pt_ver[0] != '\0') {
    out->state = kVvProbeValid;
    VvStrBuf b;
    vv_buf_init(&b, out->value, sizeof(out->value));
    vv_buf_append(&b, "PyTorch ");
    vv_buf_append(&b, pt_ver);
    return;
  }
  char file_ver[64];
  vv_read_torch_version_field(cfg, "__version__", file_ver, sizeof(file_ver));
  if (file_ver[0] != '\0') {
    out->state = kVvProbeValid;
    VvStrBuf b;
    vv_buf_init(&b, out->value, sizeof(out->value));
    vv_buf_append(&b, "PyTorch ");
    vv_buf_append(&b, file_ver);
    return;
  }
  vv_field_set(out, kVvProbeNotApplicable, kVvValNotAvailable);
}

// ---------------------------------------------------------------------------
// SM architecture
// ---------------------------------------------------------------------------

// NVIDIA marketing names, as procfs reports them, mapped to compute
// capability. Matched by substring, first match wins, so an entry whose needle
// occurs inside another model's name must come after that model's entry.
static const struct {
  const char* needle;
  const char* arch;
} kVvSmArchByModel[] = {
    // Blackwell is not one architecture. The RTX PRO 6000 Blackwell parts are
    // GB202 (sm_120), and B300 is sm_103, not the sm_100 of B200. RTX PRO 6000
    // comes first so that no datacenter needle can ever claim it.
    {"RTX PRO 6000", "sm_120"},
    {"R300", "sm_107"},  // Also matches VR300 (Vera Rubin Ultra, A5X MAX).
    {"R200", "sm_107"},  // Also matches VR200 (Vera Rubin, A5X).
    {"B300", "sm_103"},  // Also matches GB300.
    {"B200", "sm_100"},  // Also matches GB200.
    {"H100", "sm_90"},
    {"H200", "sm_90"},  // Also matches GH200.
    {"A100", "sm_80"},
    {"L4", "sm_89"},  // Also matches L40 and L40S.
    {"V100", "sm_70"},
    {"T4", "sm_75"},
    {"P100", "sm_60"},
    {"P4", "sm_61"},  // Also matches P40.
};

// Maps a GPU model name to its compute capability, or NULL if unrecognised.
static const char* vv_sm_arch_for_model(const char* model) {
  for (size_t i = 0; i < sizeof(kVvSmArchByModel) / sizeof(kVvSmArchByModel[0]);
       ++i) {
    if (strstr(model, kVvSmArchByModel[i].needle)) {
      return kVvSmArchByModel[i].arch;
    }
  }
  return NULL;
}

// Copies the trimmed value of the "Model:" line of a procfs GPU information
// file into out. Only that line is matched against the table: the lines after
// it (UUID, bus location, ...) must not be able to satisfy a needle. Returns
// false if there is no such line or it is empty.
static bool vv_extract_gpu_model(const char* info, char* out,
                                 size_t out_size) {
  static const char kModel[] = "Model:";
  const char* value = strstr(info, kModel);
  if (!value) return false;
  value += sizeof(kModel) - 1;
  char line[VV_MAX_STR];
  size_t len = strcspn(value, "\n");
  if (len >= sizeof(line)) len = sizeof(line) - 1;
  memcpy(line, value, len);
  line[len] = '\0';
  vv_str_trim(out, out_size, line);
  return out[0] != '\0';
}

typedef struct {
  const VvProbeConfig* cfg;
  VvDiscoveredField* out;
  bool saw_model;
} VvSmWalkCtx;

static bool vv_sm_dir_visitor(const char* name, void* raw_ctx) {
  VvSmWalkCtx* ctx = (VvSmWalkCtx*)raw_ctx;
  static char path[VV_PROBE_PATH_MAX];
  VvStrBuf pb;
  vv_buf_init(&pb, path, sizeof(path));
  vv_buf_append(&pb, "/proc/driver/nvidia/gpus/");
  vv_buf_append(&pb, name);
  vv_buf_append(&pb, "/information");
  static char buf[2048];
  if (!vv_probe_read_file(ctx->cfg, path, buf, sizeof(buf))) return true;
  char model[VV_MAX_STR];
  if (!vv_extract_gpu_model(buf, model, sizeof(model))) return true;
  const char* arch = vv_sm_arch_for_model(model);
  if (arch) {
    vv_field_set(ctx->out, kVvProbeValid, arch);
    return false;
  }
  // Keep walking: an unrecognised model in one slot must not mask a
  // recognised one in the next.
  if (!ctx->saw_model) {
    ctx->out->state = kVvProbeValid;
    VvStrBuf vb;
    vv_buf_init(&vb, ctx->out->value, sizeof(ctx->out->value));
    vv_buf_append(&vb, "Unknown (");
    vv_buf_append(&vb, model);
    vv_buf_append(&vb, ")");
    ctx->saw_model = true;
  }
  return true;
}

// Reads the GPU model out of /proc/driver/nvidia/gpus/*/information and maps
// it to a compute capability.
//
// procfs is the only source. The CUDA driver API (cuDeviceGetAttribute and
// friends) is deliberately never called: this runs inside open(), frequently
// while libcuda.so.1 is initialising, and those calls need cuInit().
//
// Writes the first recognised GPU's arch; "Unknown (<model>)" if GPUs are
// listed but none is in kVvSmArchByModel; "N/A (No GPU)" if none is listed.
static void vv_get_sm_architectures(const VvProbeConfig* cfg,
                                    VvDiscoveredField* out) {
  vv_field_set(out, kVvProbeNotApplicable, "N/A (No GPU)");
  VvSmWalkCtx ctx = {cfg, out, false};
  vv_probe_walk_dir(cfg, "/proc/driver/nvidia/gpus", vv_sm_dir_visitor, &ctx);
}

// ---------------------------------------------------------------------------
// Network plugin
// ---------------------------------------------------------------------------

typedef struct {
  const char* expected_component;
  char version[VV_MAX_STR];
  bool saw_tcpx;
  bool saw_tcpxo;
} VvNetScanCtx;

static bool vv_net_scan_visitor(const char* line, void* raw_ctx) {
  VvNetScanCtx* ctx = (VvNetScanCtx*)raw_ctx;
  if (ctx->version[0] != '\0') return false;

  if (strcmp(ctx->expected_component, "COMPONENT_TCPX") == 0) {
    static const char kTcpxMarker[] = "NET/GPUDirectTCPX ver.";
    const char* m = strcasestr(line, kTcpxMarker);
    if (m && vv_first_token(ctx->version, sizeof(ctx->version),
                            m + sizeof(kTcpxMarker) - 1)) {
      size_t len = strlen(ctx->version);
      while (len > 0 && ctx->version[len - 1] == '.') ctx->version[--len] = '\0';
      return ctx->version[0] == '\0';
    }

    if (strcasestr(line, "tcpx") != NULL && strcasestr(line, "tcpxo") == NULL) {
      ctx->saw_tcpx = true;
    }
  } else if (strcmp(ctx->expected_component, "COMPONENT_TCPXO") == 0) {
    if (strcasestr(line, "tcpxo") != NULL) ctx->saw_tcpxo = true;
  } else if (strcmp(ctx->expected_component, "COMPONENT_GIB") == 0) {
    static const char kPluginMarker[] = "gib_plugin_v";
    const char* p = strcasestr(line, kPluginMarker);
    if (p) {
      vv_str_trim(ctx->version, sizeof(ctx->version),
                  p + sizeof(kPluginMarker) - 1);
      return ctx->version[0] == '\0';
    }
    static const char kVersionMarker[] = "gib version";
    p = strcasestr(line, kVersionMarker);
    if (p) {
      vv_str_trim(ctx->version, sizeof(ctx->version),
                  p + sizeof(kVersionMarker) - 1);
      return ctx->version[0] == '\0';
    }
    char trimmed[VV_MAX_STR];
    vv_str_trim(trimmed, sizeof(trimmed), line);
    if (vv_matches_gib_pattern(trimmed)) {
      vv_str_copy(ctx->version, sizeof(ctx->version), trimmed);
      return false;
    }
  }
  return true;
}

// Checks whether `<dir>/libnccl-net.so` exists under cfg->root; if so, writes
// the unrooted path into lib_path and dir into lib_dir.
static bool vv_try_nccl_net_dir(const VvProbeConfig* cfg, const char* dir,
                                char* lib_path, size_t lib_path_size,
                                char* lib_dir, size_t lib_dir_size) {
  static const char kNcclNetSo[] = "/libnccl-net.so";
  size_t dir_len = strlen(dir);
  if (dir_len == 0 || dir_len >= lib_dir_size ||
      dir_len + sizeof(kNcclNetSo) > lib_path_size) {
    return false;
  }
  VvStrBuf pb;
  vv_buf_init(&pb, lib_path, lib_path_size);
  vv_buf_append(&pb, dir);
  vv_buf_append(&pb, kNcclNetSo);
  if (vv_probe_exists(cfg, lib_path)) {
    vv_str_copy(lib_dir, lib_dir_size, dir);
    return true;
  }
  lib_path[0] = '\0';
  return false;
}

// Locates libnccl-net.so, preferring LD_LIBRARY_PATH over a list of well-known
// directories. Writes the unrooted path to lib_path and its directory to
// lib_dir; both are left empty if nothing was found.
static void vv_find_nccl_net_lib(const VvProbeConfig* cfg, char* lib_path,
                                 size_t lib_path_size, char* lib_dir,
                                 size_t lib_dir_size) {
  if (!lib_path || lib_path_size == 0 || !lib_dir || lib_dir_size == 0) return;
  lib_path[0] = '\0';
  lib_dir[0] = '\0';

  const char* ld_path = getenv("LD_LIBRARY_PATH");
  if (ld_path && ld_path[0] != '\0') {
    static char ld_copy[2048];
    vv_str_copy(ld_copy, sizeof(ld_copy), ld_path);
    char* saveptr = NULL;
    for (char* dir = strtok_r(ld_copy, ":", &saveptr); dir;
         dir = strtok_r(NULL, ":", &saveptr)) {
      if (vv_try_nccl_net_dir(cfg, dir, lib_path, lib_path_size, lib_dir,
                              lib_dir_size)) {
        return;
      }
    }
  }

  static const char* const kFallbackDirs[] = {
      "/usr/local/tcpx/lib64", "/usr/local/nvidia/lib64",
      "/usr/lib/x86_64-linux-gnu", "/usr/lib/aarch64-linux-gnu",
      "/usr/lib", "/lib",
  };
  for (size_t i = 0; i < sizeof(kFallbackDirs) / sizeof(kFallbackDirs[0]);
       ++i) {
    if (vv_try_nccl_net_dir(cfg, kFallbackDirs[i], lib_path, lib_path_size,
                            lib_dir, lib_dir_size)) {
      return;
    }
  }
}

static void vv_get_network_plugin_version(const VvProbeConfig* cfg,
                                          const char* expected_component,
                                          VvDiscoveredField* out) {
  static char loaded_lib_path[512];
  static char lib_dir[512];
  vv_find_nccl_net_lib(cfg, loaded_lib_path, sizeof(loaded_lib_path), lib_dir,
                       sizeof(lib_dir));

  if (loaded_lib_path[0] == '\0' ||
      strstr(loaded_lib_path, "nccl_rdma_sharp_plugin") != NULL) {
    vv_field_set(out, kVvProbeMissing, "MISSING (Not in LD_LIBRARY_PATH)");
    return;
  }

  // TCPX and TCPXO carry their version banner in a transport-specific object
  // next to the generic one; prefer it when present.
  static char version_lib_path[512];
  vv_str_copy(version_lib_path, sizeof(version_lib_path), loaded_lib_path);
  if (strcmp(expected_component, "COMPONENT_TCPX") == 0 ||
      strcmp(expected_component, "COMPONENT_TCPXO") == 0) {
    const char* alt_name = (strcmp(expected_component, "COMPONENT_TCPX") == 0)
                               ? "/libnccl-tcpx.so"
                               : "/libnccl-tcpxo.so";
    static char alt_path[512];
    if (strlen(lib_dir) + strlen(alt_name) < sizeof(alt_path)) {
      VvStrBuf ab;
      vv_buf_init(&ab, alt_path, sizeof(alt_path));
      vv_buf_append(&ab, lib_dir);
      vv_buf_append(&ab, alt_name);
      if (vv_probe_exists(cfg, alt_path)) {
        vv_str_copy(version_lib_path, sizeof(version_lib_path), alt_path);
      }
    }
  }

  static char rooted[VV_PROBE_PATH_MAX];
  VvNetScanCtx ctx = {expected_component, "", false, false};
  if (vv_probe_path(cfg, version_lib_path, rooted, sizeof(rooted))) {
    vv_scan_file_strings(rooted, 4, vv_net_scan_visitor, &ctx);
  }

  if (ctx.version[0] != '\0') {
    vv_field_set(out, kVvProbeValid, ctx.version);
  } else if (strcmp(expected_component, "COMPONENT_TCPX") == 0) {
    if ((strcasestr(loaded_lib_path, "tcpx") != NULL &&
         strcasestr(loaded_lib_path, "tcpxo") == NULL) ||
        ctx.saw_tcpx) {
      vv_field_set(out, kVvProbeDetectedUnknown, kVvValDetectedUnknown);
    } else {
      vv_field_set(out, kVvProbeMissing, "MISSING (TCPX not loaded)");
    }
  } else if (strcmp(expected_component, "COMPONENT_TCPXO") == 0) {
    if (strcasestr(loaded_lib_path, "tcpxo") != NULL || ctx.saw_tcpxo) {
      vv_field_set(out, kVvProbeDetectedUnknown, kVvValDetectedUnknown);
    } else {
      vv_field_set(out, kVvProbeMissing, "MISSING (TCPXO not loaded)");
    }
  } else if (strcmp(expected_component, "COMPONENT_GIB") == 0) {
    vv_field_set(out, kVvProbeDetectedUnknown, kVvValDetectedUnknown);
  } else {
    vv_field_set(out, kVvProbeValid, "Found: libnccl-net.so (Version unknown)");
  }
}

typedef struct {
  const VvProbeConfig* cfg;
  VvDiscoveredField* out;
  bool found;
} VvMlxWalkCtx;

static bool vv_mlx_dir_visitor(const char* name, void* raw_ctx) {
  VvMlxWalkCtx* ctx = (VvMlxWalkCtx*)raw_ctx;
  static char fw_path[VV_PROBE_PATH_MAX];
  VvStrBuf pb;
  vv_buf_init(&pb, fw_path, sizeof(fw_path));
  vv_buf_append(&pb, "/sys/class/infiniband/");
  vv_buf_append(&pb, name);
  vv_buf_append(&pb, "/fw_ver");
  char buf[128];
  if (!vv_probe_read_file(ctx->cfg, fw_path, buf, sizeof(buf))) return true;
  ctx->out->state = kVvProbeValid;
  vv_str_trim(ctx->out->value, sizeof(ctx->out->value), buf);
  ctx->found = true;
  return false;
}

static void vv_get_mlx_firmware_version(const VvProbeConfig* cfg,
                                        VvDiscoveredField* out) {
  VvMlxWalkCtx ctx = {cfg, out, false};
  vv_probe_walk_dir(cfg, "/sys/class/infiniband", vv_mlx_dir_visitor, &ctx);
  if (!ctx.found) {
    vv_field_set(out, kVvProbeUnreachable, kVvValUnreachable);
  }
}

// Which NCCL transport plugin a platform is expected to use. This is a property
// of the hardware generation, not of anything discovered on the node.
static const char* vv_net_plugin_key_for_platform(const char* platform) {
  if (strcmp(platform, "PLATFORM_A3_HIGH") == 0 ||
      strcmp(platform, "PLATFORM_A3_EDGE") == 0) {
    return "COMPONENT_TCPX";
  }
  if (strcmp(platform, "PLATFORM_A3_MEGA") == 0) return "COMPONENT_TCPXO";
  return "COMPONENT_GIB";
}

// COS_VERSION is only exported on some node images, so fall back to the
// GKE->COS table the registry ships with.
static void vv_get_cos_version(const VvSpecRegistry* reg,
                               const VvDiscoveredField* gke_version,
                               VvDiscoveredField* out) {
  const char* cos_env = getenv("COS_VERSION");
  if (cos_env && cos_env[0] != '\0') {
    vv_field_set(out, kVvProbeValid, cos_env);
    return;
  }
  if (gke_version->state == kVvProbeValid) {
    const size_t num_gke_cos = reg ? reg->num_gke_cos : 0;
    for (size_t i = 0; i < num_gke_cos; ++i) {
      if (strcmp(gke_version->value, reg->gke_cos_map[i].gke_version) == 0) {
        vv_field_set(out, kVvProbeValid, reg->gke_cos_map[i].cos_version);
        return;
      }
    }
  }
  vv_field_set(out, kVvProbeNotApplicable, kVvValNotAvailable);
}

void vv_discover_system(const VvProbeConfig* cfg, const VvSpecRegistry* reg,
                        VvDiscoveredSystem* out_sys) {
  if (!cfg || !out_sys) return;
  const int saved_errno = errno;
  memset(out_sys, 0, sizeof(*out_sys));

  vv_get_platform(cfg, out_sys->platform, sizeof(out_sys->platform),
                  out_sys->machine_type, sizeof(out_sys->machine_type));

  const char* gke_env = getenv("GKE_VERSION");
  if (gke_env && gke_env[0] != '\0') {
    vv_field_set(&out_sys->gke_version, kVvProbeValid, gke_env);
  } else {
    vv_field_set(&out_sys->gke_version, kVvProbeUnreachable, kVvValUnreachable);
  }
  vv_get_cos_version(reg, &out_sys->gke_version, &out_sys->cos_version);

  if (vv_is_tpu_platform(out_sys->platform)) {
    vv_get_jax_version(cfg, &out_sys->jax);
    vv_get_libtpu_version(cfg, &out_sys->libtpu);
    vv_field_set(&out_sys->gpu_driver, kVvProbeNotApplicable,
                 "N/A (No GPU/driver on node)");
    vv_field_set(&out_sys->cuda_toolkit, kVvProbeNotApplicable,
                 kVvValNotAvailable);
    out_sys->cuda_toolkit_from_runtime = false;
    vv_field_set(&out_sys->cuda_driver_max, kVvProbeNotApplicable,
                 kVvValNotAvailable);
    vv_field_set(&out_sys->nccl, kVvProbeNotApplicable,
                 "N/A (NCCL inactive/no GPU)");
    vv_field_set(&out_sys->pytorch_container, kVvProbeNotApplicable,
                 kVvValNotAvailable);
    vv_field_set(&out_sys->unrestricted_container, kVvProbeNotApplicable,
                 kVvValNotAvailable);
    vv_field_set(&out_sys->target_sm_arch, kVvProbeNotApplicable,
                 "N/A (No GPU)");
    vv_field_set(&out_sys->asapd, kVvProbeUnreachable, kVvValUnreachable);
    vv_field_set(&out_sys->gvnic, kVvProbeUnreachable, kVvValUnreachable);
    vv_field_set(&out_sys->mlx_firmware, kVvProbeUnreachable,
                 kVvValUnreachable);
    vv_field_set(&out_sys->net_plugin_version, kVvProbeNotApplicable,
                 kVvValNotAvailable);
    errno = saved_errno;
    return;
  }

  vv_field_set(&out_sys->jax, kVvProbeNotApplicable, kVvValNotAvailable);
  vv_field_set(&out_sys->libtpu, kVvProbeNotApplicable, kVvValNotAvailable);
  vv_get_driver_version(cfg, &out_sys->gpu_driver);
  out_sys->cuda_toolkit_from_runtime =
      vv_get_cuda_toolkit_version(cfg, &out_sys->cuda_toolkit);
  vv_get_cuda_driver_max_version(cfg, &out_sys->cuda_driver_max);
  vv_get_nccl_version(cfg, &out_sys->nccl);
  vv_get_workload_container_version(cfg, &out_sys->pytorch_container);
  const char* unres_env = getenv("UNRESTRICTED_CONTAINER_VERSION");
  vv_field_set(&out_sys->unrestricted_container, kVvProbeValid,
               (unres_env && unres_env[0] != '\0') ? unres_env : "latest");
  vv_get_sm_architectures(cfg, &out_sys->target_sm_arch);
  vv_field_set(&out_sys->asapd, kVvProbeUnreachable, kVvValUnreachable);
  vv_field_set(&out_sys->gvnic, kVvProbeUnreachable, kVvValUnreachable);
  vv_get_mlx_firmware_version(cfg, &out_sys->mlx_firmware);
  vv_get_network_plugin_version(
      cfg, vv_net_plugin_key_for_platform(out_sys->platform),
      &out_sys->net_plugin_version);
  errno = saved_errno;
}
