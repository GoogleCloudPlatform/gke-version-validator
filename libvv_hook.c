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

// LD_PRELOAD interposer that runs GKE version vector validation the first time
// a workload opens an NVIDIA GPU or Cloud TPU device node.
//
// RE-ENTRANCY -- READ THIS BEFORE CHANGING ANYTHING HERE OR IN vv_validator.c
//
// This file exports open/open64/openat/openat64 and the __open*_2 fortify
// variants. vv_validator.c, and the vv_probe.c discovery it drives, are linked
// into the same shared object, so every open() they call directly -- reading
// /proc and /sys, scanning plugin binaries -- binds back through the PLT to the
// interceptors below. Validation therefore calls itself.
//
// Not every file access on the validation path comes back here. The dynamic
// loader opens files through its own internal syscall wrappers, and
// vv_probe.c only calls dlopen(RTLD_NOLOAD) on paths already confirmed
// resident via dl_iterate_phdr(), so it walks the loader's link map without
// opening files or allocating dlerror strings. glibc functions that open
// files internally, such as opendir() and
// fopen(), would call internal aliases rather than the exported open() and
// bypass the PLT too; the validation path uses none of them (see the no-heap
// note in vv_validator.c), so every file it opens directly does come through
// the interceptors.
//
// The only thing stopping that from recursing forever is the thread-local
// `in_hook` flag: vv_intercept() sets it before entering
// perform_validation_check() and clears it after, and any nested open() on the
// same thread sees it set and falls straight through to the real libc entry
// point.
//
// Consequences:
//   * in_hook must stay thread-local. A process-global flag would let one
//     thread's validation suppress another thread's, and a nested open() on a
//     helper thread would re-enter.
//   * Nothing in the validation path may hand work to another thread and wait
//     for it: that thread has in_hook == false and would re-enter.
//   * Linking this object with -Bsymbolic, or resolving these symbols
//     internally in any other way, would bypass our own interceptors. That
//     sounds like a simplification but it silently changes which open() calls
//     are observed, so do not do it without revisiting this comment.
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <link.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#include "vv_strbuf.h"
#include "vv_system.h"
#include "vv_validator.h"

// Writes msg to stderr with raw write(2): no stdio buffering and no stream
// lock, so it is safe on an arbitrary workload thread inside open().
static inline void vv_log(const char* msg) {
  vv_write_stderr(msg, strlen(msg));
}

typedef int (*OpenFn)(const char* pathname, int flags, ...);
typedef int (*OpenAtFn)(int dirfd, const char* pathname, int flags, ...);
typedef int (*FortifyOpenFn)(const char* pathname, int flags);
typedef int (*FortifyOpenAtFn)(int dirfd, const char* pathname, int flags);

// The next definitions of the intercepted functions -- normally glibc's --
// resolved with dlsym(RTLD_NEXT). Written only by resolve_real_symbols(), under
// init_once, and read only after vv_intercept() has returned from
// pthread_once(), which is what makes the unlocked reads race-free. A NULL
// pointer means the symbol does not exist in this libc.
static OpenFn real_open = NULL;
static OpenFn real_open64 = NULL;
static OpenAtFn real_openat = NULL;
static OpenAtFn real_openat64 = NULL;

static FortifyOpenFn real_open_2 = NULL;
static FortifyOpenFn real_open64_2 = NULL;
static FortifyOpenAtFn real_openat_2 = NULL;
static FortifyOpenAtFn real_openat64_2 = NULL;

// Kind of accelerator device node an intercepted open() targets.
typedef enum {
  kVvDevNone = 0,
  kVvDevGpu,  // /dev/nvidia<digit>
  kVvDevTpu,  // /dev/vfio/<digit> or /dev/accel<digit>
} VvDevKind;

// Set once intercepted open() calls in this process may skip the validation
// check: a success marker was found, or run_validation() returned kRunPassed.
// Every intercepted open() reads it with no lock at all, and
// perform_validation_check() writes it without holding validation_mutex.
// Atomic rather than a plain bool: without the release/acquire pair the
// compiler is free to hoist the read out of the interceptor, and a reader may
// observe the flag set before the writes it was meant to publish.
static atomic_bool validated = false;

// Outcome of this process's validation run. Only run_validation() reads or
// writes it, under validation_mutex, so validation runs at most once per
// process for the node's own accelerator kind and every caller gets the same
// verdict.
typedef enum {
  kValidationNotRun,
  kValidationPassed,  // Also covers validation skipped under fail-open.
  kValidationFailed,
} ValidationState;
static ValidationState validation_state = kValidationNotRun;

// Platform kind discovered for this node by VV_PLATFORM or by the most recent
// vv_run_validation() call. Cached in an atomic so that once discovered, a
// device open of the wrong accelerator kind (/dev/vfio/<n> or /dev/accel<n> on
// a GPU node, or /dev/nvidia<n> on a TPU node) bails out at the top of
// perform_validation_check() without touching marker/lock files or re-running
// discovery.
typedef enum {
  kPlatformNotDiscovered = 0,
  kPlatformGpu,
  kPlatformTpu,
  kPlatformUnknown,  // Discovery could not map the machine type; fails open.
} DiscoveredPlatform;
static atomic_int discovered_platform = kPlatformNotDiscovered;

static inline bool device_matches_platform(VvDevKind kind, int plat) {
  if (plat == kPlatformGpu) return kind == kVvDevGpu;
  if (plat == kPlatformTpu) return kind == kVvDevTpu;
  return true;
}

// Classifies a canonical `PLATFORM_*` identifier in `VV_PLATFORM` without I/O.
// Raw GCE machine-type strings (or an unset `VV_PLATFORM`) return
// `kPlatformNotDiscovered` so `run_validation()` resolves them through
// `vv_discover_system()` and checks `vv_last_discovered_platform_is_tpu()`.
static int classify_platform_string(const char* raw) {
  if (!raw || raw[0] == '\0') return kPlatformNotDiscovered;
  char trimmed[VV_MAX_STR];
  vv_str_trim(trimmed, sizeof(trimmed), raw);
  if (vv_starts_with(trimmed, "PLATFORM_")) {
    if (vv_is_tpu_platform(trimmed)) return kPlatformTpu;
    if (vv_is_gpu_platform(trimmed)) return kPlatformGpu;
    return kPlatformUnknown;
  }
  return kPlatformNotDiscovered;
}

// Serialises run_validation(): the first caller validates while concurrent
// callers see EBUSY from pthread_mutex_trylock() and behave like flock waiters.
// This is also the lock vv_run_validation() relies on: its discovery and report
// working storage is function-local static and not reentrant.
static pthread_mutex_t validation_mutex = PTHREAD_MUTEX_INITIALIZER;

// True while this thread is inside perform_validation_check(). See
// RE-ENTRANCY above.
//
// initial-exec, not the default global-dynamic model: every intercepted open()
// reads this, and initial-exec makes that a single thread-pointer-relative
// load instead of a __tls_get_addr() call. The cost is a slot in the static
// TLS block, which an LD_PRELOAD library gets at startup; a later dlopen() of
// this library draws the one byte from glibc's static TLS surplus.
static _Thread_local bool in_hook __attribute__((tls_model("initial-exec"))) =
    false;

static inline bool vv_is_validated(void) {
  return atomic_load_explicit(&validated, memory_order_acquire);
}

static inline void vv_mark_validated(void) {
  atomic_store_explicit(&validated, true, memory_order_release);
}

// Direct kernel openat(2) fallback used when an intercepted open*() is called
// re-entrantly on the thread running resolve_real_symbols() (e.g. dlsym() ->
// calloc() -> tcmalloc/jemalloc init -> open() before real_open* is populated)
// or if a libc symbol could not be resolved.
static inline int vv_direct_openat(int dirfd, const char* pathname, int flags,
                                   mode_t mode) {
  return (int)syscall(SYS_openat, dirfd, pathname, flags, (unsigned int)mode);
}


// Calls the underlying glibc openat() when resolved, falling back to the raw
// openat(2) syscall.
static inline VV_ATTRIBUTE_NO_SANITIZE_CFI int vv_real_openat(int dirfd,
                                                    const char* pathname,
                                                    int flags, mode_t mode) {
  if (real_openat) return real_openat(dirfd, pathname, flags, mode);
  return vv_direct_openat(dirfd, pathname, flags, mode);
}

// Resolves the underlying glibc open/openat function pointers. Runs exactly
// once, via pthread_once.
//
// The previous `if (real_open != NULL) return;` guard was racy: real_open was
// published first, so a second thread could observe it non-NULL and proceed to
// call a sibling pointer (e.g. real_openat64) that had not been assigned yet,
// dereferencing NULL.
//
// Sets `in_hook` while resolving: on glibc < 2.34, `_dlerror_run` inside
// `dlsym()` calls `calloc()`, and custom allocators (such as tcmalloc or
// jemalloc) open `/sys` or `/proc` files during their first allocation. With
// `in_hook` set on the resolving thread, a recursive `open*()` bypasses
// `pthread_once()` (avoiding self-deadlock on `init_once`) and falls through to
// `vv_direct_openat()`.
static void resolve_real_symbols(void) {
  const int saved_errno = errno;
  in_hook = true;

  real_open = (OpenFn)dlsym(RTLD_NEXT, "open");
  real_open64 = (OpenFn)dlsym(RTLD_NEXT, "open64");
  real_openat = (OpenAtFn)dlsym(RTLD_NEXT, "openat");
  real_openat64 = (OpenAtFn)dlsym(RTLD_NEXT, "openat64");

  // The _FORTIFY_SOURCE variants are glibc internals and are not guaranteed to
  // exist. A NULL here is expected, not an error; the interceptors below fall
  // back to the non-fortify entry point.
  real_open_2 = (FortifyOpenFn)dlsym(RTLD_NEXT, "__open_2");
  real_open64_2 = (FortifyOpenFn)dlsym(RTLD_NEXT, "__open64_2");
  real_openat_2 = (FortifyOpenAtFn)dlsym(RTLD_NEXT, "__openat_2");
  real_openat64_2 = (FortifyOpenAtFn)dlsym(RTLD_NEXT, "__openat64_2");

  // Clear any pending dlerror() state left by an unresolvable optional symbol
  // above (calling twice frees glibc's thread-local errstring buffer).
  if (dlerror() != NULL) {
    (void)dlerror();
  }

  in_hook = false;
  errno = saved_errno;
}

// Guards resolve_real_symbols().
static pthread_once_t init_once = PTHREAD_ONCE_INIT;

// Resolves the interceptor table before main() in the normal case.
// vv_intercept() also calls pthread_once() on every open(), which covers libc
// opening files before this constructor has run.
static void __attribute__((constructor)) init_hook(void) {
  pthread_once(&init_once, resolve_real_symbols);
}

// Returns a writable directory path for advisory lock and cache marker files.
static const char* get_vv_tmp_dir(void) {
  const char* dir = getenv("VERSION_VECTOR_TMP_DIR");
  if (dir && access(dir, W_OK) == 0) return dir;
  dir = getenv("TMPDIR");
  if (dir && access(dir, W_OK) == 0) return dir;
  if (access("/dev/shm", W_OK) == 0) return "/dev/shm";
  if (access("/tmp", W_OK) == 0) return "/tmp";
  return "/tmp";
}

// Outcome of a single run_validation() attempt.
typedef enum {
  kRunPassed,
  kRunFailed,
  kRunBusy,      // Another thread in this process holds validation_mutex.
  kRunMismatch,  // Opened device kind does not match the discovered platform.
} RunResult;

// Runs in-process version vector validation for an open of `kind`. Uses
// pthread_mutex_trylock() rather than blocking on validation_mutex so a thread
// entering from an ELF constructor under dlopen() (holding _dl_load_lock)
// cannot deadlock against a validating thread calling dlsym().
static RunResult run_validation(VvDevKind kind) {
  if (pthread_mutex_trylock(&validation_mutex) != 0) {
    return kRunBusy;
  }

  int plat = atomic_load_explicit(&discovered_platform, memory_order_relaxed);
  if (!device_matches_platform(kind, plat)) {
    pthread_mutex_unlock(&validation_mutex);
    return kRunMismatch;
  }

  // Not vv_is_validated(): other threads set that flag without holding
  // validation_mutex, so it cannot tell us whether validation ran.
  if (validation_state != kValidationNotRun) {
    RunResult res =
        (validation_state == kValidationPassed) ? kRunPassed : kRunFailed;
    pthread_mutex_unlock(&validation_mutex);
    return res;
  }

  vv_log(
      "[vv_hook] Intercepted accelerator initialization! Running version "
      "validation...\n");

  bool success = vv_run_validation();
  int is_tpu = vv_last_discovered_platform_is_tpu();
  plat = (is_tpu == 1)   ? kPlatformTpu
         : (is_tpu == 0) ? kPlatformGpu
                         : kPlatformUnknown;
  atomic_store_explicit(&discovered_platform, plat, memory_order_release);

  if (!device_matches_platform(kind, plat)) {
    // A cross-platform probe (e.g. a mixed jax[tpu,cuda] image probing
    // /dev/vfio/0 on a GPU node, or probing /dev/nvidia0 on a TPU node) must
    // neither abort the workload on a verdict for the other accelerator nor
    // cache that verdict. Leave validation_state as kValidationNotRun so a
    // later open of the node's real accelerator validates for real.
    pthread_mutex_unlock(&validation_mutex);
    return kRunMismatch;
  }

  const char* status = vv_last_validation_status();
  if (!success) {
    vv_log("[vv_hook] Version validation FAILED.\n");
  } else if (strcmp(status, "VALIDATED") == 0) {
    vv_log("[vv_hook] Version validation SUCCESSFUL.\n");
  } else {
    char line[VV_MAX_STR + 64];
    VvStrBuf b;
    vv_buf_init(&b, line, sizeof(line));
    vv_buf_append(&b, "[vv_hook] Version validation ");
    vv_buf_append(&b, status[0] ? status : "UNKNOWN");
    vv_buf_append(&b, " (advisory).\n");
    vv_log(b.data);
  }

  validation_state = success ? kValidationPassed : kValidationFailed;
  pthread_mutex_unlock(&validation_mutex);
  return success ? kRunPassed : kRunFailed;
}

// Classifies `path` if it is an absolute accelerator device node:
//   * NVIDIA GPU compute node: /dev/nvidia<digit> (excluding /dev/nvidiactl,
//     /dev/nvidia-uvm, /dev/nvidia-modeset, /dev/nvidia-caps/*)
//   * Cloud TPU VFIO IOMMU group node: /dev/vfio/<digit> (excluding
//     /dev/vfio/vfio)
//   * Cloud TPU kernel accelerator node: /dev/accel<digit>
static VvDevKind accel_dev_node_kind(const char* path) {
  static const char kDevPrefix[] = "/dev/";
  const size_t kDevPrefixLen = sizeof(kDevPrefix) - 1;
  if (strncmp(path, kDevPrefix, kDevPrefixLen) != 0) return kVvDevNone;
  const char* rel = path + kDevPrefixLen;
  if (strncmp(rel, "nvidia", 6) == 0) {
    return isdigit((unsigned char)rel[6]) ? kVvDevGpu : kVvDevNone;
  }
  if (strncmp(rel, "vfio/", 5) == 0) {
    return isdigit((unsigned char)rel[5]) ? kVvDevTpu : kVvDevNone;
  }
  if (strncmp(rel, "accel", 5) == 0) {
    return isdigit((unsigned char)rel[5]) ? kVvDevTpu : kVvDevNone;
  }
  return kVvDevNone;
}

// accel_dev_node_kind() for a relative pathname, resolved against dirfd or,
// for AT_FDCWD, the working directory.
//
// Out of line and cold so its buffers are not reserved on the stack of every
// intercepted open(). Because accel_dev_node_kind() only inspects the leading
// "/dev/nvidia<d>", "/dev/vfio/<d>", or "/dev/accel<d>" prefix (at most 12
// bytes), `dir_path` and `full_path` need only 64 bytes rather than PATH_MAX:
// any real directory whose resolved path is >= 63 bytes cannot be "/" or
// "/dev" or "/dev/vfio" and therefore cannot prefix an accelerator node.
static __attribute__((noinline, cold)) VvDevKind
relative_accel_dev_node_kind(int dirfd, const char* pathname) {
  // Both cases resolve the directory through a procfs magic link. Not
  // getcwd(): when the working directory is longer than a page, glibc's
  // getcwd() falls back to an opendir()-based walk, which allocates.
  char link_path[64] = "/proc/self/cwd";
  if (dirfd != AT_FDCWD) {
    if (dirfd < 0) return kVvDevNone;
    VvStrBuf lb;
    vv_buf_init(&lb, link_path, sizeof(link_path));
    vv_buf_appendf(&lb, "/proc/self/fd/%d", dirfd);
  }
  char dir_path[64];
  ssize_t len = readlink(link_path, dir_path, sizeof(dir_path) - 1);
  if (len <= 0 || (size_t)len >= sizeof(dir_path) - 1) {
    return kVvDevNone;
  }
  dir_path[len] = '\0';

  // Truncation of `pathname` is harmless: VvStrBuf only drops the tail, and
  // accel_dev_node_kind inspects just the leading /dev/<device> prefix. No
  // separator after a directory that already ends in one -- the root -- since
  // "//dev/nvidia0" would not match.
  char full_path[64];
  VvStrBuf pb;
  vv_buf_init(&pb, full_path, sizeof(full_path));
  vv_buf_append(&pb, dir_path);
  if (dir_path[len - 1] != '/') vv_buf_append(&pb, "/");
  vv_buf_append(&pb, pathname);
  return accel_dev_node_kind(full_path);
}

static bool has_prefixed_digit(const char* s, const char* prefix,
                               size_t prefix_len) {
  const char* p = s;
  const char* match = NULL;
  while ((match = strstr(p, prefix)) != NULL) {
    if (isdigit((unsigned char)match[prefix_len])) {
      return true;
    }
    p = match + prefix_len;
  }
  return false;
}

// Classifies (dirfd, pathname) if it resolves to a GPU or TPU accelerator
// device node (/dev/nvidia0..N, /dev/vfio/0..N, or /dev/accel0..N).
//
// Runs on an arbitrary workload thread inside every intercepted open() until
// the process is validated, so it stays small and buffer-free: absolute paths
// (the common case) are checked directly in place, and relative paths use a
// lightweight pre-filter before resolving dirfd.
static VvDevKind accel_device_kind(int dirfd, const char* pathname) {
  if (!pathname) return kVvDevNone;

  if (pathname[0] == '/') {
    return accel_dev_node_kind(pathname);
  }

  bool maybe_accel = has_prefixed_digit(pathname, "nvidia", 6) ||
                     has_prefixed_digit(pathname, "vfio/", 5) ||
                     has_prefixed_digit(pathname, "accel", 5) ||
                     (dirfd != AT_FDCWD && isdigit((unsigned char)pathname[0]));
  if (!maybe_accel) {
    return kVvDevNone;
  }
  return relative_accel_dev_node_kind(dirfd, pathname);
}

// Returns true if `s`'s basename is `tpu-info` or `tpu_info`.
static bool names_tpu_info(const char* s) {
  const char* slash = strrchr(s, '/');
  const char* base = slash ? slash + 1 : s;
  return strcmp(base, "tpu-info") == 0 || strcmp(base, "tpu_info") == 0;
}

// Returns true if `opt` is a cluster of short Python interpreter flags that do
// not consume a following argument (e.g. "-u", "-OO", "-uIBs").
static bool is_python_flag_cluster(const char* opt) {
  if (opt[0] != '-' || opt[1] == '\0' || opt[1] == '-') return false;
  for (const char* c = opt + 1; *c != '\0'; ++c) {
    switch (*c) {
      case 'b':
      case 'B':
      case 'd':
      case 'E':
      case 'i':
      case 'I':
      case 'O':
      case 'q':
      case 's':
      case 'S':
      case 'u':
      case 'v':
      case 'x':
        break;
      default:
        return false;
    }
  }
  return true;
}

// Returns true if this process is tpu-info, Cloud TPU's nvidia-smi equivalent.
// It typically runs from a separate tool virtualenv, so letting it validate
// would probe its environment rather than the workload's and then write the
// success marker that lets the real workload skip validation.
//
// `comm` catches `tpu-info` run directly when the kernel names it after the
// script. Because tpu-info is a Python CLI, `python3 -m tpu_info`,
// `python3 -u -I -m tpu_info`, and `python3 /path/to/tpu-info` leave comm as
// "python3", so we parse /proc/self/cmdline:
//   * Only NUL-terminated entries within the bytes read are considered, and if
//     the read filled the buffer the trailing bytes after the last NUL are
//     discarded as a truncated argument.
//   * Leading Python interpreter options (-u, -I, -s, -S, -E, -B, -O, -OO, -q,
//     -b, -X <opt>/-X<opt>, -W <arg>/-W<arg>) are skipped until the target
//     (-m <mod>, -c <code>, --, or a script path) is reached; arguments after
//     the target belong to the user program and are never inspected.
// Serialises access to the static 1 KiB `/proc/self/cmdline` buffer in
// is_tpu_info_process() so that buffer does not sit on the stack of an
// arbitrary workload thread inside open(). Never held across open() or dlsym()
// (only around read(2) on an already-opened procfs fd and pure in-memory
// parsing), so it has no lock-ordering interaction with validation_mutex or
// the dynamic loader lock.
static pthread_mutex_t cmdline_mutex = PTHREAD_MUTEX_INITIALIZER;

static __attribute__((noinline, cold)) bool is_tpu_info_process(
    const char* comm) {
  if (names_tpu_info(comm)) return true;
  int fd =
      vv_real_openat(AT_FDCWD, "/proc/self/cmdline", O_RDONLY | O_CLOEXEC, 0);
  if (fd < 0) return false;

  pthread_mutex_lock(&cmdline_mutex);
  static char cmdline[1024];
  size_t total = 0;
  while (total < sizeof(cmdline)) {
    ssize_t n = read(fd, cmdline + total, sizeof(cmdline) - total);
    if (n > 0) {
      total += (size_t)n;
    } else if (n == 0) {
      break;
    } else if (errno == EINTR) {
      continue;
    } else {
      pthread_mutex_unlock(&cmdline_mutex);
      close(fd);
      return false;
    }
  }
  close(fd);
  if (total == 0) {
    pthread_mutex_unlock(&cmdline_mutex);
    return false;
  }

  const char* p = cmdline;
  const char* end = cmdline + total;

  // If the read filled `cmdline`, treat the final argument in the buffer as
  // incomplete even if a NUL byte happened to land at `cmdline[sizeof(cmdline)
  // - 1]`: shrinking `end` by 1 drops that trailing NUL so `memchr` below
  // stops before the last argument.
  if (total == sizeof(cmdline)) {
    --end;
  }

  bool result = false;
  const char* nul = (const char*)memchr(p, '\0', (size_t)(end - p));
  if (nul) {
    const char* argv0 = p;
    p = nul + 1;
    if (names_tpu_info(argv0)) {
      result = true;
    } else {
      bool expect_option_arg = false;
      bool expect_module = false;
      bool after_double_dash = false;
      while (p < end) {
        nul = (const char*)memchr(p, '\0', (size_t)(end - p));
        if (!nul) break;
        const char* arg = p;
        p = nul + 1;

        if (expect_option_arg) {
          expect_option_arg = false;
          continue;
        }
        if (expect_module) {
          result = strcmp(arg, "tpu_info") == 0 ||
                   strncmp(arg, "tpu_info.", 9) == 0;
          break;
        }
        if (after_double_dash) {
          result = names_tpu_info(arg);
          break;
        }
        if (strcmp(arg, "--") == 0) {
          after_double_dash = true;
          continue;
        }
        if (strcmp(arg, "-c") == 0 || strncmp(arg, "-c", 2) == 0) {
          break;
        }
        if (strcmp(arg, "-m") == 0) {
          expect_module = true;
          continue;
        }
        if (strncmp(arg, "-m", 2) == 0) {
          const char* mod = arg + 2;
          result = strcmp(mod, "tpu_info") == 0 ||
                   strncmp(mod, "tpu_info.", 9) == 0;
          break;
        }
        if (strcmp(arg, "-X") == 0 || strcmp(arg, "-W") == 0 ||
            strcmp(arg, "--check-hash-based-pycs") == 0) {
          expect_option_arg = true;
          continue;
        }
        if (strncmp(arg, "-X", 2) == 0 || strncmp(arg, "-W", 2) == 0) {
          continue;
        }
        if (is_python_flag_cluster(arg)) {
          continue;
        }
        if (arg[0] == '-') {
          // Unrecognised option (e.g. -?, -h, --help, --version): stop.
          break;
        }
        // First positional argument is the script path.
        result = names_tpu_info(arg);
        break;
      }
    }
  }
  pthread_mutex_unlock(&cmdline_mutex);
  return result;
}

static int libtpu_phdr_visitor(struct dl_phdr_info* info, size_t size,
                               void* data) {
  (void)size;
  (void)data;
  const char* name = info->dlpi_name;
  if (!name || name[0] == '\0') return 0;
  const char* slash = strrchr(name, '/');
  const char* base = slash ? slash + 1 : name;
  return strncmp(base, "libtpu", 6) == 0 && strstr(base, ".so") != NULL;
}

// Returns true if libtpu is mapped into this process. Every Cloud TPU ML
// framework (JAX, PyTorch/XLA, TensorFlow) opens /dev/vfio/<n> or
// /dev/accel<n> from inside libtpu.so, just as libcuda.so.1 opens
// /dev/nvidia<n> on GPU. Requiring it skips shell or C preflight probes and
// healthcheck binaries that open the device directly, and guarantees that
// discovery (vv_tpu_phdr_visitor in vv_probe.c) sees the workload's own
// libtpu and site-packages. dl_iterate_phdr() does not allocate or open
// files.
static bool is_libtpu_loaded(void) {
  return dl_iterate_phdr(libtpu_phdr_visitor, NULL) != 0;
}

// Name prefixes of the per-image success marker and lock file, which live
// side by side in get_vv_tmp_dir().
static const char kSuccessMarkerPrefix[] = ".vv_success_";
static const char kLockFilePrefix[] = ".vv_lock_";

// Opens `name` under dir_fd and returns the descriptor only if it is a regular
// file; otherwise closes it and returns -1.
//
// Every open of a marker or lock file goes through here. Their directory is
// shared -- the whole pod's /dev/shm, or the node's /tmp -- so anything that
// can write to it can plant a FIFO, a symlink or a device node under our
// names. O_NONBLOCK: opening a FIFO would otherwise wait for a peer forever,
// inside the workload's open(); on a regular file it changes nothing.
// O_NOFOLLOW: a symlink must neither count as a marker nor redirect
// futimens() or file creation to its target. fstat() then rejects whatever
// opened that is not a regular file -- a FIFO does open with O_NONBLOCK.
static int open_regular_file_at(int dir_fd, const char* name, int flags,
                                mode_t mode) {
  int fd = vv_real_openat(dir_fd, name,
                          flags | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC, mode);
  if (fd < 0) return -1;
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    close(fd);
    return -1;
  }
  return fd;
}

// Returns true if the success marker `name` exists under dir_fd as a regular
// file. With `refresh`, also bumps its timestamps when it is writable, so that
// the stale-marker sweep in vv_run_validation() keeps a marker in use.
static bool success_marker_present(int dir_fd, const char* name,
                                   bool refresh) {
  int fd = -1;
  if (refresh) {
    fd = open_regular_file_at(dir_fd, name, O_RDWR, 0);
    if (fd >= 0) futimens(fd, NULL);
  }
  if (fd < 0) fd = open_regular_file_at(dir_fd, name, O_RDONLY, 0);
  if (fd < 0) return false;
  close(fd);
  return true;
}

// Writes `prefix` followed by `img_hash` into name[NAME_MAX + 1]. The caller
// has checked that the result fits.
static void make_marker_name(char* name, const char* prefix,
                             const char* img_hash) {
  VvStrBuf b;
  vv_buf_init(&b, name, NAME_MAX + 1);
  vv_buf_append(&b, prefix);
  vv_buf_append(&b, img_hash);
}

// Reports validation failure and terminates the process.
//
// _exit(), not exit(): we are on an arbitrary workload thread inside open(),
// potentially with the dynamic loader mid-flight and other threads holding
// locks. Running atexit handlers and C++ static destructors from here risks a
// hang or a secondary crash that would mask the diagnostic. That diagnostic
// goes out through write(2) and survives; the workload's unflushed stdio
// buffers do not.
static __attribute__((noreturn)) void abort_workload(VvDevKind kind) {
  vv_log(kind == kVvDevTpu
             ? "[vv_hook] GKE TPU Version Vector Validation FAILED! Aborting "
               "workload execution.\n"
             : "[vv_hook] GKE GPU Version Vector Validation FAILED! Aborting "
               "workload execution.\n");
  _exit(1);
}

// Coordinates cross-process validation using advisory file locks (flock) and
// fast-path success markers (.vv_success_<hash>) in /dev/shm or /tmp.
// Terminates the process with _exit(1) if validation fails.
//
// Helper processes are skipped so that they neither validate the wrong
// environment nor write the success marker on the workload's behalf: on GPU,
// NVIDIA tools (comm "nvidia-*", e.g. nvidia-smi); on TPU, tpu-info and any
// process that has not loaded libtpu. So is a device of the wrong kind for
// this node; see discovered_platform.
//
// Out of line and cold because it runs only for accelerator device opens, and
// so that its locals are not reserved on the stack of every intercepted open().
// Keep it small: it is live underneath the whole validation run, on a workload
// thread whose stack size we do not control.
static __attribute__((noinline, cold)) void perform_validation_check(
    VvDevKind kind) {
  const char* img_hash = getenv("VV_WORKLOAD_IMAGE_HASH");
  if (!img_hash || img_hash[0] == '\0') {
    return;
  }

  // If VV_PLATFORM is set in the environment, classify it before touching any
  // marker or lock files so a cross-platform device open (e.g. a GPU open on a
  // TPU node, or a TPU open on a GPU node) never consumes or creates a marker
  // for the wrong accelerator kind. When VV_PLATFORM is unset, check against
  // any platform already discovered by an earlier validation run in this
  // process.
  int plat = atomic_load_explicit(&discovered_platform, memory_order_acquire);
  if (plat == kPlatformNotDiscovered) {
    const char* env_plat = getenv("VV_PLATFORM");
    if (env_plat && env_plat[0] != '\0') {
      plat = classify_platform_string(env_plat);
      atomic_store_explicit(&discovered_platform, plat, memory_order_release);
    }
  }
  if (!device_matches_platform(kind, plat)) {
    return;
  }

  if (kind == kVvDevTpu && !is_libtpu_loaded()) {
    return;
  }

  char comm[64] = "";
  int comm_fd =
      vv_real_openat(AT_FDCWD, "/proc/self/comm", O_RDONLY | O_CLOEXEC, 0);
  if (comm_fd >= 0) {
    ssize_t n = read(comm_fd, comm, sizeof(comm) - 1);
    if (n > 0) {
      // /proc/self/comm ends with a newline.
      if (comm[n - 1] == '\n') --n;
      comm[n] = '\0';
    }
    close(comm_fd);
  }
  if (kind == kVvDevGpu && strncmp(comm, "nvidia-", 7) == 0) {
    return;
  }
  if (kind == kVvDevTpu && is_tpu_info_process(comm)) {
    return;
  }

  // The marker and lock file are opened by name under a descriptor for their
  // directory, which keeps PATH_MAX buffers off this frame. The success
  // marker's name is the longer of the two, so if it fits in one path
  // component, both do. If it does not -- or the image hash would make it
  // more than one component -- there is nothing to coordinate through and
  // validation runs unserialised, as when the lock file cannot be opened
  // below. Never a silent skip, and never a truncated name: two image hashes
  // sharing a prefix would then share a marker.
  const bool names_fit =
      sizeof(kSuccessMarkerPrefix) - 1 + strlen(img_hash) <= NAME_MAX &&
      strchr(img_hash, '/') == NULL;
  char name[NAME_MAX + 1];
  int dir_fd = -1;
  int lock_fd = -1;
  if (names_fit) {
    dir_fd = vv_real_openat(AT_FDCWD, get_vv_tmp_dir(),
                            O_RDONLY | O_DIRECTORY | O_NONBLOCK | O_CLOEXEC, 0);
  }
  if (dir_fd >= 0) {
    make_marker_name(name, kSuccessMarkerPrefix, img_hash);
    if (success_marker_present(dir_fd, name, /*refresh=*/true)) {
      close(dir_fd);
      vv_mark_validated();
      return;
    }

    // Requested as 0666 so that processes running under other UIDs can use
    // the same lock, but the umask still applies (0644 under the usual 022).
    // flock() needs no write access, so a lock file this process cannot open
    // for writing -- another UID's, one fs.protected_regular forbids O_CREAT
    // on, one on a read-only mount -- is opened read-only instead. Only a
    // process that cannot open it at all takes the unserialised fallback.
    make_marker_name(name, kLockFilePrefix, img_hash);
    lock_fd = open_regular_file_at(dir_fd, name, O_RDWR | O_CREAT, 0666);
    if (lock_fd < 0) lock_fd = open_regular_file_at(dir_fd, name, O_RDONLY, 0);
  }

  if (lock_fd < 0) {
    // Fallback if the lock file cannot be opened: e.g. no usable temporary
    // directory, a lock file that is not a regular file or that this process
    // may not even read, or a marker name longer than NAME_MAX.
    if (dir_fd >= 0) close(dir_fd);
    switch (run_validation(kind)) {
      case kRunPassed:
        vv_mark_validated();
        return;
      case kRunFailed:
        abort_workload(kind);
      case kRunBusy:      // Like a waiter, below.
      case kRunMismatch:  // Not validated; see discovered_platform.
        return;
    }
    return;
  }

  if (flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
    // Waiter flow (Ranks 1..N): another process or thread holds the lock
    // and is validating. Let this open() through without blocking, to avoid
    // NCCL ring init timeouts, but do not mark this process validated:
    // nothing has validated it. Its next device open checks again, and
    // normally finds the leader's success marker.
    close(lock_fd);
    close(dir_fd);
    return;
  }

  // Leader flow (Rank 0): exclusive advisory lock acquired.
  //
  // Refresh the lock file's timestamps first. Nothing ever writes to it, so
  // they otherwise date from its creation, and once that is more than 12 hours
  // ago the stale-marker sweep in vv_run_validation() -- this process's or
  // another image's -- would unlink a lock that is still held, letting a
  // second leader in on a fresh inode. This fails, harmlessly, for a
  // read-only lock file this process does not own.
  futimens(lock_fd, NULL);
  make_marker_name(name, kSuccessMarkerPrefix, img_hash);
  RunResult result = kRunPassed;
  if (!success_marker_present(dir_fd, name, /*refresh=*/false)) {
    result = run_validation(kind);
    if (result == kRunFailed) abort_workload(kind);
    if (result == kRunPassed) {
      // O_EXCL + 0644, not 0666: the marker short-circuits validation for
      // every later process that shares this directory (the whole pod, for
      // the usual /dev/shm), so it should not be group- or world-writable.
      // This is a cheap tightening, not a security boundary -- anything that
      // can write this tmpfs can still create the marker before we do.
      // O_EXCL failing simply means somebody already did, or that something
      // else, such as a FIFO, holds the name; validation then just runs again
      // in later processes.
      int success_fd = open_regular_file_at(
          dir_fd, name, O_CREAT | O_EXCL | O_WRONLY, 0644);
      if (success_fd >= 0) close(success_fd);
    }
  }
  flock(lock_fd, LOCK_UN);
  close(lock_fd);
  close(dir_fd);
  // kRunBusy or kRunMismatch: let the open through without marking this
  // process validated.
  if (result == kRunPassed) vv_mark_validated();
}

// Entry work for every interceptor: makes sure real_* are resolved, then, if
// this process still needs validating and (dirfd, pathname) is a GPU or TPU
// accelerator device node, validates it.
//
// This is the hot path -- it runs on every open() in the process -- so it is
// kept small: once validated, it is a TLS load, a pthread_once() fast path and
// an atomic load. `in_hook` is checked before `pthread_once()` so a recursive
// open() from `dlsym() -> calloc()` during `resolve_real_symbols()` on the
// same thread returns immediately instead of deadlocking in `pthread_once()`.
// For all non-recursive calls `pthread_once()` runs unconditionally, rather
// than only when a `real_*` pointer reads NULL, because that NULL check was
// itself an unlocked read racing with `resolve_real_symbols()` on another
// thread.
static inline void vv_intercept(int dirfd, const char* pathname) {
  if (__builtin_expect(in_hook, 0)) return;
  pthread_once(&init_once, resolve_real_symbols);
  if (__builtin_expect(vv_is_validated(), 1)) return;
  const int saved_errno = errno;
  in_hook = true;
  const VvDevKind kind = accel_device_kind(dirfd, pathname);
  if (kind != kVvDevNone) perform_validation_check(kind);
  in_hook = false;
  errno = saved_errno;
}

// Reads the optional mode argument of a variadic open*() into `mode`, which the
// caller declares and zero-initialises. `flags` must be the function's last
// named parameter.
//
// libc requires a mode for O_CREAT and for O_TMPFILE, as glibc's
// __OPEN_NEEDS_MODE does. Missing the O_TMPFILE case would forward mode 0 and
// create the file with no permissions. O_TMPFILE includes O_DIRECTORY, hence
// the masked comparison.
//
// A macro, unlike the helpers above, because va_start() must run in the
// variadic function itself.
#define VV_EXTRACT_MODE(flags, mode)                                 \
  do {                                                               \
    if (((flags) & O_CREAT) || ((flags) & O_TMPFILE) == O_TMPFILE) { \
      va_list vv_args;                                               \
      va_start(vv_args, flags);                                      \
      (mode) = va_arg(vv_args, mode_t);                              \
      va_end(vv_args);                                               \
    }                                                                \
  } while (0)

// Marks an interceptor for export. libvv_hook.lds is what actually limits the
// export list; this overrides -fvisibility=hidden for the interceptors.
#define VV_EXPORT __attribute__((visibility("default")))

VV_EXPORT VV_ATTRIBUTE_NO_SANITIZE_CFI int open(const char* pathname, int flags, ...) {
  mode_t mode = 0;
  VV_EXTRACT_MODE(flags, mode);
  vv_intercept(AT_FDCWD, pathname);
  if (real_open) return real_open(pathname, flags, mode);
  return vv_direct_openat(AT_FDCWD, pathname, flags, mode);
}

VV_EXPORT VV_ATTRIBUTE_NO_SANITIZE_CFI int open64(const char* pathname, int flags, ...) {
  mode_t mode = 0;
  VV_EXTRACT_MODE(flags, mode);
  vv_intercept(AT_FDCWD, pathname);
  if (real_open64) return real_open64(pathname, flags, mode);
  if (real_open) return real_open(pathname, flags, mode);
  return vv_direct_openat(AT_FDCWD, pathname, flags | O_LARGEFILE, mode);
}

VV_EXPORT VV_ATTRIBUTE_NO_SANITIZE_CFI int openat(int dirfd, const char* pathname,
                                        int flags, ...) {
  mode_t mode = 0;
  VV_EXTRACT_MODE(flags, mode);
  vv_intercept(dirfd, pathname);
  if (real_openat) return real_openat(dirfd, pathname, flags, mode);
  return vv_direct_openat(dirfd, pathname, flags, mode);
}

VV_EXPORT VV_ATTRIBUTE_NO_SANITIZE_CFI int openat64(int dirfd, const char* pathname,
                                          int flags, ...) {
  mode_t mode = 0;
  VV_EXTRACT_MODE(flags, mode);
  vv_intercept(dirfd, pathname);
  if (real_openat64) return real_openat64(dirfd, pathname, flags, mode);
  if (real_openat) return real_openat(dirfd, pathname, flags, mode);
  return vv_direct_openat(dirfd, pathname, flags | O_LARGEFILE, mode);
}

// The __open*_2 family are _FORTIFY_SOURCE internals. We export them because a
// fortified caller binds to ours. glibc has provided them since 2.7, and when
// they resolve we forward unchanged, so libc's runtime check (abort on O_CREAT
// or O_TMPFILE without a mode) still runs. Otherwise each falls back to its
// non-fortify equivalent with mode 0, which skips that check; the caller-side
// macro only catches flags that are compile-time constants.

VV_EXPORT VV_ATTRIBUTE_NO_SANITIZE_CFI int __open_2(const char* pathname, int flags) {
  vv_intercept(AT_FDCWD, pathname);
  if (real_open_2) return real_open_2(pathname, flags);
  if (real_open) return real_open(pathname, flags, 0);
  return vv_direct_openat(AT_FDCWD, pathname, flags, 0);
}

VV_EXPORT VV_ATTRIBUTE_NO_SANITIZE_CFI int __open64_2(const char* pathname, int flags) {
  vv_intercept(AT_FDCWD, pathname);
  if (real_open64_2) return real_open64_2(pathname, flags);
  if (real_open64) return real_open64(pathname, flags, 0);
  if (real_open) return real_open(pathname, flags, 0);
  return vv_direct_openat(AT_FDCWD, pathname, flags | O_LARGEFILE, 0);
}

VV_EXPORT VV_ATTRIBUTE_NO_SANITIZE_CFI int __openat_2(int dirfd, const char* pathname,
                                            int flags) {
  vv_intercept(dirfd, pathname);
  if (real_openat_2) return real_openat_2(dirfd, pathname, flags);
  if (real_openat) return real_openat(dirfd, pathname, flags, 0);
  return vv_direct_openat(dirfd, pathname, flags, 0);
}

VV_EXPORT VV_ATTRIBUTE_NO_SANITIZE_CFI int __openat64_2(int dirfd, const char* pathname,
                                              int flags) {
  vv_intercept(dirfd, pathname);
  if (real_openat64_2) return real_openat64_2(dirfd, pathname, flags);
  if (real_openat64) return real_openat64(dirfd, pathname, flags, 0);
  if (real_openat) return real_openat(dirfd, pathname, flags, 0);
  return vv_direct_openat(dirfd, pathname, flags | O_LARGEFILE, 0);
}

#undef VV_EXPORT
#undef VV_EXTRACT_MODE
