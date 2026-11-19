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

// vv_validate: thin launcher that runs a workload with the version-vector hook
// preloaded.
//
//   vv_validate [--hook=<path>] [--no-hook] [--gke-version=<ver>] -- cmd [args]
//
// It only prepares the environment and execs the command in place (same PID,
// fds, signal state). All validation happens inside the workload, in
// libvv_hook.so, against the libraries the workload actually loads. The binary
// is fully static so it starts in any image.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static const char kHookName[] = "libvv_hook.so";

#if defined(__x86_64__)
static const unsigned kHookMachine = EM_X86_64;
#elif defined(__aarch64__)
static const unsigned kHookMachine = EM_AARCH64;
#else
#error "unsupported architecture"
#endif

static void warn(const char* msg, const char* arg) {
  fprintf(stderr, "vv_validate: %s%s\n", msg, arg ? arg : "");
}

static void usage(void) {
  fputs(
      "Usage: vv_validate [--hook=<path>] [--no-hook] [--gke-version=<ver>] "
      "-- <cmd> [args...]\n"
      "Runs <cmd> with libvv_hook.so added to LD_PRELOAD so the workload is\n"
      "validated when it opens its accelerator.\n"
      "  --hook=<path>        Hook to preload (default: libvv_hook.so next to\n"
      "                       this binary).\n"
      "  --no-hook            Do not touch LD_PRELOAD.\n"
      "  --gke-version=<ver>  Export GKE_VERSION=<ver> to the workload.\n",
      stderr);
}

// Matches "--name=value" or "--name value". Returns the value or NULL; sets
// *bad on a missing or empty value.
static const char* opt_value(const char* name, int* i, int argc, char** argv,
                             bool* bad) {
  size_t n = strlen(name);
  const char* arg = argv[*i];
  if (strncmp(arg, name, n) != 0) return NULL;
  const char* val = NULL;
  if (arg[n] == '=') {
    val = arg + n + 1;
  } else if (arg[n] == '\0' && *i + 1 < argc && argv[*i + 1][0] != '-') {
    val = argv[++*i];
  } else if (arg[n] != '\0') {
    return NULL;  // A longer option that merely shares the prefix.
  }
  if (!val || val[0] == '\0') {
    warn("missing value for ", name);
    *bad = true;
    return NULL;
  }
  return val;
}

// Writes the absolute path of "<dir of file>/libvv_hook.so" to out if it
// exists. Symlinks are kept so the LD_PRELOAD entry stays recognisable.
static bool hook_in_dir_of(const char* file, char* out, size_t size) {
  const char* slash = strrchr(file, '/');
  if (!slash) return false;
  char cwd[PATH_MAX] = "";
  if (file[0] != '/' && !getcwd(cwd, sizeof(cwd))) return false;
  int n = snprintf(out, size, "%s%s%.*s/%s", cwd, cwd[0] ? "/" : "",
                   (int)(slash - file), file, kHookName);
  return n > 0 && (size_t)n < size && access(out, F_OK) == 0;
}

// Finds the default hook: next to the resolved executable, else next to the
// path it was invoked as (e.g. when the real file lives elsewhere).
static bool default_hook_path(const char* argv0, char* out, size_t size) {
  char self[PATH_MAX];
  ssize_t len = readlink("/proc/self/exe", self, sizeof(self) - 1);
  if (len > 0) {
    self[len] = '\0';
    if (hook_in_dir_of(self, out, size)) return true;
  }
  return argv0 && hook_in_dir_of(argv0, out, size);
}

// True if path can safely go into LD_PRELOAD: absolute, no list separators,
// and a 64-bit ELF shared object for this architecture.
static bool hook_usable(const char* path) {
  if (path[0] != '/' || strpbrk(path, ": \t\n")) {
    warn("hook path not usable in LD_PRELOAD: ", path);
    return false;
  }
  int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
  struct stat st;
  Elf64_Ehdr eh;
  bool ok = fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
            read(fd, &eh, sizeof(eh)) == (ssize_t)sizeof(eh) &&
            memcmp(eh.e_ident, ELFMAG, SELFMAG) == 0 &&
            eh.e_ident[EI_CLASS] == ELFCLASS64 && eh.e_type == ET_DYN &&
            eh.e_machine == kHookMachine;
  // A PIE executable is also ET_DYN; only a library lacks an interpreter.
  for (int i = 0; ok && i < eh.e_phnum; ++i) {
    Elf64_Phdr ph;
    ok = pread(fd, &ph, sizeof(ph), (off_t)(eh.e_phoff + i * sizeof(ph))) ==
             (ssize_t)sizeof(ph) &&
         ph.p_type != PT_INTERP;
  }
  if (fd >= 0) close(fd);
  if (!ok) warn("hook missing or not a shared library for this arch: ", path);
  return ok;
}

// True if an LD_PRELOAD entry (separated by ':' or whitespace) is already
// named libvv_hook.so.
static bool preload_has_hook(const char* preload) {
  const char* p = preload;
  while (*p) {
    size_t len = strcspn(p, ": \t\n");
    const char* end = p + len;
    const char* base = p;
    for (const char* c = p; c < end; ++c) {
      if (*c == '/') base = c + 1;
    }
    if ((size_t)(end - base) == sizeof(kHookName) - 1 &&
        memcmp(base, kHookName, sizeof(kHookName) - 1) == 0) {
      return true;
    }
    p = *end ? end + 1 : end;
  }
  return false;
}

static void add_hook_to_preload(const char* hook) {
  const char* cur = getenv("LD_PRELOAD");
  if (cur && preload_has_hook(cur)) return;
  if (!cur || cur[0] == '\0') {
    setenv("LD_PRELOAD", hook, 1);
    return;
  }
  char* merged = NULL;
  if (asprintf(&merged, "%s:%s", cur, hook) < 0) {
    warn("out of memory; not preloading ", hook);
    return;
  }
  setenv("LD_PRELOAD", merged, 1);
  free(merged);
}

int main(int argc, char** argv) {
  const char* hook_arg = NULL;
  const char* gke_version = NULL;
  bool use_hook = true;
  int cmd = 0;

  for (int i = 1; i < argc; ++i) {
    const char* arg = argv[i];
    bool bad = false;
    const char* val;
    if (strcmp(arg, "--") == 0) {
      cmd = i + 1;
      break;
    } else if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
      usage();
      return 0;
    } else if (strcmp(arg, "--no-hook") == 0) {
      use_hook = false;
    } else if ((val = opt_value("--hook", &i, argc, argv, &bad))) {
      hook_arg = val;
    } else if ((val = opt_value("--gke-version", &i, argc, argv, &bad))) {
      gke_version = val;
    } else if (bad) {
      return 2;
    } else if (arg[0] == '-') {
      warn("unknown option: ", arg);
      usage();
      return 2;
    } else {
      cmd = i;  // First non-option starts the command.
      break;
    }
  }
  if (cmd == 0 || cmd >= argc) {
    warn("missing command", NULL);
    usage();
    return 2;
  }

  if (use_hook) {
    char path[PATH_MAX];
    if (hook_arg) {
      snprintf(path, sizeof(path), "%s", hook_arg);
    } else if (!default_hook_path(argv[0], path, sizeof(path))) {
      path[0] = '\0';
      warn("cannot locate ", kHookName);
    }
    if (path[0] && hook_usable(path)) add_hook_to_preload(path);
  }

  // libvv_hook.so only validates when this is non-empty, and uses it to key
  // its once-per-workload marker. The webhook sets the image digest; for a
  // manual launch use a random ID, so every process of this workload shares it
  // but separate launches never reuse each other's marker.
  const char* hash = getenv("VV_WORKLOAD_IMAGE_HASH");
  if (!hash || hash[0] == '\0') {
    // Kernel randomness mixed with a clock- and PID-derived seed, so the ID is
    // unique per launch even if getrandom() is unavailable.
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    uint64_t seed = ((uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec) ^
                    ((uint64_t)getpid() << 32);
    seed ^= seed >> 33;  // splitmix64-style finaliser.
    seed *= 0xff51afd7ed558ccdULL;
    seed ^= seed >> 33;
    uint64_t kernel = 0;
    if (getrandom(&kernel, sizeof(kernel), GRND_NONBLOCK) != sizeof(kernel)) {
      kernel = 0;
    }
    uint64_t mixed = seed ^ kernel;
    unsigned char rnd[8];
    memcpy(rnd, &mixed, sizeof(rnd));
    char id[sizeof("manual-") + 2 * sizeof(rnd)];
    int n = snprintf(id, sizeof(id), "manual-");
    for (size_t i = 0; i < sizeof(rnd); ++i) {
      n += snprintf(id + n, sizeof(id) - n, "%02x", rnd[i]);
    }
    setenv("VV_WORKLOAD_IMAGE_HASH", id, 1);
  }
  if (gke_version) setenv("GKE_VERSION", gke_version, 1);

  execvp(argv[cmd], &argv[cmd]);
  int err = errno;
  fprintf(stderr, "vv_validate: cannot run %s: %s\n", argv[cmd], strerror(err));
  return (err == ENOENT || err == ENOTDIR || err == ENAMETOOLONG) ? 127 : 126;
}
