# Makefile for building libvv_hook.so and vv_validate (amd64 and arm64).
#
# Targets:
#   make all       Build both amd64 and arm64 binaries (default)
#   make amd64     Build out/amd64/{libvv_hook.so,vv_validate}
#   make arm64     Build out/arm64/{libvv_hook.so,vv_validate} (alias: `make arm`)
#   make test      Build host-arch binaries and verify ELF contracts + runtime execution
#   make clean     Remove obj/ and out/
#
# Optional overrides:
#   CC_AMD64=x86_64-linux-gnu-gcc
#   CC_ARM64=aarch64-linux-gnu-gcc
#   OUT_DIR=out
#   OBJ_DIR=obj

OUT_DIR ?= out
OBJ_DIR ?= obj

HOST_UNAME_M := $(shell uname -m)
ifeq ($(HOST_UNAME_M),aarch64)
  HOST_TARGET := arm64
  CC_AMD64 ?= x86_64-linux-gnu-gcc
  CC_ARM64 ?= $(if $(shell command -v aarch64-linux-gnu-gcc 2>/dev/null),aarch64-linux-gnu-gcc,gcc)
else
  HOST_TARGET := amd64
  CC_AMD64 ?= $(if $(shell command -v x86_64-linux-gnu-gcc 2>/dev/null),x86_64-linux-gnu-gcc,gcc)
  CC_ARM64 ?= aarch64-linux-gnu-gcc
endif

# C11 with hidden symbol visibility, no unwind tables, and no stack-protector or
# _FORTIFY_SOURCE (__*_chk) rewrites so libvv_hook.so stays small and satisfies
# the dynamic-linking import and glibc version ceiling contracts.
COMMON_CFLAGS := \
	-std=c11 \
	-O2 \
	-Wall \
	-Wextra \
	-Wno-unused-const-variable \
	-fvisibility=hidden \
	-fno-asynchronous-unwind-tables \
	-fno-unwind-tables \
	-fno-stack-protector \
	-U_FORTIFY_SOURCE \
	-D_FORTIFY_SOURCE=0 \
	-ffunction-sections \
	-fdata-sections

HOOK_INCLUDES := \
	-I$(OBJ_DIR)/compat \
	-I.

HOOK_SRCS := \
	libvv_hook.c \
	vv_probe.c \
	vv_report.c \
	vv_spec_builtin.c \
	vv_strbuf.c \
	vv_validator.c \
	vv_version.c

HOOK_HDRS := \
	validate_vectors_data.h \
	vv_probe.h \
	vv_report.h \
	vv_spec.h \
	vv_spec_builtin.h \
	vv_strbuf.h \
	vv_system.h \
	vv_validator.h \
	vv_version.h

LDSCRIPT := libvv_hook.lds

# Probe linker support for -Wl,-z,nopack-relative-relocs (disables DT_RELR so
# libvv_hook.so loads in containers with glibc < 2.36) and explicit SONAME stubs
# libdl.so.2 / libpthread.so.0 on glibc >= 2.34 hosts.
nopack_relocs = $(shell printf 'int x;\n' | $(1) -shared -fPIC -x c - -o /dev/null $(LDFLAGS) -Wl,-z,nopack-relative-relocs >/dev/null 2>&1 && printf '%s' '-Wl,-z,nopack-relative-relocs')
hook_ldlibs = $(shell printf 'int x;\n' | $(1) -shared -fPIC -x c - -o /dev/null $(LDFLAGS) -Wl,--no-as-needed -l:libdl.so.2 -l:libpthread.so.0 >/dev/null 2>&1 && printf '%s' '-Wl,--no-as-needed -l:libdl.so.2 -l:libpthread.so.0 -Wl,--as-needed' || printf '%s' '-ldl -lpthread')

HOOK_LDFLAGS_COMMON := \
	-shared \
	-Wl,--gc-sections \
	-Wl,--version-script=$(LDSCRIPT)

VALIDATE_LDFLAGS := \
	-static \
	-Wl,--gc-sections \
	-Wl,--strip-all

COMPAT_STAMP := $(OBJ_DIR)/compat/.stamp

.PHONY: all amd64 arm64 arm test clean

all: amd64 arm64

amd64: $(OUT_DIR)/amd64/libvv_hook.so $(OUT_DIR)/amd64/vv_validate

arm64: $(OUT_DIR)/arm64/libvv_hook.so $(OUT_DIR)/arm64/vv_validate

arm: arm64

# Pin glibc symbol versions (<= GLIBC_2.6 on amd64, <= GLIBC_2.17 on arm64) so
# binaries compiled on newer Linux distributions still load inside older
# workload container images.
$(COMPAT_STAMP):
	@mkdir -p $(OBJ_DIR)/compat/sys
	@printf '%s\n' \
		'#ifndef VV_GLIBC_COMPAT_H_' \
		'#define VV_GLIBC_COMPAT_H_' \
		'#ifndef _GNU_SOURCE' \
		'#define _GNU_SOURCE' \
		'#endif' \
		'#ifdef __linux__' \
		'#include <features.h>' \
		'#endif' \
		'#if defined(__GLIBC__)' \
		'#define VV_GLIBC_VER (__GLIBC__ * 100 + __GLIBC_MINOR__)' \
		'#if defined(__x86_64__)' \
		'#define VV_GLIBC_BASE "GLIBC_2.2.5"' \
		'#define VV_STAT_VER 1' \
		'#if VV_GLIBC_VER >= 214' \
		'__asm__(".symver memcpy,memcpy@GLIBC_2.2.5");' \
		'#endif' \
		'#elif defined(__aarch64__)' \
		'#define VV_GLIBC_BASE "GLIBC_2.17"' \
		'#define VV_STAT_VER 0' \
		'#endif' \
		'#if defined(VV_GLIBC_BASE) && VV_GLIBC_VER >= 228' \
		'__asm__(".symver fcntl,fcntl@" VV_GLIBC_BASE);' \
		'#endif' \
		'#if defined(VV_GLIBC_BASE) && VV_GLIBC_VER >= 234' \
		'__asm__(".symver dlopen,dlopen@" VV_GLIBC_BASE);' \
		'__asm__(".symver dlsym,dlsym@" VV_GLIBC_BASE);' \
		'__asm__(".symver dlclose,dlclose@" VV_GLIBC_BASE);' \
		'__asm__(".symver dlerror,dlerror@" VV_GLIBC_BASE);' \
		'__asm__(".symver pthread_once,pthread_once@" VV_GLIBC_BASE);' \
		'__asm__(".symver pthread_mutex_lock,pthread_mutex_lock@" VV_GLIBC_BASE);' \
		'__asm__(".symver pthread_mutex_trylock,pthread_mutex_trylock@" VV_GLIBC_BASE);' \
		'__asm__(".symver pthread_mutex_unlock,pthread_mutex_unlock@" VV_GLIBC_BASE);' \
		'#endif' \
		'#endif' \
		'#endif' \
		> $(OBJ_DIR)/compat/vv_glibc_compat.h
	@printf '%s\n' \
		'#ifndef VV_SYS_STAT_WRAPPER_H_' \
		'#define VV_SYS_STAT_WRAPPER_H_' \
		'#include_next <sys/stat.h>' \
		'#if defined(VV_GLIBC_BASE) && VV_GLIBC_VER >= 233' \
		'extern int __xstat(int, const char*, struct stat*);' \
		'extern int __fxstat(int, int, struct stat*);' \
		'__asm__(".symver __xstat,__xstat@" VV_GLIBC_BASE);' \
		'__asm__(".symver __fxstat,__fxstat@" VV_GLIBC_BASE);' \
		'#undef stat' \
		'#undef fstat' \
		'#define stat(path, buf) __xstat(VV_STAT_VER, (path), (buf))' \
		'#define fstat(fd, buf) __fxstat(VV_STAT_VER, (fd), (buf))' \
		'#endif' \
		'#endif' \
		> $(OBJ_DIR)/compat/sys/stat.h
	@touch $@

# Per-architecture rules: $(1) = arch name, $(2) = compiler
define ARCH_RULES
$(1)_HOOK_OBJS := $$(patsubst %.c,$$(OBJ_DIR)/$(1)/%.o,$$(HOOK_SRCS))

$$(OBJ_DIR)/$(1)/%.o: %.c $$(HOOK_HDRS) $$(COMPAT_STAMP)
	@mkdir -p $$(dir $$@)
	$(2) $$(COMMON_CFLAGS) $$(CFLAGS) -fPIC $$(HOOK_INCLUDES) -include $$(OBJ_DIR)/compat/vv_glibc_compat.h -c $$< -o $$@

$$(OUT_DIR)/$(1)/libvv_hook.so: $$($(1)_HOOK_OBJS) $$(LDSCRIPT)
	@mkdir -p $$(dir $$@)
	$(2) $$(HOOK_LDFLAGS_COMMON) $$(call nopack_relocs,$(2)) $$(LDFLAGS) $$($(1)_HOOK_OBJS) $$(call hook_ldlibs,$(2)) -o $$@

$$(OUT_DIR)/$(1)/vv_validate: vv_validate_main.c
	@mkdir -p $$(dir $$@)
	$(2) $$(COMMON_CFLAGS) $$(CFLAGS) $$(VALIDATE_LDFLAGS) $$(LDFLAGS) $$< -o $$@
endef

$(eval $(call ARCH_RULES,amd64,$(CC_AMD64)))
$(eval $(call ARCH_RULES,arm64,$(CC_ARM64)))

test: $(HOST_TARGET)
	@bash -c '\
		set -euo pipefail; \
		tmpdir="$$(mktemp -d)"; \
		trap "rm -rf \"$${tmpdir}\"" EXIT; \
		version_gt() { [[ "$$1" != "$$2" && "$$(printf "%s\n%s\n" "$$1" "$$2" | sort -V | tail -n 1)" == "$$1" ]]; }; \
		check_so() { \
			local so="$$1"; \
			printf "%s\n" __open64_2 __open_2 __openat64_2 __openat_2 open open64 openat openat64 > "$${tmpdir}/expected_exports.txt"; \
			nm -D --defined-only "$${so}" | sed -e "s/^[0-9a-f]* [A-Za-z] //" | { grep -v -E "^_{1,2}(start|stop)(_.*)?$$" || true; } | LC_ALL=C sort -u > "$${tmpdir}/actual_exports.txt"; \
			diff -u "$${tmpdir}/expected_exports.txt" "$${tmpdir}/actual_exports.txt"; \
			echo "PASS ($${so}): exports exactly the 8 open* interceptors"; \
			readelf -V -W "$${so}" > "$${tmpdir}/versions.txt"; \
			if grep -q "Version definition section" "$${tmpdir}/versions.txt"; then \
				echo "FAIL ($${so}): defines symbol versions" >&2; exit 1; \
			fi; \
			echo "PASS ($${so}): defines no symbol versions"; \
			local machine="$$(readelf -h "$${so}" | sed -n "s/^ *Machine: *//p")"; \
			local ceiling=""; \
			case "$${machine}" in \
				*X86-64*) ceiling="2.6" ;; \
				*AArch64*) ceiling="2.17" ;; \
				*) echo "FAIL ($${so}): unknown ELF machine $${machine}" >&2; exit 1 ;; \
			esac; \
			local highest="$$(sed -n "s/.*Name: GLIBC_\([0-9.]*\).*/\1/p" "$${tmpdir}/versions.txt" | sort -u -V | tail -n 1)"; \
			if [[ -z "$${highest}" ]] || version_gt "$${highest}" "$${ceiling}"; then \
				echo "FAIL ($${so}): requires GLIBC_$${highest:-none} > ceiling GLIBC_$${ceiling}" >&2; exit 1; \
			fi; \
			echo "PASS ($${so}): needs at most GLIBC_$${highest} (ceiling GLIBC_$${ceiling})"; \
			local -a forbidden=( \
				malloc calloc realloc reallocarray free posix_memalign aligned_alloc memalign valloc pvalloc \
				strdup strndup asprintf vasprintf getline getdelim qsort qsort_r \
				opendir fdopendir readdir readdir64 readdir_r closedir scandir scandir64 glob \
				getcwd get_current_dir_name realpath canonicalize_file_name \
				strerror strerror_l localtime localtime_r mktime tzset strftime setlocale newlocale \
				snprintf sprintf vsprintf \
				stdin stdout stderr fopen fopen64 fdopen freopen fclose fflush setvbuf setbuf fmemopen open_memstream tmpfile \
				printf vprintf fprintf vfprintf dprintf vdprintf puts putchar fputs fputc putc _IO_putc fwrite perror __overflow \
				scanf vscanf fscanf vfscanf sscanf vsscanf fgets fgetc getc _IO_getc fread __uflow exit \
				setenv putenv unsetenv clearenv \
				fork vfork clone posix_spawn posix_spawnp system popen execl execle execlp execv execve execvp execvpe wait waitpid waitid pthread_create pthread_join \
			); \
			declare -A fset=(); \
			for s in "$${forbidden[@]}"; do fset["$$s"]=1; done; \
			local bad=""; \
			while read -r sym; do \
				[[ -n "$$sym" ]] || continue; \
				sym="$${sym#__isoc99_}"; sym="$${sym#__isoc23_}"; \
				if [[ "$$sym" == __*_chk ]]; then sym="$${sym#__}"; sym="$${sym%_chk}"; fi; \
				if [[ -n "$${fset[$$sym]:-}" ]]; then bad+="  $$sym\n"; fi; \
			done < <(nm -D --undefined-only "$${so}" | sed -e "s/^ *[A-Za-z] //" -e "s/@.*$$//" | LC_ALL=C sort -u); \
			if [[ -n "$$bad" ]]; then \
				printf "FAIL (%s): forbidden imports:\n%b" "$${so}" "$$bad" >&2; exit 1; \
			fi; \
			echo "PASS ($${so}): imports no heap, stdio-stream, or spawning functions"; \
		}; \
		for arch in amd64 arm64; do \
			if [[ -r "$(OUT_DIR)/$${arch}/libvv_hook.so" ]]; then \
				check_so "$(OUT_DIR)/$${arch}/libvv_hook.so"; \
			fi; \
		done; \
		bin="$(abspath $(OUT_DIR))/$(HOST_TARGET)/vv_validate"; \
		so="$(abspath $(OUT_DIR))/$(HOST_TARGET)/libvv_hook.so"; \
		if readelf -l "$${bin}" | grep -q "INTERP"; then \
			echo "FAIL ($${bin}): expected statically linked ELF without PT_INTERP" >&2; exit 1; \
		fi; \
		echo "PASS ($${bin}): statically linked"; \
		env_out="$$("$${bin}" --gke-version=1.35.0-gke.100 -- /usr/bin/env)"; \
		grep -q "^LD_PRELOAD=.*libvv_hook\.so" <<<"$${env_out}"; \
		grep -q "^VV_WORKLOAD_IMAGE_HASH=manual-[0-9a-f]\{16\}$$" <<<"$${env_out}"; \
		grep -q "^GKE_VERSION=1.35.0-gke.100$$" <<<"$${env_out}"; \
		echo "PASS ($${bin}): injects LD_PRELOAD, VV_WORKLOAD_IMAGE_HASH, and GKE_VERSION"; \
		printf "%s\n" \
			"#include <fcntl.h>" \
			"#include <unistd.h>" \
			"int main(void) { int fd = open(\"/dev/nvidia0\", O_RDONLY); if (fd >= 0) close(fd); return 0; }" \
			> "$${tmpdir}/trigger.c"; \
		$(if $(filter arm64,$(HOST_TARGET)),$(CC_ARM64),$(CC_AMD64)) "$${tmpdir}/trigger.c" -o "$${tmpdir}/trigger"; \
		VV_PLATFORM=PLATFORM_A3_HIGH VERSION_VECTOR_TMP_DIR="$${tmpdir}" \
			"$${bin}" --gke-version=1.35.0-gke.100 -- "$${tmpdir}/trigger" 2>"$${tmpdir}/report.log"; \
		grep -q "VERSION VECTOR VALIDATION REPORT (PLATFORM: PLATFORM_A3_HIGH)" "$${tmpdir}/report.log"; \
		compgen -G "$${tmpdir}/.vv_success_manual-*" >/dev/null; \
		echo "PASS ($${so}): intercepted /dev/nvidia0 open, emitted validation report, and wrote cache marker"'

clean:
	rm -rf $(OBJ_DIR) $(OUT_DIR)
