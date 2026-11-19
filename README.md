# GKE Version Validator

This repository builds `libvv_hook.so` and `vv_validate`, the GKE accelerator
version validator. Preloaded into GPU and Cloud TPU workloads via `LD_PRELOAD`,
`libvv_hook.so` intercepts the first open of an NVIDIA GPU (`/dev/nvidia0..N`)
or Cloud TPU (`/dev/vfio/0..N`, `/dev/accel0..N`) device node, discovers the
node and container software stack, compares it with the compiled-in version
vector registry, and writes a diagnostic report to `stderr`. It aborts the
workload only when the CUDA runtime loaded in the process is provably
incompatible with the installed GPU driver.

## Repository Contents

-   **`libvv_hook.c` / `libvv_hook.lds`**: The `LD_PRELOAD` interceptor
    (`libvv_hook.so`) and linker version script exporting only the eight
    `open` / `openat` (`64`-bit and `_FORTIFY_SOURCE`) entry points. Includes:
    -   **Dynamic Temp Directory Resolution**: Checks `VERSION_VECTOR_TMP_DIR`,
        `TMPDIR`, `/dev/shm`, and `/tmp` for writable marker and lock access.
    -   **Fail-Safe Validation Fallback**: If inter-process disk locking or
        caching is unavailable (for example, on read-only root filesystems),
        validation executes directly in memory without skipping policy checks.
-   **`vv_validator.c` / `vv_validator.h`**: In-process validation entrypoint
    and cache-marker lifecycle.
-   **`vv_probe.c` / `vv_probe.h`**: Live node and container discovery across
    procfs, sysfs, the GCE metadata server, Python package metadata, and
    libraries already mapped into the process.
-   **`vv_report.c` / `vv_report.h`**: Scores the discovered system against the
    registry and renders the ASCII validation report.
-   **`vv_version.{c,h}`, `vv_strbuf.{c,h}`, `vv_system.h`, `vv_spec.h`,
    `vv_spec_builtin.{c,h}`**: Version comparison semantics, bounded heap-free
    string formatting, discovered-system data model, and spec registry types.
-   **`validate_vectors_data.h`**: Generated C static tables of supported GKE
    GPU and TPU version vectors compiled directly into `libvv_hook.so`.
-   **`vv_validate_main.c`**: `vv_validate`, a statically linked launcher that
    starts a workload with `libvv_hook.so` preloaded (see below).

The hook writes each report line with a single `write(2)` of at most 4 KiB,
prefixed `[vv_hook] `, so it cannot be interleaved mid-line with workload output
on a pipe. Its last line is `Version validation SUCCESSFUL.` only for
`VALIDATED`; other non-blocking results print
`Version validation <STATUS> (advisory).`

## `vv_validate`

```text
vv_validate [--hook=<path>] [--no-hook] [--gke-version=<ver>] -- <cmd> [args...]
```

Prepares the environment and `exec`s `<cmd>` in place (same PID, file
descriptors, and signal state); it does no validation itself. Validation runs
inside the workload when it first opens its accelerator device.

It sets three environment variables for the workload:

-   **`LD_PRELOAD`**: appends the hook (`:`-separated).
    -   Defaults to `libvv_hook.so` next to the `vv_validate` binary; override
        with `--hook=<path>`.
    -   Skipped if an entry named `libvv_hook.so` is already present, or with
        `--no-hook`.
    -   The hook must be an absolute path to a 64-bit ELF shared library for the
        host architecture; otherwise `vv_validate` prints a warning and leaves
        `LD_PRELOAD` unchanged.
-   **`VV_WORKLOAD_IMAGE_HASH`**: set to `manual-<16 random hex>` if unset or
    empty.
    -   The hook only validates when this variable is non-empty, and keys its
        once-per-workload cache marker on it.
    -   All processes of one launch share the value; separate manual launches do
        not reuse markers. Any pre-existing value (such as a container image
        digest injected by a mutating webhook) is preserved.
-   **`GKE_VERSION`**: set to the `--gke-version` value when provided
    (overriding any existing value).

Exit status is the command's own (`2` for usage errors, `127`/`126` if `<cmd>`
cannot be found or executed). `vv_validate` is statically linked so it runs in
any Linux container image; `libvv_hook.so` dynamically links against the
workload container's `glibc`.

## Building and Testing

### Prerequisites

Building requires a C11 compiler (`gcc` or `clang`), `make`, `binutils` (`nm`,
`readelf`), and static `libc` archives (for `vv_validate`). To cross-compile
both `amd64` (`x86_64`) and `arm64` (`aarch64`) on Debian/Ubuntu:

```bash
sudo apt-get update && sudo apt-get install -y \
  build-essential \
  gcc-x86-64-linux-gnu \
  gcc-aarch64-linux-gnu \
  libc6-dev-amd64-cross \
  libc6-dev-arm64-cross
```

### Build Commands

```bash
# Build amd64 binaries -> out/amd64/{libvv_hook.so,vv_validate}
make amd64

# Build arm64 binaries -> out/arm64/{libvv_hook.so,vv_validate} (alias: `make arm`)
make arm64

# Build both amd64 and arm64
make all

# Clean build artifacts (obj/ and out/)
make clean
```

Compilers and output paths can be overridden via `CC_AMD64`, `CC_ARM64`,
`CFLAGS`, `LDFLAGS`, `OBJ_DIR`, and `OUT_DIR` (for example,
`make amd64 CC_AMD64=clang`).

### Test Commands

```bash
# Build host-architecture binaries and run ELF contract + runtime smoke tests
make test
```

`make test` verifies:

1.  **Dynamic-linking contract on `libvv_hook.so`** (checked across every built
    architecture under `out/`):
    -   Exports **only** the eight unversioned `open*` / `__open*_2`
        interceptors.
    -   Defines no ELF symbol versions.
    -   Requires no `GLIBC_*` symbol version above `GLIBC_2.6` on `x86_64` or
        `GLIBC_2.17` on `aarch64`.
    -   Imports no heap-allocating, `stdio`-stream, environment-mutating, or
        process/thread-spawning functions.
2.  **Launcher & interception smoke test**:
    -   Verifies `vv_validate` is a statically linked ELF executable (`PT_INTERP`
        absent).
    -   Verifies `vv_validate` populates `LD_PRELOAD`,
        `VV_WORKLOAD_IMAGE_HASH`, and `GKE_VERSION`.
    -   Executes a test binary opening `/dev/nvidia0` under `vv_validate`,
        verifying that `libvv_hook.so` intercepts the open, emits the validation
        report to `stderr`, and writes the `.vv_success_*` marker.

To manually test against a command on the current host:

```bash
./out/amd64/vv_validate --gke-version=1.35.0-gke.100 -- <cmd> [args...]
```

## Security & Vulnerability Reporting

Eligibility for the [Google Open Source Software Vulnerability Rewards Program](https://bughunters.google.com/open-source-security) is determined by the [Google Open Source Software Vulnerability Reward Program Rules](https://bughunters.google.com/about/rules/open-source/google-open-source-software-vulnerability-reward-program-rules).
