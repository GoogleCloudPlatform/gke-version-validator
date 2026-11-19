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

#ifndef _VV_STRBUF_H_
#define _VV_STRBUF_H_

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// Maximum size of the fixed-capacity character arrays used throughout the
// validator. Every string this library handles is a bounded, caller-owned
// buffer; the validator performs zero heap allocation because it runs inside
// an LD_PRELOAD open() interceptor where malloc may be unsafe.
#define VV_MAX_STR 128

// Append-only string builder over caller-supplied storage.
//
// INVARIANTS, upheld after every vv_buf_* operation:
//   * b->len < b->cap
//   * b->data[b->len] == '\0'
// The buffer is therefore never left unterminated or partially written.
//
// TRUNCATION IS SILENT AND SATURATING. Once the buffer fills, further appends
// become no-ops rather than errors. VvStrBuf is used exclusively to format the
// human-readable stderr report (a ~2-3.5 KiB banner of ~96-byte lines inside a
// 32 KiB buffer), never for version parsing, discovery, or enforcement logic;
// clipping cosmetic diagnostic output is strictly preferable to failing closed
// and killing a healthy GPU workload.
typedef struct {
  char* data;
  size_t len;
  size_t cap;
} VvStrBuf;

// Binds b to storage of the given capacity and empties it. Tolerates cap == 0
// and storage == NULL, in which case every later operation is a no-op.
void vv_buf_init(VvStrBuf* __restrict b, char* __restrict storage, size_t cap);

// Appends s, truncating at capacity. A NULL s is a no-op.
void vv_buf_append(VvStrBuf* __restrict b, const char* __restrict s);

// Appends `count` copies of ch followed by a newline, truncating at capacity.
// If the run of characters exactly fills the buffer the newline is dropped.
void vv_buf_append_line(VvStrBuf* b, char ch, size_t count);

// Appends printf-formatted output, truncating at capacity. Returns true if fmt
// conforms to the safe format subset below, or false (without modifying b) if
// fmt is NULL or uses disallowed format specifiers.
//
// CONTRACT (heap-free format subset): To guarantee glibc's vsnprintf() stays
// on its stack buffer and never calls malloc(), fmt is validated before
// formatting and must only use narrow integer/string specifiers (%s, %c, %d,
// %i, %u, %x, %X, %%) with optional '-' left-alignment, '*' or <= VV_MAX_STR
// width, and 'z', 'l', or 'll' integer length modifiers. Format strings using
// floating-point (%f/%e/%g/%a), positional arguments (%1$...), wide strings
// (%ls/%lc), precision, or widths > VV_MAX_STR are rejected and return false.
bool vv_buf_appendf(VvStrBuf* __restrict b, const char* __restrict fmt, ...)
    __attribute__((format(printf, 2, 3)));

// Copies src into dst, always NUL-terminating and never writing more than
// dst_size bytes. A NULL src yields an empty string.
//
// This is deliberately not strncpy(): strncpy does not terminate on
// truncation, zero-pads the remainder, and segfaults on a NULL src. It is also
// not strlcpy(), which requires GLIBC_2.38 and would raise this library's
// symbol-version floor well above the GLIBC_2.6 it targets.
void vv_str_copy(char* __restrict dst, size_t dst_size,
                 const char* __restrict src);

// Copies src into dst with leading and trailing whitespace removed.
void vv_str_trim(char* __restrict dst, size_t dst_size,
                 const char* __restrict src);

// Copies the first whitespace-delimited token of src into dst, skipping any
// leading whitespace. Truncates at dst_size like every other function here,
// and returns true iff a non-empty token was found and fit without truncation.
//
// This replaces the sscanf(src, "%127s", dst) idiom. That idiom encodes the
// destination capacity as a literal inside a format string, where no compiler
// or sanitizer can check it against the buffer actually passed, so it silently
// becomes a stack smash the moment a caller shrinks the buffer. It also drags
// glibc's scanf machinery into a library that otherwise stays clear of stdio.
bool vv_first_token(char* __restrict dst, size_t dst_size,
                    const char* __restrict src);

// Reports whether s begins with prefix. NULL arguments yield false.
bool vv_starts_with(const char* s, const char* prefix);

#ifdef __cplusplus
}  // extern "C"
#endif

#endif  // _VV_STRBUF_H_
