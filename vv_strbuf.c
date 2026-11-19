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

#include "vv_strbuf.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static size_t vv_buf_avail(const VvStrBuf* b) {
  return (b && b->data && b->len + 1 < b->cap) ? (b->cap - b->len - 1) : 0;
}

void vv_buf_init(VvStrBuf* __restrict b, char* __restrict storage, size_t cap) {
  b->data = storage;
  b->len = 0;
  b->cap = cap;
  if (cap > 0 && storage) {
    storage[0] = '\0';
  }
}

void vv_buf_append(VvStrBuf* __restrict b, const char* __restrict s) {
  size_t avail = vv_buf_avail(b);
  if (!avail || !s) return;
  const char* end = memchr(s, '\0', avail);
  size_t n = end ? (size_t)(end - s) : avail;
  memcpy(b->data + b->len, s, n);
  b->data[b->len += n] = '\0';
}

void vv_buf_append_line(VvStrBuf* b, char ch, size_t count) {
  size_t avail = vv_buf_avail(b);
  if (!avail) return;
  size_t n = count < avail ? count : avail;
  memset(b->data + b->len, ch, n);
  b->len += n;
  if (n < avail) b->data[b->len++] = '\n';
  b->data[b->len] = '\0';
}

// Verifies that fmt uses only the narrow integer/string printf subset that
// glibc's vsnprintf handles on its stack scratch buffer without calling
// malloc().
static bool is_safe_format(const char* fmt) {
  if (!fmt) return false;
  while ((fmt = strchr(fmt, '%')) != NULL) {
    if (*++fmt == '%') {
      ++fmt;
      continue;
    }
    while (*fmt == '-') ++fmt;
    if (*fmt == '*') {
      ++fmt;
    } else {
      size_t width = 0;
      while (*fmt >= '0' && *fmt <= '9') {
        width = width * 10 + (size_t)(*fmt++ - '0');
        if (width > VV_MAX_STR) return false;
      }
    }
    bool has_len = false;
    if (*fmt == 'z') {
      has_len = true;
      ++fmt;
    } else if (*fmt == 'l') {
      has_len = true;
      if (*++fmt == 'l') ++fmt;
    }
    switch (*fmt++) {
      case 's':
      case 'c':
        if (has_len) return false;
        break;
      case 'd':
      case 'i':
      case 'u':
      case 'x':
      case 'X':
        break;
      default:
        return false;
    }
  }
  return true;
}

bool vv_buf_appendf(VvStrBuf* __restrict b, const char* __restrict fmt, ...) {
  if (!is_safe_format(fmt)) return false;
  size_t avail = vv_buf_avail(b);
  if (!avail) return true;
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(b->data + b->len, avail + 1, fmt, ap);
  va_end(ap);
  if (n > 0) {
    b->len += (size_t)n < avail ? (size_t)n : avail;
  }
  return true;
}

static void copy_substr(char* __restrict dst, size_t dst_size,
                        const char* __restrict src, size_t len) {
  if (!dst || dst_size == 0) return;
  if (len >= dst_size) len = dst_size - 1;
  if (len > 0) memcpy(dst, src, len);
  dst[len] = '\0';
}

void vv_str_copy(char* __restrict dst, size_t dst_size,
                 const char* __restrict src) {
  copy_substr(dst, dst_size, src, src ? strlen(src) : 0);
}

void vv_str_trim(char* __restrict dst, size_t dst_size,
                 const char* __restrict src) {
  if (!src) src = "";
  while (isspace((unsigned char)*src)) ++src;
  size_t len = strlen(src);
  while (len > 0 && isspace((unsigned char)src[len - 1])) --len;
  copy_substr(dst, dst_size, src, len);
}

bool vv_first_token(char* __restrict dst, size_t dst_size,
                    const char* __restrict src) {
  if (!src) src = "";
  while (isspace((unsigned char)*src)) ++src;
  size_t len = 0;
  while (src[len] && !isspace((unsigned char)src[len])) ++len;
  copy_substr(dst, dst_size, src, len);
  return dst && len > 0 && len < dst_size;
}

bool vv_starts_with(const char* s, const char* prefix) {
  return s && prefix && strncmp(s, prefix, strlen(prefix)) == 0;
}
