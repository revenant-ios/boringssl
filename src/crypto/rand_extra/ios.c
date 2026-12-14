/* Copyright (c) 2023, Google Inc.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
 * SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION
 * OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN
 * CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE. */

#include <openssl/rand.h>

#include "../fipsmodule/rand/internal.h"

#if defined(OPENSSL_RAND_IOS)
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>

#include <CommonCrypto/CommonRandom.h>

extern CCRNGStatus CCRandomGenerateBytes(void *bytes, size_t count)
    __attribute__((weak_import));

static void urandom_fill(uint8_t *out, size_t requested) {
  int fd = open("/dev/urandom", O_RDONLY);
  if (fd < 0) {
    abort();
  }
  while (requested > 0) {
    ssize_t n = read(fd, out, requested);
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n <= 0) {
      abort();
    }
    out += n;
    requested -= (size_t)n;
  }
  close(fd);
}

void CRYPTO_sysrand(uint8_t *out, size_t requested) {
  if (CCRandomGenerateBytes == NULL) {
    urandom_fill(out, requested);
    return;
  }
  if (CCRandomGenerateBytes(out, requested) != kCCSuccess) {
    abort();
  }
}

void CRYPTO_sysrand_for_seed(uint8_t *out, size_t requested) {
  CRYPTO_sysrand(out, requested);
}

#endif  // OPENSSL_RAND_IOS
