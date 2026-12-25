// esp_random.h stub for the host test: esp_fill_random() backed by
// getrandom(2).
#pragma once

#include <cstddef>
#include <cstdlib>
#include <cerrno>
#include <sys/random.h>

static inline void esp_fill_random(void *buf, std::size_t len) {
  auto *p = static_cast<unsigned char *>(buf);
  while (len > 0) {
    const ssize_t got = getrandom(p, len, 0);
    if (got < 0) {
      if (errno == EINTR)
        continue;
      std::abort();
    }
    p += got;
    len -= static_cast<std::size_t>(got);
  }
}