#pragma once
#include <stdint.h>
#include <stddef.h>

enum { STORE_PUT, STORE_READ, STORE_DELETE };
enum { STORE_MISSING = -1, STORE_LOCKED = -2, STORE_CANCELLED = -3,
       STORE_INVALID = -4, STORE_UNAVAILABLE = -5, STORE_LIMIT = 2048 };
int platform_store(int op, const char *name, uint8_t *bytes, int length);
static inline void store_wipe(void *p, size_t count) {
    volatile uint8_t *b = p;
    while (count--) *b++ = 0;
}
