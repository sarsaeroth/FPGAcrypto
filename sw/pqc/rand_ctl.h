#pragma once
#include <stddef.h>
#include <stdint.h>
void pqc_rand_set(const uint8_t *buf, size_t len);
void randombytes(uint8_t *out, size_t outlen);
