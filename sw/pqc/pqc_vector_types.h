// Row types for the generated ACVP vector headers (scripts/gen_pqc_vectors.py).
#pragma once
#include <stddef.h>
#include <stdint.h>

typedef struct { int tc; const uint8_t *coins, *ek_sha3, *dk_sha3; } KemKeygenVec;           // coins = d || z
typedef struct { int tc; const uint8_t *ek, *m, *c_sha3, *k; } KemEncVec;
typedef struct { int tc; const uint8_t *dk, *c, *k; } KemDecVec;                             // k: shared or rejection key
typedef struct { int tc; const uint8_t *seed, *pk_sha3, *sk_sha3; } DsaKeygenVec;
typedef struct {
    int tc, external;  // external: pure ML-DSA.Sign with context; else Sign_internal on the message
    const uint8_t *sk, *msg; size_t msglen;
    const uint8_t *ctx; size_t ctxlen;
    const uint8_t *rnd, *sig_sha3;
} DsaSignVec;
typedef struct {
    int tc, valid;
    const uint8_t *pk, *msg; size_t msglen;
    const uint8_t *ctx; size_t ctxlen;
    const uint8_t *sig; size_t siglen;
} DsaVerifyVec;
