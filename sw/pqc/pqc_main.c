// ML-KEM / ML-DSA software baseline (beads fpga-474): pq-crystals reference code
// (third_party/kyber, third_party/dilithium), checked against NIST ACVP vectors and timed.
//
// Built once per parameter set: -DPQC_KEM -DKYBER_K=2|3|4 or -DPQC_DSA -DDILITHIUM_MODE=2|3|5,
// with -DPQC_VECTORS="vectors_<set>.h". Usage:
//   <bin> kat            check the ACVP vectors; exit 0 iff all pass
//   <bin> bench [n]      average cycles (and retired instructions on RISC-V) per operation
//   <bin> profile [n]    per-function cycles (needs a -finstrument-functions build, PQC_PROFILE)
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fips202.h"
#include "rand_ctl.h"
#include "timing.h"
#include PQC_VECTORS

#if defined(PQC_KEM)
#include "kem.h"
#include "params.h"
#define SCHEME_NAME (KYBER_K == 2 ? "mlkem512" : KYBER_K == 3 ? "mlkem768" : "mlkem1024")
#else
#include "params.h"
#include "sign.h"
#define SCHEME_NAME (DILITHIUM_MODE == 2 ? "mldsa44" : DILITHIUM_MODE == 3 ? "mldsa65" : "mldsa87")
#endif

#ifdef PQC_PROFILE
void pqc_profile_start(void);
void pqc_profile_stop(const char *label);
#define PROFILE_START() pqc_profile_start()
#define PROFILE_STOP(l) pqc_profile_stop(l)
#else
#define PROFILE_START() ((void)0)
#define PROFILE_STOP(l) ((void)0)
#endif

static int g_fail;

static void check(const char *what, int tc, int ok) {
    if (!ok) {
        g_fail++;
        printf("  %s tcId %d: FAIL\n", what, tc);
    }
}

static int hash_eq(const uint8_t *data, size_t len, const uint8_t want[32]) {
    uint8_t h[32];
    sha3_256(h, data, len);
    return memcmp(h, want, 32) == 0;
}

#if defined(PQC_KEM)
static uint8_t pk[KYBER_PUBLICKEYBYTES], sk[KYBER_SECRETKEYBYTES], ct[KYBER_CIPHERTEXTBYTES];
static uint8_t ss[KYBER_SSBYTES], ss2[KYBER_SSBYTES];

static int kat(void) {
    for (int i = 0; i < kKemKeygen_n; i++) {
        const KemKeygenVec *v = &kKemKeygen[i];
        crypto_kem_keypair_derand(pk, sk, v->coins);
        check("keyGen", v->tc, hash_eq(pk, sizeof pk, v->ek_sha3) && hash_eq(sk, sizeof sk, v->dk_sha3));
    }
    for (int i = 0; i < kKemEnc_n; i++) {
        const KemEncVec *v = &kKemEnc[i];
        crypto_kem_enc_derand(ct, ss, v->ek, v->m);
        check("encaps", v->tc, hash_eq(ct, sizeof ct, v->c_sha3) && memcmp(ss, v->k, KYBER_SSBYTES) == 0);
    }
    for (int i = 0; i < kKemDec_n; i++) {
        const KemDecVec *v = &kKemDec[i];
        crypto_kem_dec(ss, v->c, v->dk);
        check("decaps", v->tc, memcmp(ss, v->k, KYBER_SSBYTES) == 0);
    }
    printf("%s ACVP: %d keyGen, %d encaps, %d decaps (valid and modified ciphertexts): %s\n", SCHEME_NAME,
           kKemKeygen_n, kKemEnc_n, kKemDec_n, g_fail ? "FAIL" : "PASS");
    return g_fail;
}

#define NOPS 3
static const char *kOps[NOPS] = {"keygen", "encaps", "decaps"};
static void run_op(int op) {
    if (op == 0) crypto_kem_keypair(pk, sk);
    else if (op == 1) crypto_kem_enc(ct, ss, pk);
    else {
        crypto_kem_dec(ss2, ct, sk);
        if (memcmp(ss, ss2, KYBER_SSBYTES)) g_fail++;
    }
}
#else
static uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], sig[CRYPTO_BYTES];
static const uint8_t kMsg[32] = "FPGAcrypto PQC baseline message";

static int kat(void) {
    size_t siglen;
    for (int i = 0; i < kDsaKeygen_n; i++) {
        const DsaKeygenVec *v = &kDsaKeygen[i];
        pqc_rand_set(v->seed, SEEDBYTES);  // ML-DSA.KeyGen draws exactly the 32-byte seed
        crypto_sign_keypair(pk, sk);
        check("keyGen", v->tc, hash_eq(pk, sizeof pk, v->pk_sha3) && hash_eq(sk, sizeof sk, v->sk_sha3));
    }
    for (int i = 0; i < kDsaSign_n; i++) {
        const DsaSignVec *v = &kDsaSign[i];
        if (v->external) {
            pqc_rand_set(v->rnd, RNDBYTES);  // the randomized-signing build draws rnd here
            crypto_sign_signature(sig, &siglen, v->msg, v->msglen, v->ctx, v->ctxlen, v->sk);
        } else {
            crypto_sign_signature_internal(sig, &siglen, v->msg, v->msglen, NULL, 0, v->rnd, v->sk);
        }
        check(v->external ? "sigGen (external)" : "sigGen (internal)", v->tc,
              siglen == CRYPTO_BYTES && hash_eq(sig, siglen, v->sig_sha3));
    }
    for (int i = 0; i < kDsaVerify_n; i++) {
        const DsaVerifyVec *v = &kDsaVerify[i];
        int ok = crypto_sign_verify(v->sig, v->siglen, v->msg, v->msglen, v->ctx, v->ctxlen, v->pk) == 0;
        check("sigVer", v->tc, ok == v->valid);
    }
    printf("%s ACVP: %d keyGen, %d sigGen, %d sigVer (valid and modified): %s\n", SCHEME_NAME, kDsaKeygen_n,
           kDsaSign_n, kDsaVerify_n, g_fail ? "FAIL" : "PASS");
    return g_fail;
}

#define NOPS 3
static const char *kOps[NOPS] = {"keygen", "sign", "verify"};
static void run_op(int op) {
    size_t siglen;
    if (op == 0) crypto_sign_keypair(pk, sk);
    else if (op == 1) crypto_sign_signature(sig, &siglen, kMsg, sizeof kMsg, NULL, 0, sk);
    else if (crypto_sign_verify(sig, CRYPTO_BYTES, kMsg, sizeof kMsg, NULL, 0, pk) != 0) g_fail++;
}
#endif

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "kat";
    int iters = argc > 2 ? atoi(argv[2]) : 10;
    if (!strcmp(mode, "kat")) return kat() ? 1 : 0;
    if (strcmp(mode, "bench") && strcmp(mode, "profile")) {
        fprintf(stderr, "usage: %s kat | bench [n] | profile [n]\n", argv[0]);
        return 2;
    }
    int profile = !strcmp(mode, "profile");
#ifndef PQC_PROFILE
    if (profile) {
        fprintf(stderr, "this binary was built without -finstrument-functions\n");
        return 2;
    }
#endif
    // Every iteration runs keygen, then encaps/sign, then decaps/verify on that output.
    uint64_t cyc[NOPS] = {0}, ins[NOPS] = {0};
    for (int it = 0; it < iters; it++) {
        for (int op = 0; op < NOPS; op++) {
            if (profile && it == iters - 1) PROFILE_START();
            uint64_t c0 = pqc_cycles(), i0 = pqc_instret();
            run_op(op);
            uint64_t c1 = pqc_cycles(), i1 = pqc_instret();
            if (profile && it == iters - 1) {
                char label[64];
                snprintf(label, sizeof label, "%s/%s", SCHEME_NAME, kOps[op]);
                PROFILE_STOP(label);
            }
            cyc[op] += c1 - c0;
            ins[op] += i1 - i0;
        }
    }
    for (int op = 0; op < NOPS; op++)
        printf("BENCH %s %s cycles=%llu instret=%llu (mean of %d)\n", SCHEME_NAME, kOps[op],
               (unsigned long long)(cyc[op] / iters), (unsigned long long)(ins[op] / iters), iters);
    if (g_fail) printf("%s: %d round trips failed\n", SCHEME_NAME, g_fail);
    return g_fail ? 1 : 0;
}
