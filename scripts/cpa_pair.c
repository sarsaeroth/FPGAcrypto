/* Exhaustive CPA over both coefficients of one ML-KEM base multiplication (beads fpga-3qk.5),
 * for scripts/cpa_mlkem.py --gem5 ise: software sees only the result of pw.mul, whose Hamming
 * weight depends on the secret pair (a0, a1) jointly, so all q^2 = 11 million guesses are
 * scored. Model: HW(c0) + HW(c1) with
 *   c0 = (a0 b0 + zeta a1 b1) 2^-16,  c1 = (a0 b1 + a1 b0) 2^-16   (mod q, canonical),
 * the pair's two fields of the pw.mul result (designs/pwm.v). Tables per trace keep the inner
 * loop to two additions mod q and two table lookups.
 *
 * Input (binary, stdin): int32 n, int32 zeta (plain, canonical), then int32 b0[n], int32 b1[n],
 * float y[n] (the samples of the pw.mul result). Output: the TOPN best "a0 a1 corr" lines.
 * Build: cc -O3 -march=native -fopenmp -o cpa_pair cpa_pair.c
 */
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define Q 3329
#define TOPN 5

static int read_all(void *p, size_t sz, size_t n) { return fread(p, sz, n, stdin) == n; }

int main(void) {
    int32_t n, zeta;
    if (!read_all(&n, 4, 1) || !read_all(&zeta, 4, 1) || n <= 1) return 2;
    int32_t *b0 = malloc(4 * (size_t)n), *b1 = malloc(4 * (size_t)n);
    float *y = malloc(4 * (size_t)n);
    if (!read_all(b0, 4, n) || !read_all(b1, 4, n) || !read_all(y, 4, n)) return 2;

    long rinv = 1;  // 2^-16 mod q
    for (int i = 0; i < 16; i++) rinv = rinv * ((Q + 1) / 2) % Q;
    uint8_t hwr[Q];
    for (int x = 0; x < Q; x++) hwr[x] = (uint8_t)__builtin_popcount((unsigned)(x * rinv % Q));

    // p0[t][a] = a b0, p1[t][a] = a b1, z1[t][a] = a b1 zeta (mod q)
    uint16_t *p0 = malloc(2 * (size_t)n * Q), *p1 = malloc(2 * (size_t)n * Q), *z1 = malloc(2 * (size_t)n * Q);
    if (!p0 || !p1 || !z1) return 3;
    double sy = 0, syy = 0;
    for (int t = 0; t < n; t++) {
        for (int a = 0; a < Q; a++) {
            p0[(size_t)t * Q + a] = (uint16_t)((long)a * b0[t] % Q);
            p1[(size_t)t * Q + a] = (uint16_t)((long)a * b1[t] % Q);
            z1[(size_t)t * Q + a] = (uint16_t)((long)a * b1[t] % Q * zeta % Q);
        }
        sy += y[t];
        syy += (double)y[t] * y[t];
    }
    const double vy = n * syy - sy * sy;

    float *best = malloc(sizeof(float) * Q);  // best correlation per a0
    int *best_a1 = malloc(sizeof(int) * Q);
#pragma omp parallel
    {
        int32_t *sm = malloc(4 * Q), *smm = malloc(4 * Q);
        double *smy = malloc(8 * Q);
        float *corr = malloc(4 * Q);
#pragma omp for schedule(dynamic, 8)
        for (int a0 = 0; a0 < Q; a0++) {
            for (int a1 = 0; a1 < Q; a1++) { sm[a1] = 0; smm[a1] = 0; smy[a1] = 0; }
            for (int t = 0; t < n; t++) {
                const int x0 = p0[(size_t)t * Q + a0], x1 = p1[(size_t)t * Q + a0];
                const uint16_t *zr = z1 + (size_t)t * Q, *pr = p0 + (size_t)t * Q;
                const float yt = y[t];
                for (int a1 = 0; a1 < Q; a1++) {
                    int v = x0 + zr[a1];
                    v -= v >= Q ? Q : 0;
                    int w = x1 + pr[a1];
                    w -= w >= Q ? Q : 0;
                    const int m = hwr[v] + hwr[w];
                    sm[a1] += m;
                    smm[a1] += m * m;
                    smy[a1] += m * yt;
                }
            }
            float b = -2;
            int ba = 0;
            for (int a1 = 0; a1 < Q; a1++) {
                const double vm = (double)n * smm[a1] - (double)sm[a1] * sm[a1];
                const double c = vm > 0 && vy > 0 ? (n * smy[a1] - sm[a1] * sy) / sqrt(vm * vy) : 0;
                corr[a1] = (float)c;
                if (c > b) { b = (float)c; ba = a1; }
            }
            best[a0] = b;
            best_a1[a0] = ba;
        }
        free(sm); free(smm); free(smy); free(corr);
    }
    // TOPN a0 by their best a1
    for (int k = 0; k < TOPN; k++) {
        int bi = 0;
        for (int a0 = 1; a0 < Q; a0++) if (best[a0] > best[bi]) bi = a0;
        printf("%d %d %.5f\n", bi, best_a1[bi], best[bi]);
        best[bi] = -3;
    }
    return 0;
}
