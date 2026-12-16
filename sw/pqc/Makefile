# Builds the ML-KEM / ML-DSA baseline (beads fpga-474), one binary per parameter set, plus a
# *_prof variant instrumented with -finstrument-functions for the per-function profile.
# Called from the top-level Makefile (make pqc / pqc_rv64); paths are relative to sw/pqc.
CC ?= cc
OUT ?= ../../build/pqc/host
VEC ?= ../../build/pqc/vectors
LDFLAGS ?=
KYBER = ../../third_party/kyber/ref
DILITHIUM = ../../third_party/dilithium/ref

CFLAGS = -O3 -fomit-frame-pointer -Wall -Wextra -I. -I$(VEC)
KEM_SRC = $(addprefix $(KYBER)/,kem.c indcpa.c polyvec.c poly.c ntt.c cbd.c reduce.c verify.c fips202.c symmetric-shake.c)
DSA_SRC = $(addprefix $(DILITHIUM)/,sign.c packing.c polyvec.c poly.c ntt.c reduce.c rounding.c fips202.c symmetric-shake.c)
OWN_SRC = randombytes.c
# Instrumenting these tiny helpers (inlined into the NTT and sampling loops) would cost more
# than the work they do; their cycles are charged to their callers instead.
PROF_FLAGS = -finstrument-functions \
	-finstrument-functions-exclude-function-list=ise_kc_wr,ise_kc_perm,ise_kc_rd,ise_np_rd,ise_np_wr,ise_ntt_bf,ise_powmod,ise_brv,nttise_,montgomery_reduce,barrett_reduce,fqmul,load32_littleendian,load24_littleendian,load64,store64,csubq,caddq,reduce32,freeze,power2round,decompose,make_hint,use_hint,rej_uniform,rej_eta

SETS = mlkem512 mlkem768 mlkem1024 mldsa44 mldsa65 mldsa87
all: $(addprefix $(OUT)/,$(SETS) $(addsuffix _prof,$(SETS)))

define kem
$(OUT)/$(1): pqc_main.c $(OWN_SRC) $(KEM_SRC) $(VEC)/vectors_$(1).h | $(OUT)
	$(CC) $(CFLAGS) -I$(KYBER) -DPQC_KEM -DKYBER_K=$(2) -DPQC_VECTORS='"vectors_$(1).h"' -o $$@ pqc_main.c $(OWN_SRC) $(KEM_SRC) $(LDFLAGS)
$(OUT)/$(1)_prof: pqc_main.c profile.c $(OWN_SRC) $(KEM_SRC) $(VEC)/vectors_$(1).h | $(OUT)
	$(CC) $(CFLAGS) -I$(KYBER) -DPQC_KEM -DKYBER_K=$(2) -DPQC_VECTORS='"vectors_$(1).h"' -DPQC_PROFILE -c -o $(OUT)/$(1)_main.o pqc_main.c
	$(CC) $(CFLAGS) -I$(KYBER) -DKYBER_K=$(2) $(PROF_FLAGS) -o $$@ $(OUT)/$(1)_main.o profile.c $(OWN_SRC) $(KEM_SRC) $(LDFLAGS)
endef
define dsa
$(OUT)/$(1): pqc_main.c $(OWN_SRC) $(DSA_SRC) $(VEC)/vectors_$(1).h | $(OUT)
	$(CC) $(CFLAGS) -I$(DILITHIUM) -DPQC_DSA -DDILITHIUM_MODE=$(2) -DPQC_VECTORS='"vectors_$(1).h"' -o $$@ pqc_main.c $(OWN_SRC) $(DSA_SRC) $(LDFLAGS)
$(OUT)/$(1)_prof: pqc_main.c profile.c $(OWN_SRC) $(DSA_SRC) $(VEC)/vectors_$(1).h | $(OUT)
	$(CC) $(CFLAGS) -I$(DILITHIUM) -DPQC_DSA -DDILITHIUM_MODE=$(2) -DPQC_VECTORS='"vectors_$(1).h"' -DPQC_PROFILE -c -o $(OUT)/$(1)_main.o pqc_main.c
	$(CC) $(CFLAGS) -I$(DILITHIUM) -DDILITHIUM_MODE=$(2) $(PROF_FLAGS) -o $$@ $(OUT)/$(1)_main.o profile.c $(OWN_SRC) $(DSA_SRC) $(LDFLAGS)
endef
$(eval $(call kem,mlkem512,2))
$(eval $(call kem,mlkem768,3))
$(eval $(call kem,mlkem1024,4))
$(eval $(call dsa,mldsa44,2))
$(eval $(call dsa,mldsa65,3))
$(eval $(call dsa,mldsa87,5))

# ISE builds (beads fpga-q3u): Keccak-f[1600] and the NTT butterflies on the custom
# instructions in ise.h. The reference files are not edited: the build makes copies with the
# replaced functions renamed out of the way, and fails if a rename did not apply.
#   <set>_ise      real instructions; RISC-V only, runs on the patched gem5. The NTT runs on the
#                  polynomial-level unit (np.*, beads fpga-6n1.3)
#   <set>_ise_bf   the same, with the NTT on the one-butterfly instruction (ntt.bf, fpga-q3u)
#   <set>_ise_emu, <set>_ise_bf_emu  the instructions emulated in C, for a native ACVP check
#   *_prof         -finstrument-functions builds of the above, for per-function profiles
GEN = $(OUT)/gen
KEM_ISE_SRC = $(filter-out $(KYBER)/fips202.c $(KYBER)/ntt.c $(KYBER)/poly.c,$(KEM_SRC)) $(GEN)/kem_fips202.c $(GEN)/kem_ntt.c $(GEN)/kem_poly.c ise_ntt_kem.c ise_pwm_kem.c
DSA_ISE_SRC = $(filter-out $(DILITHIUM)/fips202.c $(DILITHIUM)/ntt.c $(DILITHIUM)/poly.c,$(DSA_SRC)) $(GEN)/dsa_fips202.c $(GEN)/dsa_ntt.c $(GEN)/dsa_poly.c ise_ntt_dsa.c ise_pwm_dsa.c
KECCAK_SED = 's/^static void KeccakF1600_StatePermute(uint64_t state\[25\])$$/\#include "ise_keccak.h"\n__attribute__((unused)) static void KeccakF1600_StatePermute_sw(uint64_t state[25])/'

$(GEN)/kem_fips202.c: $(KYBER)/fips202.c | $(GEN)
	sed $(KECCAK_SED) $< > $@ && grep -q 'StatePermute_sw' $@
$(GEN)/dsa_fips202.c: $(DILITHIUM)/fips202.c | $(GEN)
	sed $(KECCAK_SED) $< > $@ && grep -q 'StatePermute_sw' $@
$(GEN)/kem_ntt.c: $(KYBER)/ntt.c | $(GEN)
	sed -e 's/^void ntt(int16_t r\[256\]) {$$/void ntt_sw(int16_t r[256]) {/' -e 's/^void invntt(int16_t r\[256\]) {$$/void invntt_sw(int16_t r[256]) {/' $< > $@
	test $$(grep -c '^void \(ntt\|invntt\)_sw(' $@) = 2
$(GEN)/dsa_ntt.c: $(DILITHIUM)/ntt.c | $(GEN)
	sed -e 's/^void ntt(int32_t a\[N\]) {$$/void ntt_sw(int32_t a[N]) {/' -e 's/^void invntt_tomont(int32_t a\[N\]) {$$/void invntt_tomont_sw(int32_t a[N]) {/' $< > $@
	test $$(grep -c '^void \(ntt\|invntt_tomont\)_sw(' $@) = 2

# Pointwise multiplication on pw.mul (beads fpga-6n1.4): ise_pwm_kem.c / ise_pwm_dsa.c
$(GEN)/kem_poly.c: $(KYBER)/poly.c | $(GEN)
	sed -e 's/^void poly_basemul_montgomery(poly \*r, const poly \*a, const poly \*b)$$/void poly_basemul_montgomery_sw(poly *r, const poly *a, const poly *b)/' $< > $@
	test $$(grep -c '^void poly_basemul_montgomery_sw(' $@) = 1
$(GEN)/dsa_poly.c: $(DILITHIUM)/poly.c | $(GEN)
	sed -e 's/^void poly_pointwise_montgomery(poly \*c, const poly \*a, const poly \*b) {$$/void poly_pointwise_montgomery_sw(poly *c, const poly *a, const poly *b) {/' $< > $@
	test $$(grep -c '^void poly_pointwise_montgomery_sw(' $@) = 1

define kem_ise
$(OUT)/$(1)_ise$(3): pqc_main.c $(OWN_SRC) $(KEM_ISE_SRC) ise.h ise_keccak.h $(VEC)/vectors_$(1).h | $(OUT)
	$(CC) $(CFLAGS) -I$(KYBER) $(4) -DPQC_KEM -DKYBER_K=$(2) -DPQC_VECTORS='"vectors_$(1).h"' -o $$@ pqc_main.c $(OWN_SRC) $(KEM_ISE_SRC) $(LDFLAGS)
endef
define dsa_ise
$(OUT)/$(1)_ise$(3): pqc_main.c $(OWN_SRC) $(DSA_ISE_SRC) ise.h ise_keccak.h $(VEC)/vectors_$(1).h | $(OUT)
	$(CC) $(CFLAGS) -I$(DILITHIUM) $(4) -DPQC_DSA -DDILITHIUM_MODE=$(2) -DPQC_VECTORS='"vectors_$(1).h"' -o $$@ pqc_main.c $(OWN_SRC) $(DSA_ISE_SRC) $(LDFLAGS)
endef
define kem_ise_prof
$(OUT)/$(1)_ise$(3)_prof: pqc_main.c profile.c $(OWN_SRC) $(KEM_ISE_SRC) ise.h ise_keccak.h $(VEC)/vectors_$(1).h | $(OUT)
	$(CC) $(CFLAGS) -I$(KYBER) $(4) -DPQC_KEM -DKYBER_K=$(2) -DPQC_VECTORS='"vectors_$(1).h"' -DPQC_PROFILE -c -o $(OUT)/$(1)_ise$(3)_main.o pqc_main.c
	$(CC) $(CFLAGS) -I$(KYBER) $(4) -DKYBER_K=$(2) $(PROF_FLAGS) -o $$@ $(OUT)/$(1)_ise$(3)_main.o profile.c $(OWN_SRC) $(KEM_ISE_SRC) $(LDFLAGS)
endef
define dsa_ise_prof
$(OUT)/$(1)_ise$(3)_prof: pqc_main.c profile.c $(OWN_SRC) $(DSA_ISE_SRC) ise.h ise_keccak.h $(VEC)/vectors_$(1).h | $(OUT)
	$(CC) $(CFLAGS) -I$(DILITHIUM) $(4) -DPQC_DSA -DDILITHIUM_MODE=$(2) -DPQC_VECTORS='"vectors_$(1).h"' -DPQC_PROFILE -c -o $(OUT)/$(1)_ise$(3)_main.o pqc_main.c
	$(CC) $(CFLAGS) -I$(DILITHIUM) $(4) -DDILITHIUM_MODE=$(2) $(PROF_FLAGS) -o $$@ $(OUT)/$(1)_ise$(3)_main.o profile.c $(OWN_SRC) $(DSA_ISE_SRC) $(LDFLAGS)
endef

$(eval $(call kem_ise,mlkem512,2,,))
$(eval $(call kem_ise,mlkem768,3,,))
$(eval $(call kem_ise,mlkem1024,4,,))
$(eval $(call dsa_ise,mldsa44,2,,))
$(eval $(call dsa_ise,mldsa65,3,,))
$(eval $(call dsa_ise,mldsa87,5,,))
$(eval $(call kem_ise,mlkem512,2,_emu,-DPQC_ISE_EMU))
$(eval $(call kem_ise,mlkem768,3,_emu,-DPQC_ISE_EMU))
$(eval $(call kem_ise,mlkem1024,4,_emu,-DPQC_ISE_EMU))
$(eval $(call dsa_ise,mldsa44,2,_emu,-DPQC_ISE_EMU))
$(eval $(call dsa_ise,mldsa65,3,_emu,-DPQC_ISE_EMU))
$(eval $(call dsa_ise,mldsa87,5,_emu,-DPQC_ISE_EMU))
$(eval $(call kem_ise,mlkem512,2,_bf,-DISE_NTT_BUTTERFLY))
$(eval $(call kem_ise,mlkem768,3,_bf,-DISE_NTT_BUTTERFLY))
$(eval $(call kem_ise,mlkem1024,4,_bf,-DISE_NTT_BUTTERFLY))
$(eval $(call dsa_ise,mldsa44,2,_bf,-DISE_NTT_BUTTERFLY))
$(eval $(call dsa_ise,mldsa65,3,_bf,-DISE_NTT_BUTTERFLY))
$(eval $(call dsa_ise,mldsa87,5,_bf,-DISE_NTT_BUTTERFLY))
$(eval $(call kem_ise,mlkem512,2,_bf_emu,-DISE_NTT_BUTTERFLY -DPQC_ISE_EMU))
$(eval $(call kem_ise,mlkem768,3,_bf_emu,-DISE_NTT_BUTTERFLY -DPQC_ISE_EMU))
$(eval $(call kem_ise,mlkem1024,4,_bf_emu,-DISE_NTT_BUTTERFLY -DPQC_ISE_EMU))
$(eval $(call dsa_ise,mldsa44,2,_bf_emu,-DISE_NTT_BUTTERFLY -DPQC_ISE_EMU))
$(eval $(call dsa_ise,mldsa65,3,_bf_emu,-DISE_NTT_BUTTERFLY -DPQC_ISE_EMU))
$(eval $(call dsa_ise,mldsa87,5,_bf_emu,-DISE_NTT_BUTTERFLY -DPQC_ISE_EMU))
$(eval $(call kem_ise_prof,mlkem512,2,,))
$(eval $(call kem_ise_prof,mlkem768,3,,))
$(eval $(call kem_ise_prof,mlkem1024,4,,))
$(eval $(call dsa_ise_prof,mldsa44,2,,))
$(eval $(call dsa_ise_prof,mldsa65,3,,))
$(eval $(call dsa_ise_prof,mldsa87,5,,))
$(eval $(call kem_ise_prof,mlkem512,2,_bf,-DISE_NTT_BUTTERFLY))
$(eval $(call kem_ise_prof,mlkem768,3,_bf,-DISE_NTT_BUTTERFLY))
$(eval $(call kem_ise_prof,mlkem1024,4,_bf,-DISE_NTT_BUTTERFLY))
$(eval $(call dsa_ise_prof,mldsa44,2,_bf,-DISE_NTT_BUTTERFLY))
$(eval $(call dsa_ise_prof,mldsa65,3,_bf,-DISE_NTT_BUTTERFLY))
$(eval $(call dsa_ise_prof,mldsa87,5,_bf,-DISE_NTT_BUTTERFLY))
# The same units behind a memory-mapped register file (beads fpga-3qk.8, gem5 --mmio)
$(eval $(call kem_ise,mlkem512,2,_mmio,-DPQC_ISE_MMIO))
$(eval $(call kem_ise,mlkem768,3,_mmio,-DPQC_ISE_MMIO))
$(eval $(call kem_ise,mlkem1024,4,_mmio,-DPQC_ISE_MMIO))
$(eval $(call dsa_ise,mldsa44,2,_mmio,-DPQC_ISE_MMIO))
$(eval $(call dsa_ise,mldsa65,3,_mmio,-DPQC_ISE_MMIO))
$(eval $(call dsa_ise,mldsa87,5,_mmio,-DPQC_ISE_MMIO))

ise: $(addprefix $(OUT)/,$(foreach v,_ise _ise_prof _ise_bf _ise_bf_prof,$(addsuffix $(v),$(SETS))))
mmio: $(addprefix $(OUT)/,$(addsuffix _ise_mmio,$(SETS)))
ise_emu: $(addprefix $(OUT)/,$(addsuffix _ise_emu,$(SETS)) $(addsuffix _ise_bf_emu,$(SETS)))

$(OUT) $(GEN):
	mkdir -p $@

.PHONY: all ise ise_emu
