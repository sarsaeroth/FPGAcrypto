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
	-finstrument-functions-exclude-function-list=montgomery_reduce,barrett_reduce,fqmul,load32_littleendian,load24_littleendian,load64,store64,csubq,caddq,reduce32,freeze,power2round,decompose,make_hint,use_hint,rej_uniform,rej_eta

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

$(OUT):
	mkdir -p $@

.PHONY: all
