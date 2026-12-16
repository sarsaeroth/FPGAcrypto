VERILATOR = verilator
VFLAGS = --cc --exe --build -Wall -Wno-DECLFILENAME

# One output dir per design (the AES variants share the top module name 'aes')
AES_BASIC_DIR = obj_dir
RSA_BASIC_DIR = obj_dir_rsa
EXAMPLE_DIR = obj_dir_example
AES_MASK_DIR = obj_dir_mask
AES_HIDING_DIR = obj_dir_hiding
AES_FAULT_DIR = obj_dir_fault
RSA_LADDER_DIR = obj_dir_ladder
RSA_BLIND_DIR = obj_dir_blind
KECCAK_DIR = obj_dir_keccak
NTT_MLKEM_DIR = obj_dir_ntt_mlkem
NTT_MLDSA_DIR = obj_dir_ntt_mldsa
NTT_POLY_MLKEM_DIR = obj_dir_ntt_poly_mlkem
NTT_POLY_MLDSA_DIR = obj_dir_ntt_poly_mldsa

# ECP5 synthesis (Yosys + nextpnr-ecp5). For the pip-installable YoWASP builds:
#   make synth YOSYS=yowasp-yosys NEXTPNR=yowasp-nextpnr-ecp5
YOSYS ?= yosys
NEXTPNR ?= nextpnr-ecp5
SYNTH = YOSYS=$(YOSYS) NEXTPNR=$(NEXTPNR) bash scripts/synth_ecp5.sh
SYNTH_TARGETS = synth_aes_basic synth_aes_mask synth_aes_hiding synth_aes_fault \
	synth_keccak synth_keccak_dup synth_ntt_mlkem synth_ntt_mldsa synth_ntt_poly_mlkem synth_ntt_poly_mldsa \
	synth_ntt_poly2_mlkem synth_ntt_poly2_mldsa synth_ntt_poly4_mlkem synth_ntt_poly4_mldsa \
	synth_pwm_mlkem synth_pwm_mldsa
# Not in `make synth`: the RSA designs' single-cycle 64-bit % and / did not finish
# Yosys synthesis within 30 minutes (beads fpga-s4b). The targets remain for experiments.
SYNTH_RSA_TARGETS = synth_rsa_basic synth_rsa_ladder synth_rsa_blind

# gem5 simulation
GEM5_BIN ?= ./gem5/build/X86/gem5.opt
GEM5_CFG = configs/fpga_config.py

.PHONY: tvla cpa cpa_traces cpa_pwm cpa_pwm_traces kem_pw_rv64 sca_kem_gem5 kyberslash_rv64 kyberslash_gem5 mldsa_fault_rv64 mldsa_fault_gem5 mmio_rv64 mmio_gem5 notebook dfa dfa_faults sca_rsa sca_rsa_traces sca_gem5 aes_sw_rv64 aes_ise_gem5 dfa_gem5 pqc pqc_vectors pqc_rv64 pqc_gem5 pqc_ise_gem5 gem5_patch all aes_basic aes_mask aes_hiding aes_fault rsa rsa_ladder rsa_blind keccak keccak_dup keccak_vectors aes_vectors rsa_vectors ntt_mlkem ntt_mldsa ntt_poly_mlkem ntt_poly_mldsa ntt_poly2_mlkem ntt_poly2_mldsa ntt_poly4_mlkem ntt_poly4_mldsa pwm_mlkem pwm_mldsa ntt_zetas example test sim clean synth synth_report $(SYNTH_TARGETS) $(SYNTH_RSA_TARGETS)

all: aes_basic aes_mask aes_hiding aes_fault rsa rsa_ladder rsa_blind keccak keccak_dup ntt_mlkem ntt_mldsa ntt_poly_mlkem ntt_poly_mldsa ntt_poly2_mlkem ntt_poly2_mldsa ntt_poly4_mlkem ntt_poly4_mldsa pwm_mlkem pwm_mldsa example

aes_basic:
	$(VERILATOR) $(VFLAGS) --top-module aes --Mdir $(AES_BASIC_DIR) \
		-o Vaes_basic \
		./designs/aes_basic.v ./designs/aes_common.v ./testbenches/aes_basic.cpp

aes_mask:
	$(VERILATOR) $(VFLAGS) --top-module aes --Mdir $(AES_MASK_DIR) \
		-o Vaes_mask \
		./designs/aes_mask.v ./designs/aes_common.v ./testbenches/aes_mask.cpp

aes_hiding:
	$(VERILATOR) $(VFLAGS) --top-module aes --Mdir $(AES_HIDING_DIR) \
		-o Vaes_hiding \
		./designs/aes_hiding.v ./designs/aes_common.v ./testbenches/aes_hiding.cpp

aes_fault:
	$(VERILATOR) $(VFLAGS) --top-module aes --Mdir $(AES_FAULT_DIR) \
		-o Vaes_fault \
		./designs/aes_fault.v ./designs/aes_common.v ./testbenches/aes_fault.cpp

rsa:
	$(VERILATOR) $(VFLAGS) --top-module rsa_basic --Mdir $(RSA_BASIC_DIR) \
		./designs/rsa_basic.v ./testbenches/rsa.cpp

rsa_ladder:
	$(VERILATOR) $(VFLAGS) --top-module rsa_ladder --Mdir $(RSA_LADDER_DIR) \
		./designs/rsa_ladder.v ./testbenches/rsa_ladder.cpp

rsa_blind:
	$(VERILATOR) $(VFLAGS) --top-module rsa_blind --Mdir $(RSA_BLIND_DIR) \
		./designs/rsa_blind.v ./testbenches/rsa_blind.cpp

keccak:
	$(VERILATOR) $(VFLAGS) --top-module keccak --Mdir $(KECCAK_DIR) \
		./designs/keccak.v ./testbenches/keccak.cpp

# Duplicate-and-compare Keccak (beads fpga-3qk.7); --public-flat-rw for the fault tests
keccak_dup:
	$(VERILATOR) $(VFLAGS) --public-flat-rw -Wno-UNOPTFLAT --top-module keccak_dup --Mdir obj_dir_keccak_dup \
		-CFLAGS -DKECCAK_DUP ./designs/keccak_dup.v ./designs/keccak.v ./testbenches/keccak.cpp

# Regenerate Keccak test vectors (expected digests from Python hashlib)
keccak_vectors:
	python3 -I scripts/gen_keccak_vectors.py testbenches/keccak_vectors.h

# Regenerate AES test vectors (expected ciphertexts from Python cryptography / OpenSSL)
aes_vectors:
	python3 -I scripts/gen_aes_vectors.py testbenches/aes_vectors.h

# Regenerate RSA decryption vectors (expected plaintexts from Python pow())
rsa_vectors:
	python3 -I scripts/gen_rsa_vectors.py testbenches/rsa_vectors.h

# NTT butterfly, built once per modulus (ML-KEM q=3329, ML-DSA q=8380417)
ntt_mlkem:
	$(VERILATOR) $(VFLAGS) --top-module ntt_bf --Mdir $(NTT_MLKEM_DIR) \
		-GQ=3329 -GW=12 -CFLAGS -DNTT_Q=3329 \
		./designs/ntt_bf.v ./testbenches/ntt_bf.cpp

ntt_mldsa:
	$(VERILATOR) $(VFLAGS) --top-module ntt_bf --Mdir $(NTT_MLDSA_DIR) \
		-GQ=8380417 -GW=23 -CFLAGS -DNTT_Q=8380417 \
		./designs/ntt_bf.v ./testbenches/ntt_bf.cpp

# Polynomial-level NTT unit (beads fpga-6n1.3). The testbench links the pq-crystals reference
# ntt.c/reduce.c (submodules third_party/kyber, third_party/dilithium) as its expected values.
NTT_POLY_SRC = ./designs/ntt_poly.v ./designs/ntt_poly_zetas.v ./designs/ntt_bf.v ./testbenches/ntt_poly.cpp
# $(1) target, $(2) Mdir, $(3) Q, $(4) W, $(5) lanes, $(6) reference dir
define ntt_poly_rule
$(1):
	$$(VERILATOR) $$(VFLAGS) --top-module ntt_poly --Mdir $(2) \
		-GQ=$(3) -GW=$(4) -GLANES=$(5) -CFLAGS "-DNTT_Q=$(3) -DNTT_LANES=$(5) -I$$(CURDIR)/$(6)" \
		$$(NTT_POLY_SRC) ./$(6)/ntt.c ./$(6)/reduce.c
endef
$(eval $(call ntt_poly_rule,ntt_poly_mlkem,$(NTT_POLY_MLKEM_DIR),3329,12,1,third_party/kyber/ref))
$(eval $(call ntt_poly_rule,ntt_poly_mldsa,$(NTT_POLY_MLDSA_DIR),8380417,23,1,third_party/dilithium/ref))
$(eval $(call ntt_poly_rule,ntt_poly2_mlkem,obj_dir_ntt_poly2_mlkem,3329,12,2,third_party/kyber/ref))
$(eval $(call ntt_poly_rule,ntt_poly2_mldsa,obj_dir_ntt_poly2_mldsa,8380417,23,2,third_party/dilithium/ref))
$(eval $(call ntt_poly_rule,ntt_poly4_mlkem,obj_dir_ntt_poly4_mlkem,3329,12,4,third_party/kyber/ref))
$(eval $(call ntt_poly_rule,ntt_poly4_mldsa,obj_dir_ntt_poly4_mldsa,8380417,23,4,third_party/dilithium/ref))

# Twiddle-factor ROM of ntt_poly, and the base-multiplication roots of pwm (Python pow())
ntt_zetas:
	python3 -I scripts/gen_ntt_zetas.py > designs/ntt_poly_zetas.v
	python3 -I scripts/gen_ntt_zetas.py --pwm > designs/pwm_zetas.v

# Pointwise multiplication unit (beads fpga-6n1.4); expected values from the reference code
pwm_mlkem:
	$(VERILATOR) $(VFLAGS) --top-module pwm --Mdir obj_dir_pwm_mlkem \
		-GQ=3329 -GW=12 -GRB=16 -GKEM=1 -CFLAGS "-DPWM_KEM=1 -I$(CURDIR)/third_party/kyber/ref" \
		./designs/pwm.v ./designs/pwm_zetas.v ./testbenches/pwm.cpp \
		./third_party/kyber/ref/ntt.c ./third_party/kyber/ref/reduce.c
pwm_mldsa:
	$(VERILATOR) $(VFLAGS) --top-module pwm --Mdir obj_dir_pwm_mldsa \
		-GQ=8380417 -GW=23 -GRB=32 -GKEM=0 -CFLAGS "-DPWM_KEM=0 -I$(CURDIR)/third_party/dilithium/ref" \
		./designs/pwm.v ./designs/pwm_zetas.v ./testbenches/pwm.cpp ./third_party/dilithium/ref/reduce.c

example:
	$(VERILATOR) $(VFLAGS) --top-module hello --Mdir $(EXAMPLE_DIR) \
		./designs/example.v ./testbenches/example_tb.cpp

# Testbench binaries in run order, as "Title:path" (no spaces in titles)
TESTS = AES_Basic:$(AES_BASIC_DIR)/Vaes_basic \
	AES_Masked:$(AES_MASK_DIR)/Vaes_mask \
	AES_Hiding:$(AES_HIDING_DIR)/Vaes_hiding \
	AES_Fault_Detection:$(AES_FAULT_DIR)/Vaes_fault \
	RSA_Basic:$(RSA_BASIC_DIR)/Vrsa_basic \
	RSA_Ladder:$(RSA_LADDER_DIR)/Vrsa_ladder \
	RSA_Blind:$(RSA_BLIND_DIR)/Vrsa_blind \
	Keccak-f1600:$(KECCAK_DIR)/Vkeccak \
	Keccak-f1600_dup:obj_dir_keccak_dup/Vkeccak_dup \
	NTT_ML-KEM_q3329:$(NTT_MLKEM_DIR)/Vntt_bf \
	NTT_ML-DSA_q8380417:$(NTT_MLDSA_DIR)/Vntt_bf \
	NTT_poly_ML-KEM:$(NTT_POLY_MLKEM_DIR)/Vntt_poly \
	NTT_poly_ML-DSA:$(NTT_POLY_MLDSA_DIR)/Vntt_poly \
	NTT_poly_2_lanes_ML-KEM:obj_dir_ntt_poly2_mlkem/Vntt_poly \
	NTT_poly_2_lanes_ML-DSA:obj_dir_ntt_poly2_mldsa/Vntt_poly \
	NTT_poly_4_lanes_ML-KEM:obj_dir_ntt_poly4_mlkem/Vntt_poly \
	NTT_poly_4_lanes_ML-DSA:obj_dir_ntt_poly4_mldsa/Vntt_poly \
	PWM_ML-KEM:obj_dir_pwm_mlkem/Vpwm \
	PWM_ML-DSA:obj_dir_pwm_mldsa/Vpwm \
	Example:$(EXAMPLE_DIR)/Vhello

# Runs every testbench even if some fail, then exits non-zero if any failed
test: all
	@failed=""; \
	for t in $(TESTS); do \
		echo "=== $${t%%:*} ==="; \
		./$${t#*:} || failed="$$failed $${t%%:*}"; \
		echo ""; \
	done; \
	if [ -n "$$failed" ]; then echo "FAILED:$$failed"; exit 1; fi; \
	echo "All testbenches passed."

# Correlation power analysis of the AES variants (beads fpga-3qk.2): record simulated power
# traces (needs Verilator: run `make cpa_traces` in the Verilator image), then attack them
# (`make cpa`, native: needs Python numpy and cryptography).
# name:design:define:traces:sigma:expected
CPA_VARIANTS = aes_basic:aes_basic:CPA_BASIC:20000:0:recover \
	aes_basic:aes_basic:CPA_BASIC:50000:64:recover \
	aes_hiding:aes_hiding:CPA_HIDING:20000:0:recover \
	aes_hiding:aes_hiding:CPA_HIDING:50000:64:recover \
	aes_fault:aes_fault:CPA_FAULT:20000:0:recover \
	aes_mask_fixed:aes_mask:CPA_FIXED_MASK:50000:0:recover \
	aes_mask:aes_mask:CPA_MASK:200000:0:fail
CPA_DIRS = obj_dir_cpa_aes_basic obj_dir_cpa_aes_hiding obj_dir_cpa_aes_fault obj_dir_cpa_aes_mask_fixed \
	obj_dir_cpa_aes_mask
cpa_traces:
	@mkdir -p build/cpa; \
	for v in $(CPA_VARIANTS); do \
		set -- $$(echo $$v | tr : ' '); b=$$1; d=$$2; def=$$3; n=$$4; sg=$$5; exp=$$6; \
		[ -x obj_dir_cpa_$$b/Vcpa ] || $(VERILATOR) $(VFLAGS) --public-flat-rw -Wno-UNOPTFLAT --top-module aes \
			--Mdir obj_dir_cpa_$$b -CFLAGS -D$$def -o Vcpa \
			./designs/$$d.v ./designs/aes_common.v ./testbenches/cpa_aes.cpp > /dev/null || exit 1; \
		./obj_dir_cpa_$$b/Vcpa build/cpa/$${b}_s$$sg.cpa $$n $$sg || exit 1; \
	done
cpa:
	@rm -f build/cpa/results.jsonl; failed=""; \
	for v in $(CPA_VARIANTS); do \
		set -- $$(echo $$v | tr : ' '); b=$$1; d=$$2; def=$$3; n=$$4; sg=$$5; exp=$$6; \
		[ -f build/cpa/$${b}_s$$sg.cpa ] || { echo "build/cpa/$${b}_s$$sg.cpa missing: run make cpa_traces first"; exit 1; }; \
		python3 -I scripts/cpa_aes.py build/cpa/$${b}_s$$sg.cpa --name $$b --sigma $$sg --expect $$exp \
			--json build/cpa/results.jsonl > build/cpa/$${b}_s$$sg.log || failed="$$failed $$b/$$sg"; \
		tail -2 build/cpa/$${b}_s$$sg.log; \
	done; \
	python3 -I scripts/cpa_report.py build/cpa/results.jsonl > results/cpa_aes.md; \
	if [ -n "$$failed" ]; then echo "CPA FAILED:$$failed"; exit 1; fi; \
	echo "CPA: every variant matched its expected result -> results/cpa_aes.md"

# ML-KEM decapsulation CPA on the pointwise unit (beads fpga-3qk.5): record simulated traces of
# designs/pwm.v multiplying s_hat by u_hat (`make cpa_pwm_traces`, Verilator image), then attack
# (`make cpa_pwm`, native numpy) -> results/cpa_mlkem.md.
# name:define:traces:sigma:expected
CPA_PWM_VARIANTS = plain:CPA_PWM_PLAIN:5000:0:recover plain:CPA_PWM_PLAIN:20000:16:recover \
	mask_fixed:CPA_PWM_MASK_FIXED:5000:0:recover mask:CPA_PWM_MASK:20000:0:fail
cpa_pwm_traces:
	@mkdir -p build/cpa_pwm; \
	for v in $(CPA_PWM_VARIANTS); do \
		set -- $$(echo $$v | tr : ' '); b=$$1; def=$$2; n=$$3; sg=$$4; \
		[ -x obj_dir_cpa_pwm_$$b/Vcpa ] || $(VERILATOR) $(VFLAGS) --public-flat-rw -Wno-UNOPTFLAT --top-module pwm \
			--Mdir obj_dir_cpa_pwm_$$b -GQ=3329 -GW=12 -GRB=16 -GKEM=1 -CFLAGS -D$$def -o Vcpa \
			./designs/pwm.v ./designs/pwm_zetas.v ./testbenches/cpa_pwm.cpp > /dev/null || exit 1; \
		./obj_dir_cpa_pwm_$$b/Vcpa build/cpa_pwm/$${b}_s$$sg.pwm $$n $$sg || exit 1; \
	done; \
	./obj_dir_cpa_pwm_plain/Vcpa build/cpa_pwm/plain_rs.pwm 5000 0 0x5810 random-secret && \
	./obj_dir_cpa_pwm_mask/Vcpa build/cpa_pwm/mask_rs.pwm 20000 0 0x5810 random-secret
# The first variant starts a fresh results file (--json-new), the others append
cpa_pwm:
	@failed=""; new=--json-new; \
	for v in $(CPA_PWM_VARIANTS); do \
		set -- $$(echo $$v | tr : ' '); b=$$1; n=$$3; sg=$$4; exp=$$5; \
		[ -f build/cpa_pwm/$${b}_s$$sg.pwm ] || { echo "build/cpa_pwm/$${b}_s$$sg.pwm missing: run make cpa_pwm_traces first"; exit 1; }; \
		python3 -I scripts/cpa_mlkem.py build/cpa_pwm/$${b}_s$$sg.pwm --name $$b --sigma $$sg --expect $$exp \
			--json build/cpa_pwm/results.jsonl $$new > build/cpa_pwm/$${b}_s$$sg.log || failed="$$failed $$b/$$sg"; \
		new=; tail -2 build/cpa_pwm/$${b}_s$$sg.log; \
	done; \
	python3 -I scripts/tvla_pwm.py build/cpa_pwm/plain_s0.pwm build/cpa_pwm/plain_rs.pwm --name plain --expect leak \
		--json build/cpa_pwm/results.jsonl || failed="$$failed tvla/plain"; \
	python3 -I scripts/tvla_pwm.py build/cpa_pwm/mask_s0.pwm build/cpa_pwm/mask_rs.pwm --name mask --expect pass \
		--json build/cpa_pwm/results.jsonl || failed="$$failed tvla/mask"; \
	python3 -I scripts/cpa_mlkem.py --report build/cpa_pwm/results.jsonl $$(ls build/sca/kem_results.jsonl 2>/dev/null) > results/cpa_mlkem.md; \
	if [ -n "$$failed" ]; then echo "CPA FAILED:$$failed"; exit 1; fi; \
	echo "CPA: every variant matched its expected result -> results/cpa_mlkem.md"

# The same attack on software on gem5 (beads fpga-3qk.5): the reference basemul(), pw.mul, and
# pw.mul on masked shares (sw/sca/kem_pwm.c). Adds its rows to results/cpa_mlkem.md.
KEM_PW_VARIANTS = ref:-Ithird_party/kyber/ref~third_party/kyber/ref/ntt.c~third_party/kyber/ref/reduce.c \
	ise:-DKEM_PW_ISE_ANY mask:-DKEM_PW_ISE_ANY~-DKEM_PW_MASK mask_fixed:-DKEM_PW_ISE_ANY~-DKEM_PW_MASK~-DKEM_PW_MASK_FIXED
kem_pw_rv64:
	@mkdir -p build/sca
	$(RISCV_DOCKER) -c 'for v in $(KEM_PW_VARIANTS); do n=$${v%%:*}; d=$${v#*:}; d=$${d//\~/ }; \
		$$CC -O2 -fno-tree-loop-distribute-patterns -Wall -Wextra -static -o build/sca/kem_pw_$$n sw/sca/kem_pwm.c $$d || exit 1; done'
build/sca/cpa_pair: scripts/cpa_pair.c
	@mkdir -p build/sca
	$(CC) -O3 -march=native -fopenmp -Wall -o $@ $< -lm
sca_kem_gem5: kem_pw_rv64 build/sca/cpa_pair
	GEM5="$(GEM5_RISCV)" bash scripts/run_sca_kem_gem5.sh

# KyberSlash (beads fpga-3qk.6): the victim with poly.c / polyvec.c from the commit before the fix
# (read from the submodule's history, never checked out) and as pinned
KYBER_REF = third_party/kyber/ref
KS_SRC = sw/sca/kyberslash.c $(addprefix $(KYBER_REF)/,kem.c indcpa.c ntt.c cbd.c reduce.c verify.c fips202.c symmetric-shake.c)
kyberslash_rv64:
	@mkdir -p build/sca/slash
	git -C third_party/kyber show bc8e640^:ref/poly.c > build/sca/slash/poly.c
	git -C third_party/kyber show bc8e640^:ref/polyvec.c > build/sca/slash/polyvec.c
	$(RISCV_DOCKER) -c '$$CC -O2 -Wall -Wextra -static -DKYBER_K=3 -I$(KYBER_REF) -o build/sca/kyberslash_slash $(KS_SRC) build/sca/slash/poly.c build/sca/slash/polyvec.c && \
		$$CC -O2 -Wall -Wextra -static -DKYBER_K=3 -I$(KYBER_REF) -o build/sca/kyberslash_fixed $(KS_SRC) $(KYBER_REF)/poly.c $(KYBER_REF)/polyvec.c && \
		n=$$($${CROSS_TRIPLE}-objdump -d build/sca/kyberslash_slash | awk "/<pqcrystals_kyber768_ref_poly_tomsg>:/,/ret/" | grep -c divw); \
		echo "pre-fix poly_tomsg: $$n divw"; [ $$n -ge 1 ]'
kyberslash_gem5: kyberslash_rv64
	GEM5="$(GEM5_RISCV)" bash scripts/run_kyberslash_gem5.sh

# ML-DSA fault attack (beads fpga-3qk.7): ML-DSA-44 with every Keccak permutation on the unit
# (the reference fips202.c with its permutation replaced, as sw/pqc does) and the trigger hook
DILITHIUM_REF = third_party/dilithium/ref
MLDSA_FAULT_SRC = sw/sca/mldsa_fault.c build/sca/gen/dsa_fips202.c \
	$(addprefix $(DILITHIUM_REF)/,sign.c packing.c polyvec.c poly.c ntt.c reduce.c rounding.c symmetric-shake.c)
MLDSA_FAULT_VARIANTS = det: verify:-DMLDSA_VERIFY hedged:-DMLDSA_HEDGED both:-DFAULT_LANES=3
mldsa_fault_rv64:
	@mkdir -p build/sca/gen
	sed 's/^static void KeccakF1600_StatePermute(uint64_t state\[25\])$$/#include "ise_keccak.h"\n__attribute__((unused)) static void KeccakF1600_StatePermute_sw(uint64_t state[25])/' \
		$(DILITHIUM_REF)/fips202.c > build/sca/gen/dsa_fips202.c && grep -q StatePermute_sw build/sca/gen/dsa_fips202.c
	$(RISCV_DOCKER) -c 'for v in $(MLDSA_FAULT_VARIANTS); do n=$${v%%:*}; d=$${v#*:}; d=$${d//\~/ }; \
		$$CC -O2 -Wall -Wextra -static -DDILITHIUM_MODE=2 -DSCA_KECCAK_HOOK $$d -I$(DILITHIUM_REF) -Isw/pqc \
			-o build/sca/mldsa_fault_$$n $(MLDSA_FAULT_SRC) || exit 1; done'
mldsa_fault_gem5: mldsa_fault_rv64
	GEM5="$(GEM5_RISCV)" bash scripts/run_mldsa_fault_gem5.sh

# Accelerators as a memory-mapped device vs custom instructions (beads fpga-3qk.8)
mmio_rv64: pqc_vectors
	$(RISCV_DOCKER) -c 'make -C sw/pqc mmio CC=$$CC OUT=../../build/pqc/rv64 LDFLAGS=-static && \
		$$CC -O2 -Wall -Wextra -static -Isw/pqc -o build/pqc/rv64/unit_bench_ise sw/pqc/unit_bench.c && \
		$$CC -O2 -Wall -Wextra -static -DPQC_ISE_MMIO -Isw/pqc -o build/pqc/rv64/unit_bench_mmio sw/pqc/unit_bench.c'
mmio_gem5: mmio_rv64
	GEM5="$(GEM5_RISCV)" bash scripts/run_mmio_gem5.sh

# The write-up (beads fpga-3qk.9): execute the notebook in place, with its outputs
JUPYTER ?= jupyter
notebook:
	$(JUPYTER) nbconvert --to notebook --execute --inplace --ExecutePreprocessor.timeout=-1 analysis/fpgacrypto.ipynb

# Differential fault analysis of the AES variants (beads fpga-3qk.3): inject faults
# (`make dfa_faults`, Verilator image), then attack (`make dfa`, native Python + cryptography).
# design:define:fault model:expected
DFA_VARIANTS = aes_basic:DFA_BASIC:byte:recover aes_basic:DFA_BASIC:glitch:recover \
	aes_basic:DFA_BASIC:double:recover aes_fault:DFA_FAULT:byte:fail \
	aes_fault:DFA_FAULT:glitch:fail aes_fault:DFA_FAULT:double:recover
DFA_DIRS = obj_dir_dfa_aes_basic obj_dir_dfa_aes_fault
dfa_faults:
	@mkdir -p build/dfa; \
	for v in $(DFA_VARIANTS); do \
		set -- $$(echo $$v | tr : ' '); d=$$1; def=$$2; m=$$3; \
		[ -x obj_dir_dfa_$$d/Vdfa ] || $(VERILATOR) $(VFLAGS) --public-flat-rw -Wno-UNOPTFLAT --top-module aes \
			--Mdir obj_dir_dfa_$$d -CFLAGS -D$$def -o Vdfa \
			./designs/$$d.v ./designs/aes_common.v ./testbenches/dfa_aes.cpp > /dev/null || exit 1; \
		./obj_dir_dfa_$$d/Vdfa build/dfa/$${d}_$$m.txt $$m 32 || exit 1; \
	done
dfa:
	@rm -f build/dfa/results.jsonl; failed=""; \
	for v in $(DFA_VARIANTS); do \
		set -- $$(echo $$v | tr : ' '); d=$$1; m=$$3; exp=$$4; \
		[ -f build/dfa/$${d}_$$m.txt ] || { echo "build/dfa/$${d}_$$m.txt missing: run make dfa_faults first"; exit 1; }; \
		python3 -I scripts/dfa_aes.py build/dfa/$${d}_$$m.txt --name $$d:$$m --expect $$exp \
			--json build/dfa/results.jsonl || failed="$$failed $$d/$$m"; \
	done; \
	python3 -I scripts/dfa_aes.py --report build/dfa/results.jsonl > results/dfa_aes.md; \
	if [ -n "$$failed" ]; then echo "DFA FAILED:$$failed"; exit 1; fi; \
	echo "DFA: every case matched its expected result -> results/dfa_aes.md"

# Power analysis of the RSA exponentiation cores (beads fpga-3qk.4): record traces
# (`make sca_rsa_traces`, Verilator image), then SPA / CPA (`make sca_rsa`, native numpy).
# name:design:define:attack core:traces:sigma:expected SPA:expected CPA (- = not run)
SCA_RSA_VARIANTS = rsa_basic:rsa_basic:RSA_BASIC:basic:2000:0:recover:- \
	rsa_basic:rsa_basic:RSA_BASIC:basic:4000:64:recover:- \
	rsa_ladder:rsa_ladder:RSA_LADDER:ladder:2000:0:fail:recover \
	rsa_ladder:rsa_ladder:RSA_LADDER:ladder:20000:64:fail:recover \
	rsa_blind_r1:rsa_blind:RSA_BLIND_R1:ladder:2000:0:fail:recover \
	rsa_blind:rsa_blind:RSA_BLIND:ladder:20000:0:fail:fail
SCA_RSA_DIRS = obj_dir_sca_rsa_basic obj_dir_sca_rsa_ladder obj_dir_sca_rsa_blind_r1 obj_dir_sca_rsa_blind
sca_rsa_traces:
	@mkdir -p build/sca_rsa; \
	for v in $(SCA_RSA_VARIANTS); do \
		set -- $$(echo $$v | tr : ' '); b=$$1; d=$$2; def=$$3; n=$$5; sg=$$6; \
		[ -x obj_dir_sca_$$b/Vsca ] || $(VERILATOR) $(VFLAGS) --public-flat-rw -Wno-UNOPTFLAT --top-module $$d \
			--Mdir obj_dir_sca_$$b -CFLAGS -D$$def -CFLAGS -I$(CURDIR)/testbenches -o Vsca \
			./designs/$$d.v ./testbenches/sca_rsa.cpp > /dev/null || exit 1; \
		./obj_dir_sca_$$b/Vsca build/sca_rsa/$${b}_s$$sg.sca $$n $$sg || exit 1; \
	done
sca_rsa:
	@rm -f build/sca_rsa/results.jsonl; failed=""; \
	for v in $(SCA_RSA_VARIANTS); do \
		set -- $$(echo $$v | tr : ' '); b=$$1; core=$$4; sg=$$6; spa=$$7; cpa=$$8; \
		f=build/sca_rsa/$${b}_s$$sg.sca; \
		[ -f $$f ] || { echo "$$f missing: run make sca_rsa_traces first"; exit 1; }; \
		exp="--expect-spa $$spa"; [ "$$cpa" = "-" ] || exp="$$exp --expect-cpa $$cpa"; \
		python3 -I scripts/sca_rsa.py $$f --core $$core --name $$b --sigma $$sg $$exp \
			--json build/sca_rsa/results.jsonl || failed="$$failed $$b/$$sg"; \
	done; \
	python3 -I scripts/sca_rsa.py --report build/sca_rsa/results.jsonl > results/sca_rsa.md; \
	if [ -n "$$failed" ]; then echo "SCA RSA FAILED:$$failed"; exit 1; fi; \
	echo "SCA RSA: every variant matched its expected result -> results/sca_rsa.md"

# Simulated first-order leakage assessment (TVLA) of the AES variants, beads fpga-aq3.
# Separate builds: --public-flat-rw exposes every internal signal to the harness (keeping
# them all public makes Verilator see a bit-level false loop in aes_key_step: UNOPTFLAT).
# Each entry is build:design:define:expected result. aes_basic, and aes_mask with the same
# mask on every trace, are positive controls: the test must find their leakage.
TVLA_VARIANTS = aes_basic:aes_basic:TVLA_BASIC:leak aes_mask:aes_mask:TVLA_MASK:clean \
	aes_mask_fixed:aes_mask:TVLA_FIXED_MASK:leak \
	aes_hiding:aes_hiding:TVLA_HIDING:leak aes_fault:aes_fault:TVLA_FAULT:leak
TVLA_DIRS = obj_dir_tvla_aes_basic obj_dir_tvla_aes_mask obj_dir_tvla_aes_mask_fixed \
	obj_dir_tvla_aes_hiding obj_dir_tvla_aes_fault
TVLA_TRACES ?= 20000
tvla:
	@failed=""; \
	for v in $(TVLA_VARIANTS); do \
		set -- $$(echo $$v | tr : ' '); b=$$1; d=$$2; def=$$3; exp=$$4; \
		$(VERILATOR) $(VFLAGS) --public-flat-rw -Wno-UNOPTFLAT --top-module aes --Mdir obj_dir_tvla_$$b \
			-CFLAGS -D$$def -o Vtvla \
			./designs/$$d.v ./designs/aes_common.v ./testbenches/tvla_aes.cpp > /dev/null || exit 1; \
		./obj_dir_tvla_$$b/Vtvla $$exp $(TVLA_TRACES) || failed="$$failed $$b"; \
		echo ""; \
	done; \
	if [ -n "$$failed" ]; then echo "TVLA FAILED:$$failed"; exit 1; fi; \
	echo "TVLA: every variant matched its expected result."

# PQC software baseline (beads fpga-474): pq-crystals reference ML-KEM / ML-DSA, all six
# parameter sets, checked against NIST ACVP vectors (fetched at a pinned commit, sha256-checked).
# Needs the submodules: git submodule update --init third_party/kyber third_party/dilithium
PQC_SETS = mlkem512 mlkem768 mlkem1024 mldsa44 mldsa65 mldsa87
RISCV_DOCKER = docker run --rm --user $$(id -u):$$(id -g) -v "$$PWD":/work -w /work --entrypoint bash dockcross/linux-riscv64
pqc_vectors:
	bash scripts/fetch_acvp.sh build/pqc/acvp
	python3 -I scripts/gen_pqc_vectors.py build/pqc/acvp build/pqc/vectors

# Native build: quick correctness check on the host, of the reference code and of the ISE
# code with its custom instructions emulated in C (a wrong NTT can make ML-DSA signing loop
# forever in rejection sampling, hence the timeout)
pqc: pqc_vectors
	$(MAKE) -C sw/pqc all ise_emu OUT=../../build/pqc/host
	@for s in $(PQC_SETS); do ./build/pqc/host/$$s kat || exit 1; done
	@for s in $(PQC_SETS); do for v in ise_emu ise_bf_emu; do timeout 300 ./build/pqc/host/$${s}_$$v kat || exit 1; done; done

# Static RV64GC build (dockcross toolchain), checked under qemu-riscv64; these are the gem5 binaries.
# The *_ise binaries use the custom instructions, so only the patched gem5 runs them (pqc_ise_gem5).
pqc_rv64: pqc_vectors
	$(RISCV_DOCKER) -c 'make -C sw/pqc all ise CC=$$CC OUT=../../build/pqc/rv64 LDFLAGS=-static'
	@for s in $(PQC_SETS); do qemu-riscv64 ./build/pqc/rv64/$$s kat || exit 1; done

# AES software vs ISEs on gem5 (beads fpga-mu9): byte-oriented and T-table software, the
# RISC-V Zkne round instructions, and the block-level AES unit behind each RTL core. Needs
# gem5 rebuilt after make gem5_patch. Writes results/aes_ise_gem5.md.
AES_SW_VARIANTS = sw: ttable:-DAES_TTABLE zkne:-DAES_ZKNE unit:-DAES_UNIT zkne_dup:-DAES_ZKNE~-DAES_DUP
aes_sw_rv64:
	@mkdir -p build/sca
	$(RISCV_DOCKER) -c 'for v in $(AES_SW_VARIANTS); do n=$${v%%:*}; d=$${v#*:}; d=$${d//\~/ }; \
		$$CC -O2 -fno-tree-loop-distribute-patterns -Wall -Wextra -static $$d -o build/sca/aes_$$n sw/sca/aes_sw.c || exit 1; done'
aes_ise_gem5: aes_sw_rv64
	GEM5="$(GEM5_RISCV)" bash scripts/run_aes_ise_gem5.sh

# Power analysis of AES software on gem5 (beads fpga-3qk.1, fpga-3qk.2): byte-oriented and
# T-table software, Zkne, and the AES block unit; instruction traces -> leakage traces
# (scripts/gem5_leakage.py) -> the same CPA as the RTL traces. Writes results/sca_gem5.md.
sca_gem5: aes_sw_rv64
	GEM5="$(GEM5_RISCV)" bash scripts/run_sca_gem5.sh

# Differential fault analysis of AES instructions on gem5 (beads fpga-3qk.3): faulted Zkne
# software with and without encrypt-twice-and-compare, and the AES block unit behind aes_basic
# and aes_fault. Writes results/dfa_gem5.md.
dfa_gem5: aes_sw_rv64
	GEM5="$(GEM5_RISCV)" bash scripts/run_dfa_gem5.sh

# Apply the PQC instruction-set extension to the gem5 submodule (idempotent); rebuild gem5 after
gem5_patch:
	@if git -C gem5 apply -R --check ../patches/gem5-pqc-ise.patch 2>/dev/null; then echo "gem5 patch already applied"; \
	else git -C gem5 apply ../patches/gem5-pqc-ise.patch && echo "gem5 patched; now rebuild build/RISCV/gem5.opt"; fi

# Cycle counts and per-function profile on gem5 RISC-V; writes results/pqc_baseline_gem5.md
PQC_CPU ?= minor
# gem5 built in its Docker image links that image's libpython, so it runs there too
GEM5_RISCV ?= docker run --rm --user $$(id -u):$$(id -g) -e HOME=/tmp -v $$PWD:/work -w /work \
	ghcr.io/gem5/ubuntu-24.04_all-dependencies:latest gem5/build/RISCV/gem5.opt
pqc_gem5: pqc_rv64
	$(RISCV_DOCKER) -c 'for s in $(PQC_SETS); do $${CROSS_TRIPLE}-nm build/pqc/rv64/$${s}_prof > build/pqc/rv64/$${s}_prof.nm; done'
	GEM5="$(GEM5_RISCV)" NM=cat NM_SUFFIX=.nm bash scripts/run_pqc_gem5.sh $(PQC_CPU)

# ACVP check and cycle counts of the ISE binaries on the patched gem5 (make gem5_patch, then
# rebuild gem5), with unit latencies from results/hw_latency.json; writes results/pqc_ise_gem5.md
pqc_ise_gem5: pqc_rv64
	$(RISCV_DOCKER) -c 'for s in $(PQC_SETS); do for v in $${s}_prof $${s}_ise_prof $${s}_ise_bf_prof; do $${CROSS_TRIPLE}-nm build/pqc/rv64/$$v > build/pqc/rv64/$$v.nm; done; done'
	GEM5="$(GEM5_RISCV)" NM=cat NM_SUFFIX=.nm bash scripts/run_pqc_ise_gem5.sh
# Synthesize everything (parallel-safe: make -j4 synth), then write results/synth_ecp5.md
synth: $(SYNTH_TARGETS)

synth_aes_basic:  ; $(SYNTH) aes_basic aes_basic_reg "designs/aes_basic.v designs/aes_common.v designs/synth_wrappers/aes_basic_reg.v"
synth_aes_mask:   ; $(SYNTH) aes_mask aes_mask_reg "designs/aes_mask.v designs/aes_common.v designs/synth_wrappers/aes_mask_reg.v"
synth_aes_hiding: ; $(SYNTH) aes_hiding aes_hiding_reg "designs/aes_hiding.v designs/aes_common.v designs/synth_wrappers/aes_hiding_reg.v"
synth_aes_fault:  ; $(SYNTH) aes_fault aes_fault_reg "designs/aes_fault.v designs/aes_common.v designs/synth_wrappers/aes_fault_reg.v"
synth_rsa_basic:  ; $(SYNTH) rsa_basic rsa_basic designs/rsa_basic.v
synth_rsa_ladder: ; $(SYNTH) rsa_ladder rsa_ladder designs/rsa_ladder.v
synth_rsa_blind:  ; $(SYNTH) rsa_blind rsa_blind designs/rsa_blind.v
synth_keccak:     ; $(SYNTH) keccak keccak designs/keccak.v
synth_keccak_dup: ; $(SYNTH) keccak_dup keccak_dup "designs/keccak_dup.v designs/keccak.v"
synth_ntt_mlkem:  ; $(SYNTH) ntt_mlkem ntt_bf_reg "designs/ntt_bf.v designs/synth_wrappers/ntt_bf_reg.v" Q=3329 W=12
synth_ntt_mldsa:  ; $(SYNTH) ntt_mldsa ntt_bf_reg "designs/ntt_bf.v designs/synth_wrappers/ntt_bf_reg.v" Q=8380417 W=23
synth_ntt_poly_mlkem: ; $(SYNTH) ntt_poly_mlkem ntt_poly_reg "designs/ntt_poly.v designs/ntt_poly_zetas.v designs/ntt_bf.v designs/synth_wrappers/ntt_poly_reg.v" Q=3329 W=12
synth_ntt_poly_mldsa: ; $(SYNTH) ntt_poly_mldsa ntt_poly_reg "designs/ntt_poly.v designs/ntt_poly_zetas.v designs/ntt_bf.v designs/synth_wrappers/ntt_poly_reg.v" Q=8380417 W=23
synth_ntt_poly2_mlkem: ; $(SYNTH) ntt_poly2_mlkem ntt_poly_reg "designs/ntt_poly.v designs/ntt_poly_zetas.v designs/ntt_bf.v designs/synth_wrappers/ntt_poly_reg.v" Q=3329 W=12 LANES=2
synth_ntt_poly2_mldsa: ; $(SYNTH) ntt_poly2_mldsa ntt_poly_reg "designs/ntt_poly.v designs/ntt_poly_zetas.v designs/ntt_bf.v designs/synth_wrappers/ntt_poly_reg.v" Q=8380417 W=23 LANES=2
synth_ntt_poly4_mlkem: ; $(SYNTH) ntt_poly4_mlkem ntt_poly_reg "designs/ntt_poly.v designs/ntt_poly_zetas.v designs/ntt_bf.v designs/synth_wrappers/ntt_poly_reg.v" Q=3329 W=12 LANES=4
synth_ntt_poly4_mldsa: ; $(SYNTH) ntt_poly4_mldsa ntt_poly_reg "designs/ntt_poly.v designs/ntt_poly_zetas.v designs/ntt_bf.v designs/synth_wrappers/ntt_poly_reg.v" Q=8380417 W=23 LANES=4
synth_pwm_mlkem: ; $(SYNTH) pwm_mlkem pwm_reg "designs/pwm.v designs/pwm_zetas.v designs/synth_wrappers/pwm_reg.v" Q=3329 W=12 RB=16 KEM=1
synth_pwm_mldsa: ; $(SYNTH) pwm_mldsa pwm_reg "designs/pwm.v designs/pwm_zetas.v designs/synth_wrappers/pwm_reg.v" Q=8380417 W=23 RB=32 KEM=0

# Combine synthesis reports with the testbench CYCLES lines into a results table
synth_report:
	mkdir -p build results
	@$(MAKE) -s test > build/test.log 2>&1 || { echo "make test failed, so no report was written; see build/test.log" >&2; exit 1; }
	python3 scripts/synth_report.py build/synth build/test.log --json results/hw_latency.json > results/synth_ecp5.md
	@cat results/synth_ecp5.md

sim: all
	@echo "=== gem5: AES Basic ==="
	$(GEM5_BIN) $(GEM5_CFG) ./$(AES_BASIC_DIR)/Vaes_basic
	@echo ""
	@echo "=== gem5: AES Masked ==="
	$(GEM5_BIN) $(GEM5_CFG) ./$(AES_MASK_DIR)/Vaes_mask
	@echo ""
	@echo "=== gem5: AES Hiding ==="
	$(GEM5_BIN) $(GEM5_CFG) ./$(AES_HIDING_DIR)/Vaes_hiding
	@echo ""
	@echo "=== gem5: AES Fault Detection ==="
	$(GEM5_BIN) $(GEM5_CFG) ./$(AES_FAULT_DIR)/Vaes_fault
	@echo ""
	@echo "=== gem5: RSA Basic ==="
	$(GEM5_BIN) $(GEM5_CFG) ./$(RSA_BASIC_DIR)/Vrsa_basic
	@echo ""
	@echo "=== gem5: RSA Ladder ==="
	$(GEM5_BIN) $(GEM5_CFG) ./$(RSA_LADDER_DIR)/Vrsa_ladder
	@echo ""
	@echo "=== gem5: RSA Blind ==="
	$(GEM5_BIN) $(GEM5_CFG) ./$(RSA_BLIND_DIR)/Vrsa_blind

clean:
	rm -rf build/synth obj_dir obj_dir_mask obj_dir_hiding obj_dir_fault obj_dir_ladder obj_dir_blind $(RSA_BASIC_DIR) $(EXAMPLE_DIR) $(KECCAK_DIR) obj_dir_keccak_dup $(NTT_MLKEM_DIR) $(NTT_MLDSA_DIR) $(NTT_POLY_MLKEM_DIR) $(NTT_POLY_MLDSA_DIR) obj_dir_ntt_poly2_mlkem obj_dir_ntt_poly2_mldsa obj_dir_ntt_poly4_mlkem obj_dir_ntt_poly4_mldsa obj_dir_pwm_mlkem obj_dir_pwm_mldsa obj_dir_cpa_pwm_plain obj_dir_cpa_pwm_mask obj_dir_cpa_pwm_mask_fixed build/cpa_pwm $(TVLA_DIRS) $(CPA_DIRS) build/cpa $(DFA_DIRS) build/dfa $(SCA_RSA_DIRS) build/sca_rsa
