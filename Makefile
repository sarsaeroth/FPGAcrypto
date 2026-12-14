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

# ECP5 synthesis (Yosys + nextpnr-ecp5). For the pip-installable YoWASP builds:
#   make synth YOSYS=yowasp-yosys NEXTPNR=yowasp-nextpnr-ecp5
YOSYS ?= yosys
NEXTPNR ?= nextpnr-ecp5
SYNTH = YOSYS=$(YOSYS) NEXTPNR=$(NEXTPNR) bash scripts/synth_ecp5.sh
SYNTH_TARGETS = synth_aes_basic synth_aes_mask synth_aes_hiding synth_aes_fault \
	synth_keccak synth_ntt_mlkem synth_ntt_mldsa
# Not in `make synth`: the RSA designs' single-cycle 64-bit % and / did not finish
# Yosys synthesis within 30 minutes (beads fpga-s4b). The targets remain for experiments.
SYNTH_RSA_TARGETS = synth_rsa_basic synth_rsa_ladder synth_rsa_blind

# gem5 simulation
GEM5_BIN ?= ./gem5/build/X86/gem5.opt
GEM5_CFG = configs/fpga_config.py

.PHONY: all aes_basic aes_mask aes_hiding aes_fault rsa rsa_ladder rsa_blind keccak keccak_vectors aes_vectors rsa_vectors ntt_mlkem ntt_mldsa example test sim clean synth synth_report $(SYNTH_TARGETS) $(SYNTH_RSA_TARGETS)

all: aes_basic aes_mask aes_hiding aes_fault rsa rsa_ladder rsa_blind keccak ntt_mlkem ntt_mldsa example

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
	NTT_ML-KEM_q3329:$(NTT_MLKEM_DIR)/Vntt_bf \
	NTT_ML-DSA_q8380417:$(NTT_MLDSA_DIR)/Vntt_bf \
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
synth_ntt_mlkem:  ; $(SYNTH) ntt_mlkem ntt_bf_reg "designs/ntt_bf.v designs/synth_wrappers/ntt_bf_reg.v" Q=3329 W=12
synth_ntt_mldsa:  ; $(SYNTH) ntt_mldsa ntt_bf_reg "designs/ntt_bf.v designs/synth_wrappers/ntt_bf_reg.v" Q=8380417 W=23

# Combine synthesis reports with the testbench CYCLES lines into a results table
synth_report:
	mkdir -p build results
	@$(MAKE) -s test > build/test.log 2>&1 || { echo "make test failed, so no report was written; see build/test.log" >&2; exit 1; }
	python3 scripts/synth_report.py build/synth build/test.log > results/synth_ecp5.md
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
	rm -rf build/synth obj_dir obj_dir_mask obj_dir_hiding obj_dir_fault obj_dir_ladder obj_dir_blind $(RSA_BASIC_DIR) $(EXAMPLE_DIR) $(KECCAK_DIR) $(NTT_MLKEM_DIR) $(NTT_MLDSA_DIR)
