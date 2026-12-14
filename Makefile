VERILATOR = verilator
VFLAGS = --cc --exe --build -Wall -Wno-DECLFILENAME

# Separate output dirs for designs sharing top module name 'aes'
AES_BASIC_DIR = obj_dir
AES_MASK_DIR = obj_dir_mask
AES_HIDING_DIR = obj_dir_hiding
AES_FAULT_DIR = obj_dir_fault
RSA_LADDER_DIR = obj_dir_ladder
RSA_BLIND_DIR = obj_dir_blind
KECCAK_DIR = obj_dir_keccak
NTT_MLKEM_DIR = obj_dir_ntt_mlkem
NTT_MLDSA_DIR = obj_dir_ntt_mldsa

# gem5 simulation
GEM5_BIN ?= ./gem5/build/X86/gem5.opt
GEM5_CFG = configs/fpga_config.py

.PHONY: all aes_basic aes_mask aes_hiding aes_fault rsa rsa_ladder rsa_blind keccak keccak_vectors ntt_mlkem ntt_mldsa example test sim clean

all: aes_basic aes_mask aes_hiding aes_fault rsa rsa_ladder rsa_blind keccak ntt_mlkem ntt_mldsa example

aes_basic:
	$(VERILATOR) $(VFLAGS) --top-module aes --Mdir $(AES_BASIC_DIR) \
		-o Vaes_basic \
		./designs/aes_basic.v ./testbenches/aes_basic.cpp

aes_mask:
	$(VERILATOR) $(VFLAGS) --top-module aes --Mdir $(AES_MASK_DIR) \
		-o Vaes_mask \
		./designs/aes_mask.v ./testbenches/aes_mask.cpp

aes_hiding:
	$(VERILATOR) $(VFLAGS) --top-module aes --Mdir $(AES_HIDING_DIR) \
		-o Vaes_hiding \
		./designs/aes_hiding.v ./testbenches/aes_hiding.cpp

aes_fault:
	$(VERILATOR) $(VFLAGS) --top-module aes --Mdir $(AES_FAULT_DIR) \
		-o Vaes_fault \
		./designs/aes_fault.v ./testbenches/aes_fault.cpp

rsa:
	$(VERILATOR) $(VFLAGS) --top-module rsa_basic \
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
	$(VERILATOR) $(VFLAGS) --top-module hello \
		./designs/example.v ./testbenches/example_tb.cpp

test: all
	@echo "=== AES Basic ==="
	@./$(AES_BASIC_DIR)/Vaes_basic
	@echo ""
	@echo "=== AES Masked ==="
	@./$(AES_MASK_DIR)/Vaes_mask
	@echo ""
	@echo "=== AES Hiding ==="
	@./$(AES_HIDING_DIR)/Vaes_hiding
	@echo ""
	@echo "=== AES Fault Detection ==="
	@./$(AES_FAULT_DIR)/Vaes_fault
	@echo ""
	@echo "=== RSA Basic ==="
	@./obj_dir/Vrsa_basic
	@echo ""
	@echo "=== RSA Ladder ==="
	@./$(RSA_LADDER_DIR)/Vrsa_ladder
	@echo ""
	@echo "=== RSA Blind ==="
	@./$(RSA_BLIND_DIR)/Vrsa_blind
	@echo ""
	@echo "=== Keccak-f[1600] ==="
	@./$(KECCAK_DIR)/Vkeccak
	@echo ""
	@echo "=== NTT butterfly (ML-KEM q=3329) ==="
	@./$(NTT_MLKEM_DIR)/Vntt_bf
	@echo ""
	@echo "=== NTT butterfly (ML-DSA q=8380417) ==="
	@./$(NTT_MLDSA_DIR)/Vntt_bf
	@echo ""
	@echo "=== Example ==="
	@./obj_dir/Vhello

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
	$(GEM5_BIN) $(GEM5_CFG) ./obj_dir/Vrsa_basic
	@echo ""
	@echo "=== gem5: RSA Ladder ==="
	$(GEM5_BIN) $(GEM5_CFG) ./$(RSA_LADDER_DIR)/Vrsa_ladder
	@echo ""
	@echo "=== gem5: RSA Blind ==="
	$(GEM5_BIN) $(GEM5_CFG) ./$(RSA_BLIND_DIR)/Vrsa_blind

clean:
	rm -rf obj_dir obj_dir_mask obj_dir_hiding obj_dir_fault obj_dir_ladder obj_dir_blind $(KECCAK_DIR) $(NTT_MLKEM_DIR) $(NTT_MLDSA_DIR)
