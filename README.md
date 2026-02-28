# FPGAcrypto
FPGAcrypto is a collection of scripts for testing secure computation of cryptographic algorithms on FPGA accelerators by generating Verilog code which is converted to C++ and compiled to binary format using Verilator, and then benchmarked using gem5. This repository was created as part of a term project for CPRE 5810, Computer Hardware Architecture, at Iowa State University.

## Designs
This subdirectory features a collection of Verilog scripts corresponding to various cryptographic design implementations, as well as a basic example script at `example.v`. These scripts are converted to C++ by Verilator.

- `aes_basic.v` - Standard AES-128, serial architecture, one round per cycle
- `aes_mask.v` - AES-128 with first-order Boolean masking (16 independent byte masks, register-barriered S-box) for DPA/CPA resistance
- `aes_hiding.v` - AES-128 with dual-path "faking" countermeasure (real + fake key datapaths run in parallel) for CPA resistance
- `aes_fault.v` - AES-128 with parity-based concurrent error detection for DFA resistance
- `rsa_basic.v` - 32-bit RSA, binary exponentiation (square-and-multiply)
- `rsa_ladder.v` - RSA with Montgomery ladder for SPA resistance
- `rsa_blind.v` - RSA with message blinding (Extended Euclidean Algorithm) for DPA resistance

## Testbenches
This subdirectory features a collection of testbenches which can be used for contextualizing the Verilog scripts, including an example at `example_tb.cpp`. These scripts are interpreted by Verilator at compile time. All AES variants are verified against the NIST FIPS-197 Appendix B test vector; all RSA variants are verified with n=3233, e=17, msg=65, expected cipher=2790.

## Configs
This subdirectory features a collection of various gem5 configuration scripts that can be used to simulate a workload on an appropriate FPGA mockup and obtain timing side-channel data.

## Running
This configuration assumes that you have Verilator installed somewhere on PATH. This can be done with an appropriate package manager, such as `sudo apt install verilator`, though you can also clone the repository and compile from source yourself. A Makefile is provided for convenience:

```bash
make            # Build all designs
make test       # Build and run all functional tests
make sim        # Run all designs through gem5 (requires gem5)
make clean      # Remove build artifacts
```

Individual designs can be built with `make aes_basic`, `make aes_mask`, `make rsa_ladder`, etc.

For gem5 simulation, you will need to build gem5 first:

```bash
cd gem5
scons build/X86/gem5.opt -j$(nproc)
cd ..
make sim
```

You can also run designs manually with `./obj_dir/Vaes_basic` or through gem5 with `./gem5/build/X86/gem5.opt configs/fpga_config.py ./obj_dir/Vaes_basic`. Use `--cpu-clock` to experiment with different FPGA frequencies (default: 200MHz).
