# CLAUDE.md

FPGAcrypto: Verilog implementations of AES-128 and toy 32-bit RSA, each with a
side-channel / fault countermeasure variant. Verilator compiles each design plus a C++
testbench into a native binary; that binary can then be run under gem5 (SE mode) for
timing. CPRE 5810 (Iowa State) term project.

## Layout

- `designs/aes_common.v`: the AES primitives shared by all four AES variants (`aes_sbox`,
  `aes_key_step`, `sub_bytes`, `shift_rows`, `mix_columns`, `add_round_key`). Each
  `designs/aes_<variant>.v` holds only its top module `aes` plus variant-specific modules,
  and must be built together with `aes_common.v` (the Makefile does this).
- Other `designs/*.v`: one self-contained file per design.
- `designs/keccak.v`: Keccak-f[1600] permutation core (24 cycles, constant latency), the first
  post-quantum kernel. PQC work is tracked under beads epic `fpga-6n1`.
- `designs/ntt_bf.v`: NTT butterfly (forward and inverse modes, canonical [0,Q) coefficients, 4-stage
  pipeline: 4-cycle latency, one butterfly per cycle; `kLatency` in the testbench must match), built twice via `-GQ/-GW`: `ntt_mlkem` (q=3329) and `ntt_mldsa` (q=8380417). Its Barrett
  reduction uses ONE conditional subtraction, which is proven sufficient only for these moduli. Run
  `scripts/check_barrett_bound.py Q W` before adding another modulus.
- gem5 ISA plan (decision `fpga-6ph`): custom instructions on RISC-V first, then x86.
- `scripts/`: test-vector generators. Expected values must come from an independent library
  (`hashlib` etc.), never from a model written in this repo. For PQC, the reference is NIST
  ACVP-Server JSON at a pinned commit, sha256-checked by `scripts/fetch_acvp.sh`.
- `testbenches/*.cpp`: one Verilator C++ harness per design. Each prints PASS/FAIL and
  returns 0 on pass, 1 on fail.
- `configs/fpga_config.py`: x86 gem5 SE config used by `make sim` (TimingSimpleCPU, DDR3, `--cpu-clock`,
  default 200MHz). `configs/riscv_se.py`: RISC-V SE system for the PQC software (gem5 stdlib; MinorCPU,
  1 GHz, 32K L1s, 256K L2, DDR3).
- `gem5/`: git submodule, github.com/gem5/gem5 at v26.0.0.0. Fetch it shallow
  (`git submodule update --init --depth 1 gem5`), then build in the gem5 Docker image:
  `docker run --rm --user $(id -u):$(id -g) -e HOME=/tmp -v "$PWD/gem5":/gem5 -w /gem5
  ghcr.io/gem5/ubuntu-24.04_all-dependencies:latest scons build/RISCV/gem5.opt -j10 --ignore-style`
  (about an hour; X86 likewise for `make sim`). The binary links that image's libpython, so run it
  in the same image (`make pqc_gem5` does).
- `third_party/kyber`, `third_party/dilithium`: pq-crystals reference ML-KEM / ML-DSA (submodules).
  `sw/pqc/` is the harness around them (ACVP checks, rdcycle timing, `-finstrument-functions` profiler).
  Do not edit the submodules; the harness replaces only `randombytes()`.
- PQC instruction-set extension (`fpga-q3u`): `sw/pqc/ise.h` (custom-0 encodings: `kc.wr`/`kc.perm`/`kc.rd`
  for a Keccak unit with hidden 25-lane state, `ntt.bf` for one butterfly on canonical packed operands),
  `ise_ntt_kem.c`/`ise_ntt_dsa.c`, `ise_keccak.h`. The build copies the reference `fips202.c`/`ntt.c` into
  `build/pqc/*/gen/` with the replaced functions renamed (sed, checked); it never edits the submodules.
  `<set>_ise_emu` emulates the instructions in C for a native ACVP check (`make pqc`). The gem5 side is
  `patches/gem5-pqc-ise.patch` (`make gem5_patch`, then rebuild gem5): decoder entries, `pqc_ise.hh`, and
  op classes `PqcKeccak`/`PqcNtt`, whose latency `configs/riscv_se.py --ise same|own` sets from
  `results/hw_latency.json`. MinorCPU only: it executes at commit in order, which the hidden Keccak
  state relies on.

## Build and test

```bash
make            # build every design
make test       # build, then run every testbench; exits non-zero at the end if any failed
make tvla       # simulated first-order side-channel leakage test (TVLA) of the AES variants
make <target>   # aes_basic aes_mask aes_hiding aes_fault rsa rsa_ladder rsa_blind keccak ntt_mlkem ntt_mldsa example
make keccak_vectors  # regenerate testbenches/keccak_vectors.h (expected values from Python hashlib)
make aes_vectors     # testbenches/aes_vectors.h (Python cryptography / OpenSSL)
make rsa_vectors     # testbenches/rsa_vectors.h (Python pow())
make pqc             # ML-KEM/ML-DSA reference code (and the emulated ISE build) vs NIST ACVP vectors, native
make pqc_rv64        # same, static RV64GC build (dockcross Docker image) run under qemu-riscv64
make pqc_gem5        # cycle counts and per-function profile on gem5 RISC-V -> results/pqc_baseline_gem5.md
make gem5_patch      # apply patches/gem5-pqc-ise.patch to the gem5 submodule (then rebuild gem5)
make pqc_ise_gem5    # ISE builds: ACVP on gem5 + cycles vs baseline -> results/pqc_ise_gem5.md
make clean
```

- Verilator is not installed natively on this machine. Use Docker:
  `docker run --rm --user $(id -u):$(id -g) -v "$PWD":/work -w /work --entrypoint make verilator/verilator:latest test`
  (without `--user`, the build output is owned by root.)
- Synthesis targets Lattice ECP5 LFE5U-85F, speed grade 6, out of context, using open tools only
  (no Vivado). `make -j7 synth YOSYS=yowasp-yosys NEXTPNR=yowasp-nextpnr-ecp5` (after
  `pip install yowasp-yosys yowasp-nextpnr-ecp5`), then `make synth_report` writes `results/synth_ecp5.md`
  (f_max, area, and latency in cycles and ns, joined to the testbench `CYCLES` lines by design name).
  YoWASP runs in a WASM sandbox that sees only the current directory, so use relative paths only.
  The RSA designs are excluded: their 64-bit `%` did not finish synthesizing in 30 min.
- RTL must parse in Yosys as well as Verilator. In particular, no unpacked-array ports; flatten
  them into packed buses. Cores without input registers get a timing wrapper in
  `designs/synth_wrappers/`, because nextpnr only times register-to-register paths.
- Flags are `-Wall -Wno-DECLFILENAME`, and lint warnings are fatal. Keep new RTL warning-clean.
- Every design builds into its own `--Mdir` (`obj_dir`, `obj_dir_mask`, `obj_dir_rsa`, ...); the AES
  variants all use top module `aes`, so sharing a dir would clobber them. A new design needs a new
  Mdir, a `TESTS` entry (`Title:path`), and a `clean` entry. `obj_dir*/` is already ignored.

## Conventions

- Interface: active-low async reset `rst_n`, a `start` pulse, and `ready` (AES) or `done` (RSA).
  AES state is 128-bit, MSB first: byte 0 of the FIPS state is `[127:120]`, and columns are 32-bit slices.
- Testbench words are little-endian: `tb->key[0]` holds bits `[31:0]`, so FIPS hex strings
  are written word-reversed (see `aes_basic.cpp`).
- Known-answer vectors: AES uses FIPS-197 App. B
  (key `2b7e1516...`, PT `3243f6a8...`, CT `3925841d02dc09fbdc118597196a0b32`).
  RSA uses n=3233, e=17, m=65, giving 2790 (`rsa_basic`, encryption). `rsa_ladder` and `rsa_blind`
  are decryption cores (`c`, `d` -> `m`), because side-channel protection only matters for the
  private exponent; they use `testbenches/rsa_vectors.h` (`make rsa_vectors`, Python `pow()`),
  starting with d=2753, c=2790 -> 65.
- Testbenches print a `CYCLES <design> <n>` line. That is the hardware latency metric (see Gotchas).
  Constant-time designs must check that every random/vector run takes exactly `n` cycles (AES:
  `aes_check_vectors` compares against the FIPS run). Data-dependent designs (`rsa_basic`, and
  `rsa_blind`, which varies with n, e and r but not d) print `CYCLES <design> <min> <max>`.
  A pipelined core also prints `ISSUE <design> <n>` (cycles between accepted inputs), but only
  if its testbench checks that rate; without it the issue interval is the latency.
- Check every RTL change against an independent reference (Python `pow()`, `hashlib`,
  `cryptography`/OpenSSL), not only the single built-in vector. AES testbenches use
  `testbenches/aes_tb_common.h` + `aes_vectors.h` (`make aes_vectors`): 64 OpenSSL vectors,
  with `key`/`plaintext` changed right after `start`. Cores must capture their inputs on `start`.

## Gotchas

- RTL is behavioral and simulation-oriented. `%` and `/` in the RSA designs are not
  realistic FPGA hardware. Say so before
  claiming area, timing or synthesis results.
- Keep hardware timing and system timing separate (`fpga-9dd`). Hardware latency is RTL
  cycles from the testbench divided by f_max from synthesis. gem5 is for the *software*
  workload, with accelerators modelled as custom instructions using those RTL cycle counts.
  The hand-off is `results/hw_latency.json` (from `make synth_report`): per core, RTL cycles, issue
  interval, f_max, and CPU cycles under the same-clock and own-clock models. gem5 models read it.
  `make sim` still runs Verilator binaries under gem5. That measures simulator overhead, not
  the design, so never report it as hardware or side-channel timing.
- `aes_mask` takes `mask[7:0]` = S-box input mask m and `mask[15:8]` = output mask m', and
  rebuilds the masked S-box table (256 cycles) on every `start`. Its testbench checks that the
  S-box address bus (`sbox_addr`) never carries the unmasked byte; keep that probe working.
- A countermeasure whose logic never reaches an output (aes_hiding's fake datapath, aes_fault's
  second lane) is dead code to Yosys. Mark it `(* keep *)`/`keep_hierarchy`, and add its minimum
  FF count to `COUNTERMEASURE_FF` in `scripts/synth_report.py`, which fails `make synth_report` if it was removed.
- Masks (`aes_mask`), fake keys (`aes_hiding`) and `rand_r` (`rsa_blind`) come from the
  testbench. The designs have no RNG. The functional testbenches use fixed constants; `make tvla`
  (`testbenches/tvla_aes.cpp`) draws fresh ones per trace, as a TRNG would.
- ISE code on MinorCPU (in-order): a result used right after its instruction stalls for the unit's
  whole latency, and GCC will store each `asm` result immediately. Issue independent operations
  from one `asm` statement (`ISE_NTT_BF8`) so they go back to back. In `_prof` builds, every helper
  called per element must be in `PROF_FLAGS`' exclude list, which matches by *substring*: name ISE
  helpers `nttise_*`/`ise_kc_*` (`ise_mont` would also hide `pointwise_montgomery`).
- `make tvla` is the side-channel check: fixed-vs-random t-test on per-cycle Hamming distance of
  every internal signal (`--public-flat-rw` builds in `obj_dir_tvla_*`). Each variant has an
  expected result in `TVLA_VARIANTS`; `aes_basic` and fixed-mask `aes_mask` are positive controls
  that must leak. Run it after any change to `aes_mask`. A noiseless, glitch-free, first-order
  model: passing it is necessary, not sufficient.

<!-- BEGIN BEADS INTEGRATION v:1 profile:minimal hash:1105d646 -->
## Beads Issue Tracker

This project uses **bd (beads)** for issue tracking. Run `bd prime` to see full workflow context and commands.

### Quick Reference

```bash
bd ready              # Find available work
bd show <id>          # View issue details
bd update <id> --claim  # Claim work
bd close <id>         # Complete work
```

### Rules

- Use `bd` for ALL task tracking — do NOT use TodoWrite, TaskCreate, or markdown TODO lists
- Run `bd prime` for detailed command reference and session close protocol
- Use `bd remember` for persistent knowledge — do NOT use MEMORY.md files

**Architecture in one line:** issues live in a local Dolt DB; sync uses `refs/dolt/data` on your git remote; `.beads/issues.jsonl` is a passive export. See https://github.com/gastownhall/beads/blob/main/docs/core-concepts/sync-concepts.md for details and anti-patterns.

## Agent Context Profiles

The managed Beads block is task-tracking guidance, not permission to override repository, user, or orchestrator instructions.

- **Conservative (default)**: Use `bd` for task tracking. Do not run git commits, git pushes, or Dolt remote sync unless explicitly asked. At handoff, report changed files, validation, and suggested next commands.
- **Minimal**: Keep tool instruction files as pointers to `bd prime`; use the same conservative git policy unless active instructions say otherwise.
- **Team-maintainer**: Only when the repository explicitly opts in, agents may close beads, run quality gates, commit, and push as part of session close. A current "do not commit" or "do not push" instruction still wins.

## Session Completion

This protocol applies when ending a Beads implementation workflow. It is subordinate to explicit user, repository, and orchestrator instructions.

1. **File issues for remaining work** - Create beads for anything that needs follow-up
2. **Run quality gates** (if code changed) - Tests, linters, builds
3. **Update issue status** - Close finished work, update in-progress items
4. **Handle git/sync by active profile**:
   ```bash
   # Conservative/minimal/default: report status and proposed commands; wait for approval.
   git status

   # Team-maintainer opt-in only, unless current instructions forbid it:
   git pull --rebase
   git push
   git status
   ```
5. **Hand off** - Summarize changes, validation, issue status, and any blocked sync/commit/push step

**Critical rules:**
- Explicit user or orchestrator instructions override this Beads block.
- Do not commit or push without clear authority from the active profile or the current user request.
- If a required sync or push is blocked, stop and report the exact command and error.
<!-- END BEADS INTEGRATION -->
