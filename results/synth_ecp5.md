# ECP5 synthesis results

Device LFE5U-85F (83,640 LUT4), speed grade 6 (slowest), out of context, nextpnr seed 1. f_max varies by a few percent with the seed. The AES and NTT cores are synthesized inside input-register wrappers (designs/synth_wrappers/) so the logic on their input paths is timed, and their FF counts include those registers. Keccak needs no wrapper because its inputs go straight into its state register.

| design | f_max (MHz) | LUT4 | FF | DSP 18x18 | EBR | latency (cycles) | latency (ns) |
|---|---|---|---|---|---|---|---|
| aes_basic | 96.9 | 3960 | 647 | 0 | 0 | 11 | 113.5 |
| aes_fault | 52.4 | 12697 | 1563 | 0 | 0 | 12 | 229.1 |
| aes_hiding | 86.9 | 7921 | 1031 | 0 | 0 | 11 | 126.5 |
| aes_mask | 82.4 | 2981 | 739 | 0 | 16 | 276 | 3348.2 |
| keccak | 119.4 | 8458 | 1607 | 0 | 0 | 24 | 201.0 |
| ntt_mldsa | 55.3 | 888 | 380 | 13 | 0 | 4 | 72.3 |
| ntt_mlkem | 69.1 | 368 | 204 | 4 | 0 | 4 | 57.9 |

The LFE5U-85F has 83,640 LUT4s. Latency is in cycles from `start` to `ready`/`done`, taken from the `CYCLES` lines in `make test` output. "see note" means the testbench does not report a fixed latency yet (beads fpga-l8n). For rsa_basic and rsa_blind the latency depends on the data by design.

## Countermeasure survival checks

A countermeasure that never reaches an output can be deleted by synthesis. These checks require its registers to be present after place and route.

- aes_fault: 1563 FF, needs >= 908 (aes_basic 647 + 261: lane B state, round key, round counter, busy + fault_key input register): PASS
- aes_hiding: 1031 FF, needs >= 1031 (aes_basic 647 + 384: fake_key input register + fake state and round key): PASS
