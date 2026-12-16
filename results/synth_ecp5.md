# ECP5 synthesis results

Device LFE5U-85F (83,640 LUT4), speed grade 6 (slowest), out of context, nextpnr seed 1. f_max varies by a few percent with the seed. The AES and NTT cores are synthesized inside input-register wrappers (designs/synth_wrappers/) so the logic on their input paths is timed, and their FF counts include those registers. Keccak needs no wrapper because its inputs go straight into its state register.

| design | f_max (MHz) | LUT4 | FF | DSP 18x18 | EBR | latency (cycles) | latency (ns) |
|---|---|---|---|---|---|---|---|
| aes_basic | 96.9 | 3960 | 647 | 0 | 0 | 11 | 113.5 |
| aes_fault | 52.4 | 12697 | 1563 | 0 | 0 | 12 | 229.1 |
| aes_hiding | 86.9 | 7921 | 1031 | 0 | 0 | 11 | 126.5 |
| aes_mask | 82.4 | 2981 | 739 | 0 | 16 | 276 | 3348.2 |
| keccak | 119.4 | 8458 | 1607 | 0 | 0 | 24 | 201.0 |
| keccak_dup | 55.5 (est.) | 22268 | 4815 | 0 | 0 | 25 | 450.9 |
| ntt_mldsa | 55.3 | 888 | 380 | 13 | 0 | 4 | 72.3 |
| ntt_mlkem | 69.1 | 368 | 204 | 4 | 0 | 4 | 57.9 |
| ntt_poly2_mldsa | 50.3 | 3852 | 1127 | 26 | 2 | 561 | 11156.0 |
| ntt_poly2_mlkem | 70.8 | 1950 | 709 | 8 | 2 | 491 | 6936.4 |
| ntt_poly4_mldsa | 44.8 | 8481 | 2009 | 52 | 4 | 305 | 6802.4 |
| ntt_poly4_mlkem | 66.0 | 4104 | 1195 | 16 | 4 | 267 | 4047.7 |
| ntt_poly_mldsa | 55.2 | 1550 | 676 | 13 | 3 | 1073 | 19426.7 |
| ntt_poly_mlkem | 70.5 | 833 | 434 | 4 | 3 | 939 | 13314.1 |
| pwm_mldsa | 66.2 | 837 | 536 | 22 | 0 | 5 | 75.5 |
| pwm_mlkem | 91.2 | 790 | 1200 | 22 | 0 | 9 | 98.7 |

The LFE5U-85F has 83,640 LUT4s. Latency is in cycles from `start` to `ready`/`done`, taken from the `CYCLES` lines in `make test` output. "see note" means no `CYCLES` line was found for that design. For rsa_basic and rsa_blind the latency depends on the data by design.

(est.): nextpnr did not finish routing keccak_dup. The f_max is the placer's estimate, which routing usually lowers, and the area is after packing.

## Cost as a custom instruction on a 1000 MHz CPU

What gem5 should charge for one use of each core (beads fpga-9dd). gem5 never times the RTL; it takes these numbers. Two coupling models bracket the cost, and neither counts moving operands between registers and the unit:

- **same clock**: the unit runs at the CPU clock and takes its RTL cycle count. This is the ASIC / hard-macro view; it assumes the logic would close timing at the CPU clock without extra pipeline stages, which these ECP5 results do not show.
- **own clock**: the unit runs at its ECP5 f_max, so its latency in ns is rounded up to whole 1000 MHz CPU cycles. This is an FPGA soft accelerator beside a fast core, ignoring clock-crossing cost.

Moving one operand through a unit's host port (a Keccak lane, an NTT coefficient pair) takes one unit cycle: 1 CPU cycle under same clock, one f_max period rounded up under own clock (`io` in hw_latency.json).

Issue interval is the number of cycles before the unit accepts its next input: 1 for the pipelined NTT butterfly (checked by its testbench), the full latency for the others. For data-dependent cores the worst case is used.

| design | RTL cycles | issue interval | same clock: latency / issue | own clock: latency / issue |
|---|---|---|---|---|
| aes_basic | 11 | 11 | 11 / 11 | 114 / 114 |
| aes_fault | 12 | 12 | 12 / 12 | 230 / 230 |
| aes_hiding | 11 | 11 | 11 / 11 | 127 / 127 |
| aes_mask | 276 | 276 | 276 / 276 | 3349 / 3349 |
| keccak | 24 | 24 | 24 / 24 | 201 / 201 |
| keccak_dup | 25 | 25 | 25 / 25 | 451 / 451 |
| ntt_mldsa | 4 | 1 | 4 / 1 | 73 / 19 |
| ntt_mlkem | 4 | 1 | 4 / 1 | 58 / 15 |
| ntt_poly2_mldsa | 561 | 561 | 561 / 561 | 11157 / 11157 |
| ntt_poly2_mlkem | 491 | 491 | 491 / 491 | 6937 / 6937 |
| ntt_poly4_mldsa | 305 | 305 | 305 / 305 | 6803 / 6803 |
| ntt_poly4_mlkem | 267 | 267 | 267 / 267 | 4048 / 4048 |
| ntt_poly_mldsa | 1073 | 1073 | 1073 / 1073 | 19427 / 19427 |
| ntt_poly_mlkem | 939 | 939 | 939 / 939 | 13315 / 13315 |
| pwm_mldsa | 5 | 1 | 5 / 1 | 76 / 16 |
| pwm_mlkem | 9 | 1 | 9 / 1 | 99 / 11 |

## Countermeasure survival checks

A countermeasure that never reaches an output can be deleted by synthesis. These checks require its registers to be present after place and route.

- aes_fault: 1563 FF, needs >= 908 (aes_basic 647 + 261: lane B state, round key, round counter, busy + fault_key input register): PASS
- aes_hiding: 1031 FF, needs >= 1031 (aes_basic 647 + 384: fake_key input register + fake state and round key): PASS
- keccak_dup: 4815 FF, needs >= 4807 (keccak 1607 + 3200: lane B state + lane B input copy): PASS
