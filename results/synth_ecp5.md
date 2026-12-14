# ECP5 synthesis results

Device LFE5U-85F (83,640 LUT4), speed grade 6 (slowest), out of context, nextpnr seed 1. f_max varies by a few percent with the seed. The AES and NTT cores are synthesized inside input-register wrappers (designs/synth_wrappers/) so the logic on their input paths is timed, and their FF counts include those registers. Keccak needs no wrapper because its inputs go straight into its state register.

| design | f_max (MHz) | LUT4 | FF | DSP 18x18 | EBR | latency (cycles) | latency (ns) |
|---|---|---|---|---|---|---|---|
| aes_basic | 12.5 | 22760 | 647 | 0 | 0 | 11 | 882.7 |
| aes_fault | 11.8 | 25859 | 796 | 0 | 0 | 11 | 933.5 |
| aes_hiding | 13.1 | 20268 | 647 | 0 | 0 | 11 | 838.1 |
| aes_mask | 12.1 | 24360 | 904 | 0 | 0 | 21 | 1740.5 |
| keccak | 119.4 | 8458 | 1607 | 0 | 0 | 24 | 201.0 |
| ntt_mldsa | 18.0 | 828 | 118 | 13 | 0 | 1 | 55.5 |
| ntt_mlkem | 24.4 | 354 | 63 | 4 | 0 | 1 | 40.9 |

The LFE5U-85F has 83,640 LUT4s. Latency is in cycles from `start` to `ready`/`done`, taken from the `CYCLES` lines in `make test` output. "see note" means the testbench does not report a fixed latency yet (beads fpga-l8n). For rsa_basic and rsa_blind the latency depends on the data by design.
