// AES-128 with first-order Boolean masking by masked S-box table recomputation
// (Messerges 2000; Herbst, Oswald, Mangard 2006). Beads fpga-shh replaced an earlier
// version whose S-box was indexed with the UNMASKED byte.
//
// Masks: mask[7:0] = m (S-box input mask), mask[15:8] = m' (S-box output mask).
// The caller must supply fresh uniformly random masks for every encryption, with
// m != m'. Correctness holds for any value, including 0, but 0 means no protection.
//
// Datapath invariant: every byte of the data is masked by the same byte, m before
// SubBytes and m' after it.
//   1. PRECOMP (256 cycles): T[x ^ m] = S(x) ^ m' for x = 0..255. The S-box only
//      ever sees the public counter x, and T is only addressed with masked values.
//   2. SubBytes: sub_q <= T[state], so x ^ m becomes S(x) ^ m'.
//   3. ShiftRows and MixColumns keep a uniform byte mask unchanged (MixColumns because
//      2 ^ 3 ^ 1 ^ 1 = 1 in GF(2^8)). AddRoundKey adds the unmasked round key.
//   4. Remask m' -> m with the precomputed byte m ^ m', so the mask is never removed.
//   5. After round 10, ciphertext = state ^ m'.
//
// Register transitions (Hamming-distance leakage). With one mask per encryption, two
// successive values masked by the same m would differ by the unmasked data, so:
//   - `state` is zeroed in the SubBytes cycle and after the final round. It only
//     goes 0 -> (value ^ m) -> 0 -> ..., and each step reveals only a masked value.
//   - The S-box address is forced to 0 outside SubBytes, so `sub_q` alternates
//     between T[0] = S(m) ^ m' and S(x) ^ m'. Their difference S(m) ^ S(x) is uniform for random m.
//   - The initial AddRoundKey happens on start (state <= plaintext ^ key ^ m), so the
//     state register never toggles by exactly the key.
// The testbench (testbenches/aes_mask.cpp) checks that no byte of state, sub_q or the
// S-box address, nor any of their transitions, is the same nonzero value in every
// run for a fixed plaintext and key.
//
// Latency: 256 (table) + 10 x 2 (SubBytes; linear layer) = 276 cycles after start.
//
// Not protected: the key schedule and round keys are unmasked, and glitches in the
// combinational remask/XOR logic are not modelled (a first-order, register-level scheme).
module aes (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         start,
    input  wire [127:0] key,
    input  wire [127:0] plaintext,
    input  wire [15:0]  mask,
    output reg  [127:0] ciphertext,
    output reg          ready
);

    localparam [1:0] S_IDLE = 2'd0, S_PRECOMP = 2'd1, S_SUB = 2'd2, S_LIN = 2'd3;

    reg [1:0]   phase;
    reg [127:0] state /*verilator public_flat_rd*/;  // 0, or data masked by m (by m' after round 10)
    reg [127:0] sub_q /*verilator public_flat_rd*/;  // T[sbox_addr], masked by m'
    reg [127:0] round_key;
    reg [3:0]   round;
    reg [7:0]   cnt;          // table-recomputation counter (public)
    reg [7:0]   m_in, m_out, remask;

    // ---- table recomputation: one entry per cycle ----
    wire [7:0] sbox_cnt;
    aes_sbox u_sbox_pre (.in(cnt), .out(sbox_cnt));

    // ---- masked SubBytes: 16 copies of the masked table T, one per state byte ----
    // Each copy has one write port (all written together in S_PRECOMP) and one
    // registered read port, so it maps to one ECP5 block RAM (DP16KD). A single table
    // with 16 read ports became 2048 flip-flops plus a mux tree (about 31k LUT4) and
    // crashed Yosys's memory_share. The read is issued in S_SUB and sub_q is used in
    // S_LIN, so SubBytes still takes one cycle.
    wire [127:0] sbox_addr /*verilator public_flat_rd*/ = (phase == S_SUB) ? state : 128'b0;
    genvar b;
    generate
        for (b = 0; b < 16; b = b + 1) begin : g_sub
            reg [7:0] tbl [0:255];   // tbl[x ^ m] = S(x) ^ m'
            always @(posedge clk) begin
                if (phase == S_PRECOMP) tbl[cnt ^ m_in] <= sbox_cnt ^ m_out;
                sub_q[8*b +: 8] <= tbl[sbox_addr[8*b +: 8]];
            end
        end
    endgenerate

    // ---- linear layer (mask-transparent for a uniform byte mask) ----
    wire [127:0] sr_out, mc_out, ark_out;
    shift_rows  u_shift_rows  (.old_state(sub_q),  .new_state(sr_out));
    mix_columns u_mix_columns (.old_state(sr_out), .new_state(mc_out));
    add_round_key u_ark (
        .old_state(round == 4'd10 ? sr_out : mc_out),
        .round_key(round_key),
        .new_state(ark_out)
    );

    // ---- on-the-fly key schedule (round key r from r - 1) ----
    wire [127:0] next_round_key;
    aes_key_step u_key_step (
        .rk_in(round_key),
        .round(round + 4'd1),
        .rk_out(next_round_key)
    );

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            phase      <= S_IDLE;
            state      <= 128'b0;
            round_key  <= 128'b0;
            round      <= 4'd0;
            cnt        <= 8'd0;
            m_in       <= 8'd0;
            m_out      <= 8'd0;
            remask     <= 8'd0;
            ciphertext <= 128'b0;
            ready      <= 1'b1;
        end else begin
            case (phase)
                S_IDLE: if (start) begin
                    // Capture all inputs on start; initial AddRoundKey on masked data.
                    state     <= plaintext ^ key ^ {16{mask[7:0]}};
                    round_key <= key;
                    round     <= 4'd0;
                    m_in      <= mask[7:0];
                    m_out     <= mask[15:8];
                    remask    <= mask[7:0] ^ mask[15:8];
                    cnt       <= 8'd0;
                    ready     <= 1'b0;
                    phase     <= S_PRECOMP;
                end
                S_PRECOMP: begin
                    cnt <= cnt + 8'd1;
                    if (cnt == 8'd255) begin
                        round_key <= next_round_key;           // round key 1
                        round     <= 4'd1;
                        phase     <= S_SUB;
                    end
                end
                S_SUB: begin
                    state <= 128'b0;                           // sub_q <= T[state] this edge
                    phase <= S_LIN;
                end
                default: begin                                 // S_LIN
                    if (round == 4'd10) begin
                        ciphertext <= ark_out ^ {16{m_out}};
                        ready      <= 1'b1;
                        phase      <= S_IDLE;                  // state stays 0
                    end else begin
                        state     <= ark_out ^ {16{remask}};   // m' -> m for the next SubBytes
                        round_key <= next_round_key;
                        round     <= round + 4'd1;
                        phase     <= S_SUB;
                    end
                end
            endcase
        end
    end

endmodule
