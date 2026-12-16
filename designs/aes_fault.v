// AES-128 with fault detection by duplication and comparison (beads fpga-306).
//
// Two independent lanes (aes_lane) each hold their own state, round-key register,
// key schedule and round counter, and each captures key and plaintext on start. The
// ciphertext is released only if both lanes finish in the same cycle with equal
// results. Otherwise `error` is raised and ciphertext stays 0, so a faulty result
// never reaches the output (the input to differential fault analysis).
//
// Detected: any fault confined to one lane, of any bit weight, in the state, the
// S-box, MixColumns, the key schedule or the control. This replaces byte parity,
// which missed even-weight faults and every fault in the round logic, because its
// predictors recomputed parity from the faulty values.
//
// Lane diversity (beads fpga-49n): lane B runs one cycle behind lane A (both capture the
// inputs on the same start edge; B then waits a cycle). A global clock or voltage glitch
// that corrupts whatever both lanes compute in one clock cycle therefore hits different
// rounds of the two lanes, or only one lane, and their results differ. Without the
// shift, both lanes computed the same wrong ciphertext and it was released.
// Not detected: faults on the shared key/plaintext inputs before capture, and two
// separate, precisely timed faults that hit the same round in both lanes.
//
// Test hooks, read live (not captured on start):
// - fault_inject / fault_key (lane A only): XORed into lane A's state / round key in the
//   cycle that computes round fault_round (1..10, 0 = off).
// - glitch_state / glitch_key (both lanes): XORed into the state / round key of every
//   lane that computes a round in clock cycle glitch_cycle after start (1 = first, 0 =
//   off). A lane that is only holding its registers (lane B's wait cycle) is not
//   affected: this is the timing-violation model of a clock glitch.
//
// Latency: 12 cycles (aes_basic's 11, plus lane B's one-cycle offset).
module aes (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         start,
    input  wire [127:0] key,
    input  wire [127:0] plaintext,
    input  wire [127:0] fault_inject,  // XORed into lane A's state at fault_round
    input  wire [127:0] fault_key,     // XORed into lane A's round key at fault_round
    input  wire [3:0]   fault_round,   // 1..10, 0 = no fault
    input  wire [127:0] glitch_state,  // XORed into BOTH lanes' state in clock cycle glitch_cycle
    input  wire [127:0] glitch_key,    // XORed into BOTH lanes' round key in that cycle
    input  wire [3:0]   glitch_cycle,  // cycles after the start edge (1 = first), 0 = off
    output reg  [127:0] ciphertext,
    output reg          ready,
    output reg          error
);

    // Cycle counter for the global-glitch hook: 1 in the first cycle after start.
    reg  [3:0]   cyc;
    wire         glitch = glitch_cycle != 4'd0 && cyc == glitch_cycle;

    wire [127:0] ct_a, ct_b;
    wire         fin_a, fin_b;
    wire         busy_a, busy_b;

    aes_lane u_lane_a (
        .clk(clk), .rst_n(rst_n), .start(start && ready),
        .key(key), .plaintext(plaintext),
        .fault_state(fault_inject), .fault_key(fault_key), .fault_round(fault_round),
        .glitch(glitch), .glitch_state(glitch_state), .glitch_key(glitch_key),
        .ct(ct_a), .fin(fin_a), .busy(busy_a)
    );

    aes_lane #(.DELAY(1)) u_lane_b (
        .clk(clk), .rst_n(rst_n), .start(start && ready),
        .key(key), .plaintext(plaintext),
        .fault_state(128'b0), .fault_key(128'b0), .fault_round(4'd0),
        .glitch(glitch), .glitch_state(glitch_state), .glitch_key(glitch_key),
        .ct(ct_b), .fin(fin_b), .busy(busy_b)
    );

    // Lane A finishes one cycle before lane B: hold its result for the comparison.
    reg [127:0] ct_a_q;
    reg         a_done;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            ciphertext <= 128'b0;
            ready      <= 1'b1;
            error      <= 1'b0;
            ct_a_q     <= 128'b0;
            a_done     <= 1'b0;
        end else if (start && ready) begin
            ready  <= 1'b0;
            error  <= 1'b0;
            a_done <= 1'b0;
        end else if (!ready) begin
            if (fin_a) begin
                ct_a_q <= ct_a;
                a_done <= 1'b1;
            end
            if (fin_b || (!busy_a && !busy_b && !fin_a)) begin
                // Lane A must have finished exactly one cycle earlier, with the same result.
                if (fin_b && a_done && !fin_a && ct_a_q == ct_b) begin
                    ciphertext <= ct_b;
                    error      <= 1'b0;
                end else begin
                    ciphertext <= 128'b0;
                    error      <= 1'b1;
                end
                ready <= 1'b1;
            end
        end
    end

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n)              cyc <= 4'd0;
        else if (start && ready) cyc <= 4'd1;
        else if (!ready)         cyc <= cyc + 4'd1;
    end

endmodule

// One iterative AES-128 encryption lane with fault-injection hooks.
// fin is high for the single cycle in which ct holds the final result.
(* keep_hierarchy *)
module aes_lane #(
    parameter DELAY = 0     // 1: wait one cycle after start before the first round
) (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         start,
    input  wire [127:0] key,
    input  wire [127:0] plaintext,
    input  wire [127:0] fault_state,
    input  wire [127:0] fault_key,
    input  wire [3:0]   fault_round,
    input  wire         glitch,
    input  wire [127:0] glitch_state,
    input  wire [127:0] glitch_key,
    output wire [127:0] ct,
    output wire         fin,
    output wire         busy
);

    reg [127:0] state;
    reg [127:0] round_key;
    reg [3:0]   round;
    reg         processing;
    reg         waiting;    // DELAY = 1: the cycle between start and the first round

    assign ct   = state;
    assign fin  = processing && round == 4'd11;
    assign busy = processing || waiting;

    // Fault hooks: active only in the cycle that computes round fault_round.
    wire         hit      = processing && fault_round != 4'd0 && round == fault_round;
    wire         ghit     = processing && glitch;
    wire [127:0] state_f  = state ^ (hit ? fault_state : 128'b0) ^ (ghit ? glitch_state : 128'b0);
    wire [127:0] rk_f     = round_key ^ (hit ? fault_key : 128'b0) ^ (ghit ? glitch_key : 128'b0);

    // On-the-fly key schedule from the (possibly faulted) current round key.
    wire [127:0] next_round_key;
    aes_key_step u_key_step (
        .rk_in(processing ? rk_f : key),
        .round(processing ? round + 4'd1 : 4'd1),
        .rk_out(next_round_key)
    );

    wire [127:0] sb_out, sr_out, mc_out, ark_out;
    sub_bytes   u_sub_bytes   (.old_state(state_f), .new_state(sb_out));
    shift_rows  u_shift_rows  (.old_state(sb_out),  .new_state(sr_out));
    mix_columns u_mix_columns (.old_state(sr_out),  .new_state(mc_out));
    add_round_key u_ark (
        .old_state(round == 4'd10 ? sr_out : mc_out),
        .round_key(rk_f),
        .new_state(ark_out)
    );

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state      <= 128'b0;
            round_key  <= 128'b0;
            round      <= 4'd0;
            processing <= 1'b0;
            waiting    <= 1'b0;
        end else if (start && !processing && !waiting) begin
            state      <= plaintext ^ key;
            round_key  <= next_round_key;
            round      <= 4'd1;
            processing <= (DELAY == 0);
            waiting    <= (DELAY != 0);
        end else if (waiting) begin
            waiting    <= 1'b0;
            processing <= 1'b1;
        end else if (processing) begin
            if (round <= 4'd10) begin
                state <= ark_out;
                if (round < 4'd10) round_key <= next_round_key;
                round <= round + 4'd1;
            end else begin
                processing <= 1'b0;
            end
        end
    end

endmodule
