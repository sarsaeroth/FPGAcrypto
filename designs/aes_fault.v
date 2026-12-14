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
// Not detected: identical faults in both lanes (a global clock or voltage glitch
// with the same effect on each copy), and faults on the shared key/plaintext inputs
// before capture. Countering those needs diversity between the lanes (e.g. a
// complemented or time-shifted lane), or recompute-and-compare.
//
// Test hooks (lane A only): in the cycle that computes round `fault_round` (1..10,
// 0 = off), fault_inject is XORed into lane A's state and fault_key into its round
// key. Lane B's hooks are tied to 0. The hooks are read live, not captured on start.
//
// Latency: 11 cycles, the same as aes_basic.
module aes (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         start,
    input  wire [127:0] key,
    input  wire [127:0] plaintext,
    input  wire [127:0] fault_inject,  // XORed into lane A's state at fault_round
    input  wire [127:0] fault_key,     // XORed into lane A's round key at fault_round
    input  wire [3:0]   fault_round,   // 1..10, 0 = no fault
    output reg  [127:0] ciphertext,
    output reg          ready,
    output reg          error
);

    wire [127:0] ct_a, ct_b;
    wire         fin_a, fin_b;
    wire         busy_a, busy_b;

    aes_lane u_lane_a (
        .clk(clk), .rst_n(rst_n), .start(start && ready),
        .key(key), .plaintext(plaintext),
        .fault_state(fault_inject), .fault_key(fault_key), .fault_round(fault_round),
        .ct(ct_a), .fin(fin_a), .busy(busy_a)
    );

    aes_lane u_lane_b (
        .clk(clk), .rst_n(rst_n), .start(start && ready),
        .key(key), .plaintext(plaintext),
        .fault_state(128'b0), .fault_key(128'b0), .fault_round(4'd0),
        .ct(ct_b), .fin(fin_b), .busy(busy_b)
    );

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            ciphertext <= 128'b0;
            ready      <= 1'b1;
            error      <= 1'b0;
        end else if (start && ready) begin
            ready <= 1'b0;
            error <= 1'b0;
        end else if (!ready && (fin_a || fin_b || (!busy_a && !busy_b))) begin
            // Both lanes must finish together with the same result.
            if (fin_a && fin_b && ct_a == ct_b) begin
                ciphertext <= ct_a;
                error      <= 1'b0;
            end else begin
                ciphertext <= 128'b0;
                error      <= 1'b1;
            end
            ready <= 1'b1;
        end
    end

endmodule

// One iterative AES-128 encryption lane with fault-injection hooks.
// fin is high for the single cycle in which ct holds the final result.
(* keep_hierarchy *)
module aes_lane (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         start,
    input  wire [127:0] key,
    input  wire [127:0] plaintext,
    input  wire [127:0] fault_state,
    input  wire [127:0] fault_key,
    input  wire [3:0]   fault_round,
    output wire [127:0] ct,
    output wire         fin,
    output wire         busy
);

    reg [127:0] state;
    reg [127:0] round_key;
    reg [3:0]   round;
    reg         processing;

    assign ct   = state;
    assign fin  = processing && round == 4'd11;
    assign busy = processing;

    // Fault hooks: active only in the cycle that computes round fault_round.
    wire         hit      = processing && fault_round != 4'd0 && round == fault_round;
    wire [127:0] state_f  = hit ? state ^ fault_state : state;
    wire [127:0] rk_f     = hit ? round_key ^ fault_key : round_key;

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
        end else if (start && !processing) begin
            state      <= plaintext ^ key;
            round_key  <= next_round_key;
            round      <= 4'd1;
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
