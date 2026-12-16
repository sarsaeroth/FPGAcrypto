// NTT butterfly unit for lattice PQC: ML-KEM (FIPS 203, q = 3329) and
// ML-DSA (FIPS 204, q = 8380417). Select the modulus with parameters Q and W,
// where W is the coefficient width and Q < 2^W.
//
//   mode 0, Cooley-Tukey (forward NTT):   t = zeta*b;  a' = a + t;  b' = a - t
//   mode 1, Gentleman-Sande (inverse NTT): a' = a + b;  b' = (a - b)*zeta
//   (all mod Q)
//
// Inputs must be canonical, in [0, Q), and outputs are canonical too. That
// differs from the pq-crystals reference C, which keeps coefficients in signed
// Montgomery form, so software using this unit has to convert at the boundary.
//
// One Barrett modular multiplier is shared by both modes. Its reduction ends in a
// single conditional subtraction, done as a mux, so latency does not depend on the data.
//
// Pipeline (beads fpga-6n1.2): LATENCY = 4 cycles from in_valid to out_valid, and
// it accepts one butterfly every cycle. Each multiply gets its own stage, because a
// single-cycle version limited f_max to 18-24 MHz on ECP5.
//   stage 1: p    = mul_in * zeta           (mul_in = b, or a - b in GS mode)
//   stage 2: qhat = (p * M) >> K            (Barrett quotient estimate)
//   stage 3: r    = p - qhat * Q            (in [0, 2Q))
//   stage 4: prod = r mod Q; a', b' from a, a + b and prod  -> outputs
// Outputs hold their last value while out_valid is low.
module ntt_bf #(
    parameter integer Q = 3329,
    parameter integer W = 12
) (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         in_valid,
    input  wire         mode,
    input  wire [W-1:0] a,
    input  wire [W-1:0] b,
    input  wire [W-1:0] zeta,
    output reg  [W-1:0] a_out,
    output reg  [W-1:0] b_out,
    output reg          out_valid
);

    localparam integer K   = 2 * W;
    localparam [63:0]  Q64 = {32'd0, Q[31:0]};
    localparam [63:0]  M64 = (64'd1 << K) / Q64;
    localparam [W:0]   M   = M64[W:0];     // fits in W+1 bits because Q > 2^(W-1)
    localparam [K:0]   QK  = Q64[K:0];
    localparam [W:0]   QW  = Q64[W:0];

    // (x + y) mod Q for x, y in [0, Q)
    function [W-1:0] mod_add(input [W-1:0] x, input [W-1:0] y);
        reg [W:0] s;
        begin
            s = {1'b0, x} + {1'b0, y};
            if (s >= QW) s = s - QW;
            mod_add = s[W-1:0];
        end
    endfunction

    // (x - y) mod Q for x, y in [0, Q)
    function [W-1:0] mod_sub(input [W-1:0] x, input [W-1:0] y);
        reg [W:0] s;
        begin
            s = {1'b0, x} + QW - {1'b0, y};
            if (s >= QW) s = s - QW;
            mod_sub = s[W-1:0];
        end
    endfunction

    // ---- stage 1: operand select and product ----
    wire [W-1:0] mul_in = mode ? mod_sub(a, b) : b;

    reg          v1, mode1;
    reg [W-1:0]  a1, sum1;
    reg [K-1:0]  p1;

    // ---- stage 2: Barrett quotient estimate ----
    // Only the bits above K are used (pm >> K is the quotient estimate)
    /* verilator lint_off UNUSEDSIGNAL */
    wire [K+W:0] pm = {{(W+1){1'b0}}, p1} * {{K{1'b0}}, M};
    /* verilator lint_on UNUSEDSIGNAL */

    reg          v2, mode2;
    reg [W-1:0]  a2, sum2;
    reg [K-1:0]  p2;
    reg [W:0]    qhat2;

    // ---- stage 3: remainder in [0, 2Q) ----
    // For ML-KEM and ML-DSA the estimate undershoots by at most 1, so r < 2Q fits in
    // W+1 bits (scripts/check_barrett_bound.py). The upper bits of the difference are zero.
    wire [K:0]   qq   = {{(K-W){1'b0}}, qhat2} * QK;
    /* verilator lint_off UNUSEDSIGNAL */
    wire [K:0]   diff = {1'b0, p2} - qq;
    /* verilator lint_on UNUSEDSIGNAL */

    reg          v3, mode3;
    reg [W-1:0]  a3, sum3;
    reg [W:0]    r3;

    // ---- stage 4: final reduction and butterfly outputs ----
    wire [W:0]   r_red = (r3 >= QW) ? r3 - QW : r3;
    wire [W-1:0] prod  = r_red[W-1:0];
    // r_red < Q < 2^W, so its top bit is always zero
    /* verilator lint_off UNUSEDSIGNAL */
    wire         unused_r_red_hi = r_red[W];
    /* verilator lint_on UNUSEDSIGNAL */

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            v1 <= 1'b0; v2 <= 1'b0; v3 <= 1'b0; out_valid <= 1'b0;
            mode1 <= 1'b0; mode2 <= 1'b0; mode3 <= 1'b0;
            a1 <= {W{1'b0}}; a2 <= {W{1'b0}}; a3 <= {W{1'b0}};
            sum1 <= {W{1'b0}}; sum2 <= {W{1'b0}}; sum3 <= {W{1'b0}};
            p1 <= {K{1'b0}}; p2 <= {K{1'b0}};
            qhat2 <= {(W+1){1'b0}};
            r3 <= {(W+1){1'b0}};
            a_out <= {W{1'b0}};
            b_out <= {W{1'b0}};
        end else begin
            // stage 1
            v1    <= in_valid;
            mode1 <= mode;
            a1    <= a;
            sum1  <= mod_add(a, b);
            p1    <= {{W{1'b0}}, mul_in} * {{W{1'b0}}, zeta};
            // stage 2
            v2    <= v1;
            mode2 <= mode1;
            a2    <= a1;
            sum2  <= sum1;
            p2    <= p1;
            qhat2 <= pm[K+W:K];
            // stage 3
            v3    <= v2;
            mode3 <= mode2;
            a3    <= a2;
            sum3  <= sum2;
            r3    <= diff[W:0];
            // stage 4
            out_valid <= v3;
            if (v3) begin
                a_out <= mode3 ? sum3 : mod_add(a3, prod);
                b_out <= mode3 ? prod : mod_sub(a3, prod);
            end
        end
    end

endmodule
