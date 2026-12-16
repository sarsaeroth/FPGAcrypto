// Pointwise multiplication unit for lattice PQC in the NTT domain (beads fpga-6n1.4):
// the coefficient products of ML-KEM (FIPS 203 base multiplication, q = 3329) and
// ML-DSA (FIPS 204, q = 8380417), with the reference code's Montgomery factor.
//
//   KEM = 1 (Q = 3329, W = 12, RB = 16): x, y hold four signed 16-bit coefficients each,
//     two degree-1 pairs. Pair 0 (fields 0, 1) is multiplied modulo X^2 - zeta, pair 1
//     (fields 2, 3) modulo X^2 + zeta, with zeta * 2^16 = pwm_zetas[idx]:
//       c0 = (a0 b0 + zeta a1 b1) 2^-16,   c1 = (a0 b1 + a1 b0) 2^-16      (mod q)
//     which is the reference poly_basemul_montgomery() on coefficients 4 idx .. 4 idx + 3.
//   KEM = 0 (Q = 8380417, W = 23, RB = 32): x, y hold two signed 32-bit coefficients;
//     c_i = a_i b_i 2^-32 mod q, the reference poly_pointwise_montgomery(). idx is unused.
//
// Input coefficients may be negative but must lie in (-Q, Q); outputs are canonical, in
// [0, Q), in fields of the same width (16 or 32 bits, upper bits zero). Every product is
// reduced by unsigned Montgomery reduction (pwm_mont), which ends in one conditional
// subtraction done as a mux, so the latency does not depend on the data.
//
// Pipeline, one operation accepted per cycle:
//   stage 1        operands made canonical (add Q if negative); zeta ROM read (KEM)
//   stage 2        products a_i * b_j
//   stages 3-5     Montgomery reduction (KEM: of a1 b1, and of a0 b1 + a1 b0)
//   KEM only:
//   stage 6        a0 b0 + zeta * red(a1 b1)
//   stages 7-9     Montgomery reduction of that sum
// LATENCY = 9 (KEM) or 5 (ML-DSA) cycles from in_valid to out_valid.
module pwm #(
    parameter integer Q   = 3329,
    parameter integer W   = 12,
    parameter integer RB  = 16,
    parameter integer KEM = 1
) (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        in_valid,
    input  wire [5:0]  idx,
    input  wire [63:0] x,
    input  wire [63:0] y,
    output wire [63:0] r,
    output wire        out_valid
);
    localparam integer LAT = KEM != 0 ? 9 : 5;
    localparam [63:0]  Q64 = {32'd0, Q[31:0]};

    reg [LAT-1:0] valid_sr;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) valid_sr <= {LAT{1'b0}};
        else        valid_sr <= {valid_sr[LAT-2:0], in_valid};
    end
    assign out_valid = valid_sr[LAT-1];

    generate
    if (KEM != 0) begin : g_kem
        // ---- stage 1: canonical operands, root ----
        reg  [W-1:0] a1r [0:3];
        reg  [W-1:0] b1r [0:3];
        wire [W-1:0] zeta1;
        pwm_zetas u_zetas (.clk(clk), .idx(idx), .zeta(zeta1));

        genvar i;
        for (i = 0; i < 4; i = i + 1) begin : g_in
            wire [15:0] xa = x[16*i +: 16];
            wire [15:0] yb = y[16*i +: 16];
            // (-Q, Q) -> [0, Q): adding Q to a negative 16-bit value wraps to the right result
            wire [15:0] xc = xa[15] ? xa + Q64[15:0] : xa;
            wire [15:0] yc = yb[15] ? yb + Q64[15:0] : yb;
            always @(posedge clk) begin
                a1r[i] <= xc[W-1:0];
                b1r[i] <= yc[W-1:0];
            end
            /* verilator lint_off UNUSEDSIGNAL */
            wire [2*(16-W)-1:0] unused_hi = {xc[15:W], yc[15:W]};
            /* verilator lint_on UNUSEDSIGNAL */
        end

        for (i = 0; i < 2; i = i + 1) begin : g_pair
            // Pair 1 uses -zeta
            wire [W-1:0] z_pair = (i == 0 || zeta1 == {W{1'b0}}) ? zeta1 : Q64[W-1:0] - zeta1;

            // ---- stage 2: products ----
            reg [2*W-1:0] p00, p11, p01, p10;
            reg [W-1:0]   z2;
            always @(posedge clk) begin
                p00 <= {{W{1'b0}}, a1r[2*i]}     * {{W{1'b0}}, b1r[2*i]};
                p11 <= {{W{1'b0}}, a1r[2*i + 1]} * {{W{1'b0}}, b1r[2*i + 1]};
                p01 <= {{W{1'b0}}, a1r[2*i]}     * {{W{1'b0}}, b1r[2*i + 1]};
                p10 <= {{W{1'b0}}, a1r[2*i + 1]} * {{W{1'b0}}, b1r[2*i]};
                z2  <= z_pair;
            end

            // ---- stages 3-5: reduce a1 b1 and a0 b1 + a1 b0 (< 2 Q^2 < Q 2^RB) ----
            wire [W-1:0] u11, c1_5;
            pwm_mont #(.Q(Q), .W(W), .RB(RB), .XW(2*W+1)) u_m11 (
                .clk(clk), .xin({1'b0, p11}), .yout(u11));
            pwm_mont #(.Q(Q), .W(W), .RB(RB), .XW(2*W+1)) u_m1 (
                .clk(clk), .xin({1'b0, p01} + {1'b0, p10}), .yout(c1_5));
            reg [2*W-1:0] p00_d [0:2];
            reg [W-1:0]   z_d   [0:2];
            always @(posedge clk) begin
                p00_d[0] <= p00; p00_d[1] <= p00_d[0]; p00_d[2] <= p00_d[1];
                z_d[0]   <= z2;  z_d[1]   <= z_d[0];   z_d[2]   <= z_d[1];
            end

            // ---- stage 6: a0 b0 + zeta red(a1 b1)  (< 2 Q^2 < Q 2^RB) ----
            reg [2*W:0] s6;
            always @(posedge clk)
                s6 <= {1'b0, p00_d[2]} + {1'b0, {W{1'b0}}, u11} * {1'b0, {W{1'b0}}, z_d[2]};

            // ---- stages 7-9 ----
            wire [W-1:0] c0;
            pwm_mont #(.Q(Q), .W(W), .RB(RB), .XW(2*W+1)) u_m0 (
                .clk(clk), .xin(s6), .yout(c0));
            // c1 was ready after stage 5: delay it to stage 9
            reg [W-1:0] c1_d [0:3];
            always @(posedge clk) begin
                c1_d[0] <= c1_5; c1_d[1] <= c1_d[0]; c1_d[2] <= c1_d[1]; c1_d[3] <= c1_d[2];
            end

            assign r[32*i +: 32] = {{(16-W){1'b0}}, c1_d[3], {(16-W){1'b0}}, c0};
        end
    end else begin : g_dsa
        genvar i;
        for (i = 0; i < 2; i = i + 1) begin : g_lane
            wire [31:0] xa = x[32*i +: 32];
            wire [31:0] yb = y[32*i +: 32];
            wire [31:0] xc = xa[31] ? xa + Q64[31:0] : xa;
            wire [31:0] yc = yb[31] ? yb + Q64[31:0] : yb;
            /* verilator lint_off UNUSEDSIGNAL */
            wire [2*(32-W)-1:0] unused_hi = {xc[31:W], yc[31:W]};
            /* verilator lint_on UNUSEDSIGNAL */

            // stage 1
            reg [W-1:0] a1r, b1r;
            always @(posedge clk) begin
                a1r <= xc[W-1:0];
                b1r <= yc[W-1:0];
            end
            // stage 2
            reg [2*W-1:0] p;
            always @(posedge clk) p <= {{W{1'b0}}, a1r} * {{W{1'b0}}, b1r};
            // stages 3-5 (a b < Q^2 < Q 2^RB)
            wire [W-1:0] c;
            pwm_mont #(.Q(Q), .W(W), .RB(RB), .XW(2*W)) u_m (.clk(clk), .xin(p), .yout(c));
            assign r[32*i +: 32] = {{(32-W){1'b0}}, c};
        end
        /* verilator lint_off UNUSEDSIGNAL */
        wire [5:0] unused_idx = idx;
        /* verilator lint_on UNUSEDSIGNAL */
    end
    endgenerate
endmodule

// Unsigned Montgomery reduction, 3-stage pipeline: yout = xin * 2^-RB mod Q, canonical, for
// xin < Q * 2^RB (then t below is < 2Q and one conditional subtraction suffices).
//   stage 1: m = (xin mod 2^RB) * (-Q^-1) mod 2^RB
//   stage 2: t = (xin + m Q) / 2^RB          (exact division)
//   stage 3: yout = t >= Q ? t - Q : t
module pwm_mont #(
    parameter integer Q  = 3329,
    parameter integer W  = 12,
    parameter integer RB = 16,
    parameter integer XW = 25
) (
    input  wire          clk,
    input  wire [XW-1:0] xin,
    output reg  [W-1:0]  yout
);
    localparam [63:0] Q64 = {32'd0, Q[31:0]};

    // -Q^-1 mod 2^64 by Newton iteration (each step doubles the correct low bits)
    function [63:0] neg_qinv(input integer unused);
        reg [63:0] inv;
        integer k;
        begin
            inv = 64'd1;
            for (k = 0; k < 6; k = k + 1) inv = inv * (64'd2 - Q64 * inv);
            neg_qinv = 64'd0 - inv;
            if (unused != 0) neg_qinv = 64'd0;
        end
    endfunction
    localparam [63:0]   QP64 = neg_qinv(0);
    localparam [RB-1:0] QP   = QP64[RB-1:0];

    // stage 1
    reg [XW-1:0] x1;
    reg [RB-1:0] m1;
    /* verilator lint_off UNUSEDSIGNAL */
    wire [2*RB-1:0] mm = {{RB{1'b0}}, xin[RB-1:0]} * {{RB{1'b0}}, QP};
    /* verilator lint_on UNUSEDSIGNAL */
    always @(posedge clk) begin
        x1 <= xin;
        m1 <= mm[RB-1:0];
    end

    // stage 2: xin + m Q < 2 Q 2^RB, so the quotient fits in W + 1 bits
    localparam integer SW = (XW > RB + W ? XW : RB + W) + 1;
    /* verilator lint_off UNUSEDSIGNAL */
    wire [SW-1:0] s = {{(SW-XW){1'b0}}, x1} + {{(SW-RB){1'b0}}, m1} * Q64[SW-1:0];
    /* verilator lint_on UNUSEDSIGNAL */
    reg [W:0] t2;
    always @(posedge clk) t2 <= s[RB +: W + 1];

    // stage 3
    wire [W:0] t_red = (t2 >= Q64[W:0]) ? t2 - Q64[W:0] : t2;
    always @(posedge clk) yout <= t_red[W-1:0];
    /* verilator lint_off UNUSEDSIGNAL */
    wire unused_t_hi = t_red[W];
    /* verilator lint_on UNUSEDSIGNAL */
endmodule
