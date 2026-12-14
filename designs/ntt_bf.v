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
// One modular multiplier is shared by both modes. Its reduction is Barrett with
// one conditional subtraction, done as a mux, so latency does not
// depend on the data. Latency is 1 cycle (registered outputs), with throughput of
// 1 butterfly per cycle.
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

    localparam [W:0] QW = Q[W:0];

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

    wire [W-1:0] diff = mod_sub(a, b);
    wire [W-1:0] mul_in = mode ? diff : b;
    wire [W-1:0] prod;

    mod_mul #(.Q(Q), .W(W)) u_mul (
        .x(mul_in),
        .y(zeta),
        .z(prod)
    );

    wire [W-1:0] a_next = mode ? mod_add(a, b) : mod_add(a, prod);
    wire [W-1:0] b_next = mode ? prod          : mod_sub(a, prod);

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            a_out     <= {W{1'b0}};
            b_out     <= {W{1'b0}};
            out_valid <= 1'b0;
        end else begin
            out_valid <= in_valid;
            if (in_valid) begin
                a_out <= a_next;
                b_out <= b_next;
            end
        end
    end

endmodule

// z = (x * y) mod Q for x, y in [0, Q), using Barrett reduction.
// K = 2W and M = floor(2^K / Q). For ML-KEM (3329, W=12) and ML-DSA (8380417,
// W=23), the quotient estimate floor(p*M / 2^K) undershoots by at most 1, so
// r = p - qhat*Q is in [0, 2Q) and ONE conditional subtraction is enough.
// Run scripts/check_barrett_bound.py Q W before using any other modulus; a
// general Q can need two subtractions.
module mod_mul #(
    parameter integer Q = 3329,
    parameter integer W = 12
) (
    input  wire [W-1:0] x,
    input  wire [W-1:0] y,
    output wire [W-1:0] z
);
    localparam integer K = 2 * W;
    localparam [63:0]  Q64 = {32'd0, Q[31:0]};
    localparam [63:0]  M64 = (64'd1 << K) / Q64;
    localparam [W:0]   M   = M64[W:0];     // fits in W+1 bits because Q > 2^(W-1)
    localparam [K:0]   QK  = Q64[K:0];
    localparam [W:0]   QW  = Q64[W:0];

    wire [K-1:0]   p    = {{W{1'b0}}, x} * {{W{1'b0}}, y};
    // Only the bits above K are used (pm >> K is the quotient estimate)
    /* verilator lint_off UNUSEDSIGNAL */
    wire [K+W:0]   pm   = {{(W+1){1'b0}}, p} * {{K{1'b0}}, M};
    /* verilator lint_on UNUSEDSIGNAL */
    wire [W:0]     qhat = pm[K+W:K];
    wire [K:0]     qq   = {{(K-W){1'b0}}, qhat} * QK;
    // r = p - qhat*Q is in [0, 2Q), which needs only W+1 bits; the upper bits are zero
    /* verilator lint_off UNUSEDSIGNAL */
    wire [K:0]     diff = {1'b0, p} - qq;
    /* verilator lint_on UNUSEDSIGNAL */
    wire [W:0]     r0   = diff[W:0];
    wire [W:0]     r1   = (r0 >= QW) ? r0 - QW : r0;

    assign z = r1[W-1:0];

    // r1 < Q < 2^W, so its top bit is always zero
    /* verilator lint_off UNUSEDSIGNAL */
    wire unused_r1_hi = r1[W];
    /* verilator lint_on UNUSEDSIGNAL */

endmodule
