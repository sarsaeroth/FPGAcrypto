// RSA decryption with base blinding - DPA resistant
// The private-key exponentiation runs on c * r^e, which changes with every fresh
// random r, so its intermediate values do not correlate with the ciphertext.
//
// Algorithm (classic RSA blinding, beads fpga-s5q):
//   1. r_inv = r^{-1} mod n            (extended Euclidean algorithm)
//   2. r_e   = r^e mod n               (public exponent: square-and-multiply is fine)
//   3. c'    = c * r_e mod n           (blind)
//   4. m'    = c'^d mod n = m * r      (private exponent: Montgomery ladder over all
//                                       32 bits of d, so its timing does not depend on d;
//                                       beads fpga-8y5)
//   5. m     = m' * r_inv mod n        (unblind)
// The original design blinded an encryption with the public e and ran both
// exponentiations as square-and-multiply, protecting nothing secret.
//
// r must be invertible mod n. If gcd(r, n) != 1 (including r mod n == 0), step 1 has
// no answer: the core finishes with done = 1, error = 1 and m = 0, and the caller
// must retry with a new r (beads fpga-k06). All inputs are captured on start.
// n = 0 likewise gives done = 1, error = 1, m = 0 (beads fpga-5c9).
// Latency depends on r (EEA steps) and on e's bit length, both non-secret.
// Toy size: n < 2^32, with behavioral 64-bit `%` and `/` (not realistic FPGA hardware).
module rsa_blind(
    input clk,
    input rst_n,
    input start,
    input [31:0] c,          // ciphertext
    input [31:0] d,          // private exponent
    input [31:0] e,          // public exponent, used only to blind (r^e)
    input [31:0] n,
    input [31:0] rand_r,     // blinding factor, fresh per call, gcd(r, n) = 1
    output reg [31:0] m,     // plaintext c^d mod n
    output reg done,
    output reg error         // gcd(rand_r, n) != 1: no inverse, m is 0
);

    reg [31:0] c_q, d_q, e_q, r_q;   // inputs captured on start
    reg [63:0] modulus;
    reg [63:0] result, base;         // square-and-multiply for r^e
    reg [31:0] exponent;
    reg [63:0] R0, R1;               // Montgomery ladder for c'^d
    reg [4:0]  bit_idx;
    reg [63:0] r_inv;

    // Extended Euclidean algorithm registers (unsigned with separate sign tracking)
    reg [63:0] eea_old_r, eea_new_r;
    reg [63:0] eea_old_s, eea_new_s;
    reg eea_old_s_neg, eea_new_s_neg;

    localparam [2:0] IDLE      = 3'd0,
                     COMP_RINV = 3'd1,  // r^{-1} mod n via EEA
                     COMP_RE   = 3'd2,  // r^e mod n
                     BLIND     = 3'd3,  // c' = c * r^e mod n, ladder setup
                     COMP_MAIN = 3'd4,  // c'^d mod n, Montgomery ladder
                     UNBLIND   = 3'd5,  // m = m' * r^{-1} mod n
                     DONE_ST   = 3'd6;

    reg [2:0] state;

    // Combinational quotient for current EEA step
    wire [63:0] eea_q_comb = (eea_new_r != 0) ? (eea_old_r / eea_new_r) : 64'd0;

    // Combinational: compute old_s - q * new_s with sign tracking
    wire [63:0] product_mag = eea_q_comb * eea_new_s;
    wire        product_neg = eea_new_s_neg;
    wire        same_sign   = (eea_old_s_neg == product_neg);
    wire [63:0] next_s_val  = same_sign ?
        (eea_old_s >= product_mag ? eea_old_s - product_mag : product_mag - eea_old_s) :
        (eea_old_s + product_mag);
    wire        next_s_neg  = same_sign ?
        (eea_old_s >= product_mag ? eea_old_s_neg : !eea_old_s_neg) :
        eea_old_s_neg;

    // Convert sign-magnitude to proper modular representation
    wire [63:0] r_inv_final = eea_old_s_neg ?
        (modulus - (eea_old_s % modulus)) % modulus :
        (eea_old_s % modulus);

    // Montgomery ladder step: constant-time swap, always one multiply and one square
    wire        d_bit   = d_q[bit_idx];
    wire [63:0] swap_R0 = d_bit ? R1 : R0;
    wire [63:0] swap_R1 = d_bit ? R0 : R1;
    wire [63:0] mult_result = (swap_R0 * swap_R1) % modulus;
    wire [63:0] sqr_result  = (swap_R0 * swap_R0) % modulus;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state <= IDLE;
            c_q <= 32'd0;
            d_q <= 32'd0;
            e_q <= 32'd0;
            r_q <= 32'd0;
            modulus <= 64'd0;
            result <= 64'd1;
            base <= 64'd0;
            exponent <= 32'd0;
            R0 <= 64'd1;
            R1 <= 64'd0;
            bit_idx <= 5'd0;
            r_inv <= 64'd0;
            eea_old_r <= 64'd0;
            eea_new_r <= 64'd0;
            eea_old_s <= 64'd0;
            eea_new_s <= 64'd0;
            eea_old_s_neg <= 1'b0;
            eea_new_s_neg <= 1'b0;
            done <= 1'b0;
            error <= 1'b0;
            m <= 32'd0;
        end else begin
            case (state)
                IDLE: begin
                    if (start) begin
                        c_q <= c;
                        d_q <= d;
                        e_q <= e;
                        r_q <= rand_r;
                        modulus <= {32'b0, n};
                        done <= 1'b0;
                        error <= 1'b0;
                        // Initialize EEA: find inverse of rand_r mod n
                        eea_old_r <= {32'b0, n};
                        eea_new_r <= (n == 32'd0) ? 64'd0 : {32'b0, rand_r} % {32'b0, n};
                        eea_old_s <= 64'd0;
                        eea_old_s_neg <= 1'b0;
                        eea_new_s <= 64'd1;
                        eea_new_s_neg <= 1'b0;
                        if (n == 32'd0) begin
                            // No answer mod 0 (beads fpga-5c9)
                            R0 <= 64'd0;
                            error <= 1'b1;
                            state <= DONE_ST;
                        end else begin
                            state <= COMP_RINV;
                        end
                    end
                end

                // 1. Extended Euclidean Algorithm for r^{-1} mod n
                COMP_RINV: begin
                    if (eea_new_r != 0) begin
                        eea_old_r <= eea_new_r;
                        eea_new_r <= eea_old_r % eea_new_r;
                        eea_old_s <= eea_new_s;
                        eea_old_s_neg <= eea_new_s_neg;
                        eea_new_s <= next_s_val;
                        eea_new_s_neg <= next_s_neg;
                    end else if (eea_old_r != 64'd1) begin
                        // eea_old_r = gcd(r, n) != 1: r has no inverse mod n.
                        R0 <= 64'd0;
                        error <= 1'b1;
                        state <= DONE_ST;
                    end else begin
                        r_inv <= r_inv_final;
                        result <= 64'd1 % modulus;
                        base <= {32'b0, r_q} % modulus;
                        exponent <= e_q;
                        state <= COMP_RE;
                    end
                end

                // 2. r^e mod n (public exponent)
                COMP_RE: begin
                    if (exponent > 0) begin
                        if (exponent[0]) begin
                            result <= (result * base) % modulus;
                        end
                        exponent <= exponent >> 1;
                        base <= (base * base) % modulus;
                    end else begin
                        state <= BLIND;
                    end
                end

                // 3. Blind: c' = c * r^e mod n; set up the ladder over all 32 bits of d
                BLIND: begin
                    R0 <= 64'd1 % modulus;
                    R1 <= (({32'b0, c_q} % modulus) * result) % modulus;
                    bit_idx <= 5'd31;
                    state <= COMP_MAIN;
                end

                // 4. m' = c'^d mod n, Montgomery ladder (MSB to LSB, 32 steps)
                COMP_MAIN: begin
                    if (d_bit) begin
                        R0 <= mult_result;
                        R1 <= sqr_result;
                    end else begin
                        R0 <= sqr_result;
                        R1 <= mult_result;
                    end
                    if (bit_idx == 5'd0) begin
                        state <= UNBLIND;
                    end else begin
                        bit_idx <= bit_idx - 5'd1;
                    end
                end

                // 5. Unblind: m = m' * r^{-1} mod n
                UNBLIND: begin
                    R0 <= (R0 * r_inv) % modulus;
                    state <= DONE_ST;
                end

                DONE_ST: begin
                    m <= R0[31:0];
                    done <= 1'b1;
                    state <= IDLE;
                end

                default: state <= IDLE;
            endcase
        end
    end
endmodule
