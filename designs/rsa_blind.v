// RSA with message blinding - DPA resistant
// Randomizes input to modular exponentiation so intermediate values change every execution
//
// Algorithm:
//   1. Compute r_inv = r^{-1} mod n (via Extended Euclidean Algorithm)
//   2. Compute r_inv_e = r_inv^e mod n
//   3. Blind: msg_blind = (msg * r) mod n
//   4. Compute: cipher_blind = msg_blind^e mod n = msg^e * r^e mod n
//   5. Unblind: cipher = (cipher_blind * r_inv_e) mod n = msg^e mod n
//
// r must be invertible mod n. If gcd(r, n) != 1 (including r mod n == 0), step 1 has
// no answer: the core finishes with done = 1, error = 1 and cipher = 0, and the caller
// must retry with a new r (beads fpga-k06). message, e and rand_r are captured on start.
module rsa_blind(
    input clk,
    input rst_n,
    input start,
    input [31:0] message,
    input [31:0] e,
    input [31:0] n,
    input [31:0] rand_r,
    output reg [31:0] cipher,
    output reg done,
    output reg error         // gcd(rand_r, n) != 1: no inverse, cipher is 0
);

    reg [31:0] msg_q, e_q, r_q;   // inputs captured on start

    reg [63:0] result;
    reg [63:0] base;
    reg [63:0] modulus;
    reg [31:0] exponent;

    reg [63:0] r_inv_e;    // (r^{-1})^e mod n

    // Extended Euclidean algorithm registers (unsigned with separate sign tracking)
    reg [63:0] eea_old_r, eea_new_r;
    reg [63:0] eea_old_s, eea_new_s;
    reg eea_old_s_neg, eea_new_s_neg;

    parameter IDLE       = 3'd0;
    parameter COMP_RINV  = 3'd1;  // Compute r^{-1} mod n via EEA
    parameter COMP_RINVE = 3'd2;  // Compute (r^{-1})^e mod n
    parameter BLIND      = 3'd3;  // Set up blinded exponentiation
    parameter COMP_MAIN  = 3'd4;  // Compute msg_blind^e mod n
    parameter UNBLIND    = 3'd5;  // cipher = (result * r_inv_e) mod n
    parameter DONE_ST    = 3'd6;

    reg [2:0] state;

    // Combinational quotient for current EEA step
    wire [63:0] eea_q_comb;
    assign eea_q_comb = (eea_new_r != 0) ? (eea_old_r / eea_new_r) : 64'd0;

    // Combinational: compute old_s - q * new_s with sign tracking
    wire [63:0] product_mag;
    wire product_neg;
    wire [63:0] next_s_val;
    wire next_s_neg;

    assign product_mag = eea_q_comb * eea_new_s;
    assign product_neg = eea_new_s_neg;

    // result = (old_s_val, old_s_neg) - (product_mag, product_neg)
    wire same_sign;
    assign same_sign = (eea_old_s_neg == product_neg);

    assign next_s_val = same_sign ?
        (eea_old_s >= product_mag ? eea_old_s - product_mag : product_mag - eea_old_s) :
        (eea_old_s + product_mag);

    assign next_s_neg = same_sign ?
        (eea_old_s >= product_mag ? eea_old_s_neg : !eea_old_s_neg) :
        eea_old_s_neg;

    // Convert sign-magnitude to proper modular representation
    wire [63:0] r_inv_final;
    assign r_inv_final = eea_old_s_neg ?
        (modulus - (eea_old_s % modulus)) :
        (eea_old_s % modulus);

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state <= IDLE;
            result <= 64'd1;
            base <= 64'd0;
            exponent <= 32'd0;
            modulus <= 64'd0;
            r_inv_e <= 64'd0;
            eea_old_r <= 64'd0;
            eea_new_r <= 64'd0;
            eea_old_s <= 64'd0;
            eea_new_s <= 64'd0;
            eea_old_s_neg <= 1'b0;
            eea_new_s_neg <= 1'b0;
            done <= 1'b0;
            error <= 1'b0;
            cipher <= 32'd0;
            msg_q <= 32'd0;
            e_q <= 32'd0;
            r_q <= 32'd0;
        end else begin
            case (state)
                IDLE: begin
                    if (start) begin
                        modulus <= {32'b0, n};
                        msg_q <= message;
                        e_q <= e;
                        r_q <= rand_r;
                        done <= 1'b0;
                        error <= 1'b0;
                        // Initialize EEA: find inverse of rand_r mod n
                        eea_old_r <= {32'b0, n};
                        eea_new_r <= {32'b0, rand_r} % {32'b0, n};
                        eea_old_s <= 64'd0;
                        eea_old_s_neg <= 1'b0;
                        eea_new_s <= 64'd1;
                        eea_new_s_neg <= 1'b0;
                        state <= COMP_RINV;
                    end
                end

                // Phase 1: Extended Euclidean Algorithm for r^{-1} mod n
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
                        result <= 64'd0;
                        error <= 1'b1;
                        state <= DONE_ST;
                    end else begin
                        // eea_old_s holds the inverse magnitude, eea_old_s_neg the sign
                        // Set up to compute r_inv^e mod n
                        result <= 64'd1;
                        base <= r_inv_final;
                        exponent <= e_q;
                        state <= COMP_RINVE;
                    end
                end

                // Phase 2: Compute (r^{-1})^e mod n
                COMP_RINVE: begin
                    if (exponent > 0) begin
                        if (exponent[0]) begin
                            result <= (result * base) % modulus;
                        end
                        exponent <= exponent >> 1;
                        base <= (base * base) % modulus;
                    end else begin
                        r_inv_e <= result;
                        state <= BLIND;
                    end
                end

                // Phase 3: Blind the message and set up main exponentiation
                BLIND: begin
                    result <= 64'd1;
                    base <= ({32'b0, msg_q} * ({32'b0, r_q} % modulus)) % modulus;
                    exponent <= e_q;
                    state <= COMP_MAIN;
                end

                // Phase 4: Compute msg_blind^e mod n
                COMP_MAIN: begin
                    if (exponent > 0) begin
                        if (exponent[0]) begin
                            result <= (result * base) % modulus;
                        end
                        exponent <= exponent >> 1;
                        base <= (base * base) % modulus;
                    end else begin
                        state <= UNBLIND;
                    end
                end

                // Phase 5: Unblind: cipher = (result * r_inv_e) mod n
                UNBLIND: begin
                    result <= (result * r_inv_e) % modulus;
                    state <= DONE_ST;
                end

                DONE_ST: begin
                    cipher <= result[31:0];
                    done <= 1'b1;
                    state <= IDLE;
                end

                default: state <= IDLE;
            endcase
        end
    end
endmodule
