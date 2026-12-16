// RSA decryption m = c^d mod n with a Montgomery ladder - SPA resistant
// Always performs both multiply and square on every iteration, for all 32 bits of d,
// so the operation sequence and the latency (33 cycles) do not depend on d.
// Exponent bit only controls which register pair is updated via constant-time swap.
// The protected operand is the private exponent d (beads fpga-s5q); protecting the
// public e, as this core originally did, hides nothing.
// n = 0 has no answer: done = 1, error = 1, m = 0, after the same 33 cycles (beads fpga-5c9).
// Toy size: n < 2^32, with behavioral 64-bit `%` (not realistic FPGA hardware).
module rsa_ladder(
    input clk,
    input rst_n,
    input start,
    input [31:0] c,          // ciphertext
    input [31:0] d,          // private exponent
    input [31:0] n,
    output reg [31:0] m,     // plaintext c^d mod n
    output reg done,
    output reg error         // n = 0
);

    reg [63:0] R0, R1;
    reg [63:0] modulus;
    reg [31:0] exponent;
    reg [4:0] bit_idx;

    parameter IDLE = 0, COMPUTE = 1, DONE = 2;
    reg [1:0] state;

    // Find MSB of exponent for starting bit position
    // For 32-bit exponent, we always start from bit 31 (process all bits)
    wire exp_bit;
    assign exp_bit = exponent[bit_idx];

    // Constant-time conditional swap (bitwise MUX, not a branch)
    wire [63:0] swap_R0, swap_R1;
    assign swap_R0 = exp_bit ? R1 : R0;
    assign swap_R1 = exp_bit ? R0 : R1;

    // Always: multiply then square
    wire [63:0] mult_result, sqr_result;
    // modulus = 0 (error) would divide by zero; reduce by 1 instead and discard the result.
    wire [63:0] mod_safe = (modulus == 64'd0) ? 64'd1 : modulus;
    assign mult_result = (swap_R0 * swap_R1) % mod_safe;
    assign sqr_result  = (swap_R0 * swap_R0) % mod_safe;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state <= IDLE;
            R0 <= 64'd1;
            R1 <= 64'd0;
            exponent <= 32'd0;
            modulus <= 64'd0;
            bit_idx <= 5'd0;
            done <= 1'b0;
            error <= 1'b0;
            m <= 32'd0;
        end else begin
            case (state)
                IDLE: begin
                    if (start) begin
                        R0 <= 64'd1;  // reduced mod n by the first ladder step (n = 1 gives 0)
                        R1 <= (n == 32'd0) ? 64'd0 : {32'b0, c} % {32'b0, n};
                        error <= (n == 32'd0);
                        exponent <= d;
                        modulus <= {32'b0, n};
                        bit_idx <= 5'd31;  // Start from MSB
                        state <= COMPUTE;
                        done <= 1'b0;
                    end
                end

                COMPUTE: begin
                    // Montgomery ladder: process from MSB to LSB
                    // After swap: R0_new = sqr(swap_R0), R1_new = mult(swap_R0, swap_R1)
                    // Then swap back based on bit
                    if (exp_bit) begin
                        R0 <= mult_result;
                        R1 <= sqr_result;
                    end else begin
                        R0 <= sqr_result;
                        R1 <= mult_result;
                    end

                    if (bit_idx == 5'd0) begin
                        state <= DONE;
                    end else begin
                        bit_idx <= bit_idx - 1;
                    end
                end

                DONE: begin
                    m <= error ? 32'd0 : R0[31:0];
                    done <= 1'b1;
                    state <= IDLE;
                end

                default: state <= IDLE;
            endcase
        end
    end
endmodule
