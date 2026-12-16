// RSA m^e mod n by square-and-multiply (the leaky baseline: latency depends on e).
// n = 0 has no answer: done = 1, error = 1, cipher = 0 (beads fpga-5c9).
// Toy size: n < 2^32, with behavioral 64-bit `%` (not realistic FPGA hardware).
module rsa_basic(
    input clk,
    input rst_n,
    input start,
    input [31:0] message,
    input [31:0] e,
    input [31:0] n,
    output reg [31:0] cipher,
    output reg done,
    output reg error         // n = 0
);

    reg [63:0] result;
    reg [63:0] base;
    reg [63:0] modulus;
    reg [31:0] exponent;

    parameter IDLE = 0, COMPUTE = 1, DONE = 2;
    reg [1:0] state;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state <= IDLE;
            result <= 64'd1;
            base <= 0;
            exponent <= 0;
            modulus <= 0;
            done <= 0;
            error <= 0;
            cipher <= 0;
        end else begin
            case (state)
                IDLE: begin
                    if (start) begin
                        // 1 mod n, so that x^0 mod 1 = 0 (beads fpga-5c9)
                        result <= (n == 32'd1) ? 64'd0 : 64'd1;
                        base <= (n == 32'd0) ? 64'd0 : {32'b0, message} % {32'b0, n};
                        exponent <= e;
                        modulus <= {32'b0, n};
                        error <= (n == 32'd0);
                        state <= (n == 32'd0) ? DONE : COMPUTE;
                        done <= 0;
                    end
                end

                COMPUTE: begin
                    if (exponent > 0) begin
                        if (exponent[0] == 1) begin
                            result <= (result * base) % modulus;
                        end
                        exponent <= exponent >> 1;
                        base <= (base * base) % modulus;
                    end else begin
                        state <= DONE;
                    end
                end

                DONE: begin
                    cipher <= error ? 32'd0 : result[31:0];
                    done <= 1;
                    state <= IDLE;
                end

                default: state <= IDLE;
            endcase
        end
    end
endmodule
