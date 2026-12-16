// Timing-only wrapper for `make synth` (see ntt_bf_reg.v): registers the inputs of
// designs/pwm.v, whose first stage reads its operand ports directly.
module pwm_reg #(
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
    reg        v_q;
    reg [5:0]  idx_q;
    reg [63:0] x_q, y_q;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            v_q <= 1'b0;
            idx_q <= 6'd0;
            x_q <= 64'd0;
            y_q <= 64'd0;
        end else begin
            v_q <= in_valid;
            idx_q <= idx;
            x_q <= x;
            y_q <= y;
        end
    end

    pwm #(.Q(Q), .W(W), .RB(RB), .KEM(KEM)) u_core (
        .clk(clk), .rst_n(rst_n), .in_valid(v_q), .idx(idx_q), .x(x_q), .y(y_q),
        .r(r), .out_valid(out_valid)
    );
endmodule
