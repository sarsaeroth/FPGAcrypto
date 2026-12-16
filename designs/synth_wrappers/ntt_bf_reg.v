// Timing-only wrappers for `make synth`. These are not simulated or used by testbenches.
//
// nextpnr reports f_max only for register-to-register paths. A core whose inputs
// come straight from ports (out of context) has no such path through its logic, so
// these wrappers register the inputs. That models operands arriving from a
// register file or pipeline register, which is how an ISE functional unit is fed.

module ntt_bf_reg #(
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
    output wire [W-1:0] a_out,
    output wire [W-1:0] b_out,
    output wire         out_valid
);
    reg         v_q, mode_q;
    reg [W-1:0] a_q, b_q, zeta_q;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            v_q <= 1'b0;
            mode_q <= 1'b0;
            a_q <= {W{1'b0}};
            b_q <= {W{1'b0}};
            zeta_q <= {W{1'b0}};
        end else begin
            v_q <= in_valid;
            mode_q <= mode;
            a_q <= a;
            b_q <= b;
            zeta_q <= zeta;
        end
    end

    ntt_bf #(.Q(Q), .W(W)) u_core (
        .clk(clk), .rst_n(rst_n), .in_valid(v_q), .mode(mode_q),
        .a(a_q), .b(b_q), .zeta(zeta_q),
        .a_out(a_out), .b_out(b_out), .out_valid(out_valid)
    );
endmodule
