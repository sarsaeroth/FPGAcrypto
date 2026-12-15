// Timing-only wrapper for `make synth` (see ntt_bf_reg.v): registers the host-port inputs,
// as an ISE functional unit would receive them from the register file.
module ntt_poly_reg #(
    parameter integer Q = 3329,
    parameter integer W = 12,
    parameter integer LANES = 1
) (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         wr_en,
    input  wire [6:0]   wr_pair,
    input  wire [W-1:0] wr_c0,
    input  wire [W-1:0] wr_c1,
    input  wire [6:0]   rd_pair,
    output wire [W-1:0] rd_c0,
    output wire [W-1:0] rd_c1,
    input  wire         start,
    input  wire         inverse,
    output wire         busy,
    output wire         done
);
    reg         wr_en_q, start_q, inverse_q;
    reg [6:0]   wr_pair_q, rd_pair_q;
    reg [W-1:0] wr_c0_q, wr_c1_q;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            wr_en_q <= 1'b0;
            start_q <= 1'b0;
            inverse_q <= 1'b0;
            wr_pair_q <= 7'd0;
            rd_pair_q <= 7'd0;
            wr_c0_q <= {W{1'b0}};
            wr_c1_q <= {W{1'b0}};
        end else begin
            wr_en_q <= wr_en;
            start_q <= start;
            inverse_q <= inverse;
            wr_pair_q <= wr_pair;
            rd_pair_q <= rd_pair;
            wr_c0_q <= wr_c0;
            wr_c1_q <= wr_c1;
        end
    end

    ntt_poly #(.Q(Q), .W(W), .LANES(LANES)) u_core (
        .clk(clk), .rst_n(rst_n), .wr_en(wr_en_q), .wr_pair(wr_pair_q),
        .wr_c0(wr_c0_q), .wr_c1(wr_c1_q), .rd_pair(rd_pair_q), .rd_c0(rd_c0), .rd_c1(rd_c1),
        .start(start_q), .inverse(inverse_q), .busy(busy), .done(done)
    );
endmodule
