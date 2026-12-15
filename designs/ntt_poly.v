// Polynomial-level NTT unit (beads fpga-6n1.3): holds one 256-coefficient polynomial in local
// memory and runs a whole forward or inverse NTT on it, one butterfly per cycle through ntt_bf.
// For ML-KEM (Q = 3329) the transform has 7 layers (down to degree-2 pairs, as FIPS 203);
// for ML-DSA (Q = 8380417) 8 layers.
//
//   forward: Cooley-Tukey layers len = 128, 64, ..., (2 or 1); roots from ntt_poly_zetas
//   inverse: Gentleman-Sande layers in the opposite order, WITHOUT the final scaling by
//            1/n (or the reference code's Montgomery factor), which software applies.
// Same results mod Q as the pq-crystals reference ntt()/invntt(); coefficients are
// canonical, in [0, Q), in and out.
//
// Memory: two banks of 128 words. Coefficient i lives in bank parity(i) at address i[7:1].
// The two operands of a butterfly differ in exactly one index bit, so they are always in
// different banks, and each bank needs one read and one write per cycle (simple dual-port
// RAM, one EBR per bank on ECP5). A coefficient pair (2p, 2p+1) also spans both banks, so
// the host port moves one pair per cycle.
//
// Host port (only while busy is low; ignored while busy):
//   wr_en, wr_pair, wr_c0, wr_c1: coefficients 2*wr_pair and 2*wr_pair+1 <= wr_c0, wr_c1
//   rd_pair -> rd_c0, rd_c1 one cycle later
//   start (with inverse): run the transform; done pulses for one cycle at the end.
//
// Each layer issues 128 butterflies on consecutive cycles, then waits for the pipeline
// (1 cycle RAM read, 1 cycle operand register, 4 cycles ntt_bf) to drain before the next
// layer reads its results. The operand register keeps the block RAM's slow clock-to-out
// path out of the butterfly's first stage: it raised f_max on ECP5 from 45 / 37 MHz to
// 70 / 53 MHz (ML-KEM / ML-DSA), the standalone butterfly's own.
// The drain is conservative: a layer's first reads (low indices) never touch the previous
// layer's last writes (high indices), so a shorter drain also passes the testbench. It is
// kept so that correctness does not rest on that ordering; it costs 6 cycles per layer.
module ntt_poly #(
    parameter integer Q = 3329,
    parameter integer W = 12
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
    output reg          done
);
    localparam [2:0] LG_LAST = (Q == 3329) ? 3'd1 : 3'd0;  // smallest layer: len = 2^LG_LAST
    localparam [2:0] DRAIN   = 3'd6;                       // RAM read + operand register + ntt_bf

    localparam [1:0] S_IDLE = 2'd0, S_RUN = 2'd1, S_DRAIN = 2'd2;
    reg [1:0] state;
    reg       inv;        // direction of the transform in progress
    reg [2:0] lg;         // current layer: len = 2^lg
    reg [6:0] t;          // butterfly within the layer
    reg [7:0] kbase;      // ROM index of the layer's first block
    reg [2:0] drain;

    assign busy = (state != S_IDLE);

    // ---- butterfly t of layer lg: block blk pairs coefficient j with j + len ----
    wire [7:0] len  = 8'd1 << lg;
    wire [6:0] blk  = t >> lg;
    wire [7:0] j    = ({1'b0, blk} << (lg + 3'd1)) | ({1'b0, t} & (len - 8'd1));
    // Only j2[7:1] (the address in its bank) is used: the bank is the one j is not in.
    /* verilator lint_off UNUSEDSIGNAL */
    wire [7:0] j2   = j | len;
    /* verilator lint_on UNUSEDSIGNAL */
    wire       pj   = ^j;                 // bank of j; j2 is in the other bank
    wire [7:0] zidx = kbase + {1'b0, blk};
    wire       issue = (state == S_RUN);

    // ---- banks: synchronous read, one write port each ----
    reg [W-1:0] mem0 [0:127];
    reg [W-1:0] mem1 [0:127];
    reg [W-1:0] q0, q1;
    reg         we0, we1;
    reg [6:0]   wa0, wa1, ra0, ra1;
    reg [W-1:0] wd0, wd1;

    // ---- read side: butterfly operands while running, host pair while idle ----
    wire       hp = ^rd_pair;             // bank of coefficient 2*rd_pair
    always @(*) begin
        if (issue) begin
            ra0 = pj ? j2[7:1] : j[7:1];
            ra1 = pj ? j[7:1]  : j2[7:1];
        end else begin
            ra0 = rd_pair;
            ra1 = rd_pair;
        end
    end

    // ---- pipeline bookkeeping: where the butterfly's results go ----
    // s0: RAM and ROM read; s1: operand register; s2..s5: ntt_bf stages. Results write back
    // when ntt_bf's out_valid rises, together with the last copy of these fields.
    reg       v1, v2;
    reg       pj1, pj2, pj3, pj4, pj5, pj6;
    reg [6:0] aj1, aj2, aj3, aj4, aj5, aj6;  // address of j (in bank pj)
    reg [6:0] ak1, ak2, ak3, ak4, ak5, ak6;  // address of j + len (in bank !pj)
    reg [W-1:0] op_a, op_b, op_z;
    reg       hp1;

    wire [W-1:0] zeta;
    ntt_poly_zetas #(.Q(Q), .W(W)) u_zetas (.clk(clk), .inv(inv), .idx(zidx), .zeta(zeta));

    wire [W-1:0] a_out, b_out;
    wire         out_valid;
    ntt_bf #(.Q(Q), .W(W)) u_bf (
        .clk(clk), .rst_n(rst_n), .in_valid(v2), .mode(inv),
        .a(op_a), .b(op_b), .zeta(op_z),
        .a_out(a_out), .b_out(b_out), .out_valid(out_valid)
    );

    assign rd_c0 = hp1 ? q1 : q0;
    assign rd_c1 = hp1 ? q0 : q1;

    // ---- write side: butterfly results, or the host pair while idle ----
    wire wp = ^wr_pair;                   // bank of coefficient 2*wr_pair
    always @(*) begin
        if (out_valid) begin
            we0 = 1'b1;
            we1 = 1'b1;
            wa0 = pj6 ? ak6 : aj6;
            wa1 = pj6 ? aj6 : ak6;
            wd0 = pj6 ? b_out : a_out;
            wd1 = pj6 ? a_out : b_out;
        end else begin
            we0 = wr_en && !busy;
            we1 = wr_en && !busy;
            wa0 = wr_pair;
            wa1 = wr_pair;
            wd0 = wp ? wr_c1 : wr_c0;
            wd1 = wp ? wr_c0 : wr_c1;
        end
    end

    always @(posedge clk) begin
        if (we0) mem0[wa0] <= wd0;
        if (we1) mem1[wa1] <= wd1;
        q0 <= mem0[ra0];
        q1 <= mem1[ra1];
    end

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            v1 <= 1'b0;
            v2 <= 1'b0;
            {pj1, pj2, pj3, pj4, pj5, pj6} <= 6'd0;
            {aj1, aj2, aj3, aj4, aj5, aj6} <= 42'd0;
            {ak1, ak2, ak3, ak4, ak5, ak6} <= 42'd0;
            op_a <= {W{1'b0}};
            op_b <= {W{1'b0}};
            op_z <= {W{1'b0}};
            hp1 <= 1'b0;
        end else begin
            v1  <= issue;
            pj1 <= pj;  aj1 <= j[7:1]; ak1 <= j2[7:1];
            pj2 <= pj1; aj2 <= aj1;    ak2 <= ak1;
            pj3 <= pj2; aj3 <= aj2;    ak3 <= ak2;
            pj4 <= pj3; aj4 <= aj3;    ak4 <= ak3;
            pj5 <= pj4; aj5 <= aj4;    ak5 <= ak4;
            pj6 <= pj5; aj6 <= aj5;    ak6 <= ak5;
            v2   <= v1;
            op_a <= pj1 ? q1 : q0;
            op_b <= pj1 ? q0 : q1;
            op_z <= zeta;
            hp1 <= hp;
        end
    end

    // ---- control ----
    wire last_layer = inv ? (lg == 3'd7) : (lg == LG_LAST);
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state <= S_IDLE;
            inv   <= 1'b0;
            lg    <= 3'd0;
            t     <= 7'd0;
            kbase <= 8'd0;
            drain <= 3'd0;
            done  <= 1'b0;
        end else begin
            done <= 1'b0;
            case (state)
                S_IDLE: if (start) begin
                    inv   <= inverse;
                    lg    <= inverse ? LG_LAST : 3'd7;
                    t     <= 7'd0;
                    kbase <= 8'd0;
                    state <= S_RUN;
                end
                S_RUN: begin
                    t <= t + 7'd1;
                    if (t == 7'd127) begin
                        drain <= 3'd0;
                        state <= S_DRAIN;
                    end
                end
                default: begin  // S_DRAIN
                    drain <= drain + 3'd1;
                    if (drain == DRAIN - 3'd1) begin
                        if (last_layer) begin
                            done  <= 1'b1;
                            state <= S_IDLE;
                        end else begin
                            kbase <= kbase + (8'd128 >> lg);
                            lg    <= inv ? lg + 3'd1 : lg - 3'd1;
                            t     <= 7'd0;
                            state <= S_RUN;
                        end
                    end
                end
            endcase
        end
    end
endmodule
