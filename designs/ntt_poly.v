// Polynomial-level NTT unit (beads fpga-6n1.3, fpga-6n1.5): holds one 256-coefficient
// polynomial in local memory and runs a whole forward or inverse NTT on it, LANES butterflies
// per cycle (1, 2 or 4), each through its own ntt_bf.
// For ML-KEM (Q = 3329) the transform has 7 layers (down to degree-2 pairs, as FIPS 203);
// for ML-DSA (Q = 8380417) 8 layers.
//
//   forward: Cooley-Tukey layers len = 128, 64, ..., (2 or 1); roots from ntt_poly_zetas
//   inverse: Gentleman-Sande layers in the opposite order, WITHOUT the final scaling by
//            1/n (or the reference code's Montgomery factor), which software applies.
// Same results mod Q as the pq-crystals reference ntt()/invntt(); coefficients are
// canonical, in [0, Q), in and out.
//
// Memory: 2 * LANES banks of 256 / (2 * LANES) words, each a simple dual-port RAM (one read,
// one write per cycle). Coefficient i lives in bank bank_of(i) at address addr_of(i):
//   LANES = 1: bank = parity(i)                                      address = i without bit 0
//   LANES = 2: bank = {parity(i[3:0]), parity(i)}                    address = i without bits 0, 4
//   LANES = 4: bank = {parity(i & 8'hcc), parity(i[7:4]), parity(i)} address = i without bits 0, 2, 4
// A butterfly pairs j with j + 2^lg; they differ in bit lg, so parity puts them in different
// banks. The LANES butterflies of one cycle differ from each other in the index bits m1 (and
// m2) chosen per layer (layer_bits) so that all 2 * LANES operands fall in different banks.
// scripts/check_ntt_banks.py checks that for every layer, that the mapping is a bijection,
// and that a coefficient pair (2p, 2p + 1) spans two banks at one address, so the host port
// moves one pair per cycle.
//
// Host port (only while busy is low; ignored while busy):
//   wr_en, wr_pair, wr_c0, wr_c1: coefficients 2*wr_pair and 2*wr_pair+1 <= wr_c0, wr_c1
//   rd_pair -> rd_c0, rd_c1 one cycle later
//   start (with inverse): run the transform; done pulses for one cycle at the end.
//
// Each layer issues 128 / LANES groups of butterflies on consecutive cycles, then waits for
// the pipeline (1 cycle RAM read, 1 cycle operand register, 4 cycles ntt_bf) to drain before
// the next layer reads its results. The operand register keeps the block RAM's slow
// clock-to-out path out of the butterfly's first stage: at LANES = 1 it raised f_max on ECP5
// from 45 / 37 MHz to 70 / 53 MHz (ML-KEM / ML-DSA), the standalone butterfly's own. The
// drain is conservative, kept so that correctness does not rest on the access order across
// layers; it costs 6 cycles per layer.
module ntt_poly #(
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
    output reg          done
);
    localparam integer NB    = 2 * LANES;                    // banks
    localparam integer DEPTH = 256 / NB;                     // words per bank
    localparam integer AW    = (LANES == 1) ? 7 : (LANES == 2) ? 6 : 5;  // address bits
    localparam integer GL    = 128 / LANES - 1;              // last group of a layer
    localparam [6:0]   GLAST = GL[6:0];
    localparam [2:0]   LG_LAST = (Q == 3329) ? 3'd1 : 3'd0;  // smallest layer: len = 2^LG_LAST
    localparam [2:0]   DRAIN = 3'd6;                         // RAM read + operand register + ntt_bf
    localparam integer F     = 20;                           // pipeline bits per lane

    // ---- bank mapping (see header) ----
    function [2:0] bank_of(input [7:0] i);
        case (LANES)
            1:       bank_of = {2'b00, ^i};
            2:       bank_of = {1'b0, ^i[3:0], ^i};
            default: bank_of = {^(i & 8'hcc), ^i[7:4], ^i};
        endcase
    endfunction
    // Bit 0 is always dropped: it is implied by the bank
    /* verilator lint_off UNUSEDSIGNAL */
    function [6:0] addr_of(input [7:0] i);
        case (LANES)
            1:       addr_of = i[7:1];
            2:       addr_of = {1'b0, i[7:5], i[3:1]};
            default: addr_of = {2'b00, i[7:5], i[3], i[1]};
        endcase
    endfunction
    /* verilator lint_on UNUSEDSIGNAL */
    // Insert a zero bit at position p.
    function [7:0] ins0(input [7:0] x, input [2:0] p);
        // 4-bit shift amount: p + 1 reaches 8
        ins0 = ((x >> p) << ({1'b0, p} + 4'd1)) | (x & ((8'd1 << p) - 8'd1));
    endfunction
    // Per layer: the index bits that separate the lanes (m1, m2), and all inserted bit
    // positions in ascending order (p0 < p1 < p2; the ones past LANES' count are ignored).
    function [14:0] layer_bits(input [2:0] l);   // {m1, m2, p0, p1, p2}
        if (LANES == 1)
            layer_bits = {3'd0, 3'd0, l, 3'd0, 3'd0};
        else if (LANES == 2)
            layer_bits = (l < 3'd4) ? {3'd7, 3'd0, l, 3'd7, 3'd0} : {3'd0, 3'd0, 3'd0, l, 3'd0};
        else
            case (l)
                3'd0:    layer_bits = {3'd5, 3'd7, 3'd0, 3'd5, 3'd7};
                3'd1:    layer_bits = {3'd5, 3'd7, 3'd1, 3'd5, 3'd7};
                3'd2:    layer_bits = {3'd1, 3'd6, 3'd1, 3'd2, 3'd6};
                3'd3:    layer_bits = {3'd1, 3'd6, 3'd1, 3'd3, 3'd6};
                3'd4:    layer_bits = {3'd1, 3'd7, 3'd1, 3'd4, 3'd7};
                3'd5:    layer_bits = {3'd1, 3'd7, 3'd1, 3'd5, 3'd7};
                3'd6:    layer_bits = {3'd1, 3'd3, 3'd1, 3'd3, 3'd6};
                default: layer_bits = {3'd1, 3'd3, 3'd1, 3'd3, 3'd7};
            endcase
    endfunction

    localparam [1:0] S_IDLE = 2'd0, S_RUN = 2'd1, S_DRAIN = 2'd2;
    reg [1:0] state;
    reg       inv;        // direction of the transform in progress
    reg [2:0] lg;         // current layer: len = 2^lg
    reg [6:0] g;          // group of LANES butterflies within the layer
    reg [7:0] kbase;      // ROM index of the layer's first block
    reg [2:0] drain;

    assign busy = (state != S_IDLE);
    wire issue = (state == S_RUN);

    // ---- the group's butterflies: base index xb, lanes add bits m1 / m2 ----
    wire [14:0] lb  = layer_bits(lg);
    wire [2:0]  m1  = lb[14:12];
    wire [2:0]  m2  = lb[11:9];
    wire [7:0]  x0  = ins0({1'b0, g}, lb[8:6]);
    wire [7:0]  x1  = (LANES >= 2) ? ins0(x0, lb[5:3]) : x0;
    wire [7:0]  xb  = (LANES == 4) ? ins0(x1, lb[2:0]) : x1;
    wire [7:0]  len = 8'd1 << lg;

    // Per lane: {bank of j, bank of j + len, address of j, address of j + len}, ROM index
    wire [F*LANES-1:0] st0;
    wire [8*LANES-1:0] zidx;
    genvar l;
    generate
        for (l = 0; l < LANES; l = l + 1) begin : g_lane_idx
            wire [7:0] j  = xb | (((l & 1) != 0) ? (8'd1 << m1) : 8'd0)
                               | (((l & 2) != 0) ? (8'd1 << m2) : 8'd0);
            wire [7:0] j2 = j | len;
            assign st0[F*l +: F]  = {bank_of(j), bank_of(j2), addr_of(j), addr_of(j2)};
            assign zidx[8*l +: 8] = kbase + (j >> ({1'b0, lg} + 4'd1));  // block number
        end
    endgenerate

    // ---- host port mapping: a pair shares one address, in two banks ----
    wire [2:0] hrb0 = bank_of({rd_pair, 1'b0});
    wire [2:0] hrb1 = bank_of({rd_pair, 1'b1});
    wire [2:0] hwb0 = bank_of({wr_pair, 1'b0});
    wire [2:0] hwb1 = bank_of({wr_pair, 1'b1});
    wire [6:0] hra  = addr_of({rd_pair, 1'b0});
    wire [6:0] hwa  = addr_of({wr_pair, 1'b0});

    // ---- pipeline bookkeeping ----
    // s0: RAM and ROM read; s1: operand register; s2..s5: ntt_bf. Results write back when
    // ntt_bf's out_valid rises, using the s6 copy of each lane's banks and addresses.
    reg [F*LANES-1:0] st1, st2, st3, st4, st5, st6;
    reg               v1, v2;
    reg [2:0]         hrb0_1, hrb1_1;

    // ---- banks ----
    wire [W*NB-1:0]    q;          // read data of every bank
    // 7-bit address fields, of which each bank uses the low AW bits
    /* verilator lint_off UNUSEDSIGNAL */
    reg  [7*NB-1:0]    ra, wa;
    /* verilator lint_on UNUSEDSIGNAL */
    reg  [W*NB-1:0]    wd;
    reg  [NB-1:0]      we;
    wire [LANES*W-1:0] a_out, b_out;
    wire [LANES-1:0]   out_valid;

    integer b, k;
    always @(*) begin
        for (b = 0; b < NB; b = b + 1) begin
            // host port while idle
            ra[7*b +: 7] = hra;
            wa[7*b +: 7] = hwa;
            wd[W*b +: W] = (hwb0 == b[2:0]) ? wr_c0 : wr_c1;
            we[b]        = wr_en && !busy && (hwb0 == b[2:0] || hwb1 == b[2:0]);
            // butterflies: each bank is read by exactly one operand and written by exactly one
            for (k = 0; k < LANES; k = k + 1) begin
                if (issue && st0[F*k+17 +: 3] == b[2:0]) ra[7*b +: 7] = st0[F*k+7 +: 7];
                if (issue && st0[F*k+14 +: 3] == b[2:0]) ra[7*b +: 7] = st0[F*k +: 7];
                if (out_valid[0] && st6[F*k+17 +: 3] == b[2:0]) begin
                    we[b]        = 1'b1;
                    wa[7*b +: 7] = st6[F*k+7 +: 7];
                    wd[W*b +: W] = a_out[W*k +: W];
                end
                if (out_valid[0] && st6[F*k+14 +: 3] == b[2:0]) begin
                    we[b]        = 1'b1;
                    wa[7*b +: 7] = st6[F*k +: 7];
                    wd[W*b +: W] = b_out[W*k +: W];
                end
            end
        end
    end

    genvar bk;
    generate
        for (bk = 0; bk < NB; bk = bk + 1) begin : g_bank
            reg [W-1:0] mem [0:DEPTH-1];
            reg [W-1:0] rq;
            always @(posedge clk) begin
                if (we[bk]) mem[wa[7*bk +: AW]] <= wd[W*bk +: W];
                rq <= mem[ra[7*bk +: AW]];
            end
            assign q[W*bk +: W] = rq;
        end
    endgenerate

    // ---- lanes: twiddle ROM, operand register, butterfly ----
    generate
        for (l = 0; l < LANES; l = l + 1) begin : g_lane
            wire [W-1:0] zeta;
            reg  [W-1:0] op_a, op_b, op_z;
            ntt_poly_zetas #(.Q(Q), .W(W)) u_zetas (
                .clk(clk), .inv(inv), .idx(zidx[8*l +: 8]), .zeta(zeta));
            always @(posedge clk or negedge rst_n) begin
                if (!rst_n) begin
                    op_a <= {W{1'b0}};
                    op_b <= {W{1'b0}};
                    op_z <= {W{1'b0}};
                end else begin
                    op_a <= q[W*st1[F*l+17 +: 3] +: W];
                    op_b <= q[W*st1[F*l+14 +: 3] +: W];
                    op_z <= zeta;
                end
            end
            ntt_bf #(.Q(Q), .W(W)) u_bf (
                .clk(clk), .rst_n(rst_n), .in_valid(v2), .mode(inv),
                .a(op_a), .b(op_b), .zeta(op_z),
                .a_out(a_out[W*l +: W]), .b_out(b_out[W*l +: W]), .out_valid(out_valid[l])
            );
        end
    endgenerate
    // The lanes run in lockstep, so lane 0's out_valid stands for all of them
    /* verilator lint_off UNUSEDSIGNAL */
    wire unused_valid = ^out_valid;
    /* verilator lint_on UNUSEDSIGNAL */

    assign rd_c0 = q[W*hrb0_1 +: W];
    assign rd_c1 = q[W*hrb1_1 +: W];

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            v1 <= 1'b0;
            v2 <= 1'b0;
            st1 <= {F*LANES{1'b0}};
            st2 <= {F*LANES{1'b0}};
            st3 <= {F*LANES{1'b0}};
            st4 <= {F*LANES{1'b0}};
            st5 <= {F*LANES{1'b0}};
            st6 <= {F*LANES{1'b0}};
            hrb0_1 <= 3'd0;
            hrb1_1 <= 3'd0;
        end else begin
            v1 <= issue;
            v2 <= v1;
            st1 <= st0;
            st2 <= st1;
            st3 <= st2;
            st4 <= st3;
            st5 <= st4;
            st6 <= st5;
            hrb0_1 <= hrb0;
            hrb1_1 <= hrb1;
        end
    end

    // ---- control ----
    wire last_layer = inv ? (lg == 3'd7) : (lg == LG_LAST);
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state <= S_IDLE;
            inv   <= 1'b0;
            lg    <= 3'd0;
            g     <= 7'd0;
            kbase <= 8'd0;
            drain <= 3'd0;
            done  <= 1'b0;
        end else begin
            done <= 1'b0;
            case (state)
                S_IDLE: if (start) begin
                    inv   <= inverse;
                    lg    <= inverse ? LG_LAST : 3'd7;
                    g     <= 7'd0;
                    kbase <= 8'd0;
                    state <= S_RUN;
                end
                S_RUN: begin
                    g <= g + 7'd1;
                    if (g == GLAST) begin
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
                            g     <= 7'd0;
                            state <= S_RUN;
                        end
                    end
                end
            endcase
        end
    end
endmodule
