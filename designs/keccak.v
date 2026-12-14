// Keccak-f[1600] permutation core (FIPS 202), one round per clock cycle.
//
// Shared kernel for ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205):
// SHA3-256/512 and SHAKE128/256 are sponges built on this permutation.
//
// State layout: lane (x, y) is state[64*(x + 5*y) +: 64], little-endian within
// the lane, which matches the byte order FIPS 202 uses for absorbing.
//
// Interface matches the AES cores: active-low async reset, a one-cycle `start`
// when `ready` is high, and `ready` returns high with the result on `state_out`.
// `state_in` is latched on `start`, so it does not need to be held stable.
// Latency is a constant 24 cycles from the `start` edge to `ready`,
// independent of the data (no data-dependent control flow).
module keccak (
    input  wire          clk,
    input  wire          rst_n,
    input  wire          start,
    input  wire [1599:0] state_in,
    output wire [1599:0] state_out,
    output reg           ready
);

    reg [1599:0] st;
    reg [4:0]    round;
    reg          busy;

    wire [1599:0] round_out;
    reg  [63:0]   rc;

    assign state_out = st;

    keccak_round u_round (
        .state_in(st),
        .rc(rc),
        .state_out(round_out)
    );

    // Round constants for iota
    always @(*) begin
        case (round)
            5'd0:  rc = 64'h0000000000000001;
            5'd1:  rc = 64'h0000000000008082;
            5'd2:  rc = 64'h800000000000808A;
            5'd3:  rc = 64'h8000000080008000;
            5'd4:  rc = 64'h000000000000808B;
            5'd5:  rc = 64'h0000000080000001;
            5'd6:  rc = 64'h8000000080008081;
            5'd7:  rc = 64'h8000000000008009;
            5'd8:  rc = 64'h000000000000008A;
            5'd9:  rc = 64'h0000000000000088;
            5'd10: rc = 64'h0000000080008009;
            5'd11: rc = 64'h000000008000000A;
            5'd12: rc = 64'h000000008000808B;
            5'd13: rc = 64'h800000000000008B;
            5'd14: rc = 64'h8000000000008089;
            5'd15: rc = 64'h8000000000008003;
            5'd16: rc = 64'h8000000000008002;
            5'd17: rc = 64'h8000000000000080;
            5'd18: rc = 64'h000000000000800A;
            5'd19: rc = 64'h800000008000000A;
            5'd20: rc = 64'h8000000080008081;
            5'd21: rc = 64'h8000000000008080;
            5'd22: rc = 64'h0000000080000001;
            5'd23: rc = 64'h8000000080008008;
            default: rc = 64'h0;
        endcase
    end

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            st    <= 1600'b0;
            round <= 5'd0;
            busy  <= 1'b0;
            ready <= 1'b1;
        end else if (start && !busy) begin
            st    <= state_in;
            round <= 5'd0;
            busy  <= 1'b1;
            ready <= 1'b0;
        end else if (busy) begin
            st <= round_out;
            if (round == 5'd23) begin
                busy  <= 1'b0;
                ready <= 1'b1;
            end else begin
                round <= round + 5'd1;
            end
        end
    end

endmodule

// One Keccak-f[1600] round: theta, rho, pi, chi, iota. Purely combinational.
module keccak_round (
    input  wire [1599:0] state_in,
    input  wire [63:0]   rc,
    output wire [1599:0] state_out
);
    // Rho rotation offsets, 6 bits per lane, lane index x + 5*y (lane 0 in the LSBs)
    localparam [149:0] RHO = {6'd14, 6'd56, 6'd61, 6'd2,  6'd18,
                              6'd8,  6'd21, 6'd15, 6'd45, 6'd41,
                              6'd39, 6'd25, 6'd43, 6'd10, 6'd3,
                              6'd20, 6'd55, 6'd6,  6'd44, 6'd36,
                              6'd27, 6'd28, 6'd62, 6'd1,  6'd0};

    wire [63:0] a [0:24];   // input lanes
    wire [63:0] c [0:4];    // theta column parities
    wire [63:0] d [0:4];    // theta column effect
    wire [63:0] t [0:24];   // after theta
    wire [63:0] b [0:24];   // after rho + pi
    wire [63:0] o [0:24];   // after chi + iota

    genvar i, x, y;
    generate
        for (i = 0; i < 25; i = i + 1) begin : g_lanes
            assign a[i] = state_in[64*i +: 64];
            assign state_out[64*i +: 64] = o[i];
        end

        // theta
        for (x = 0; x < 5; x = x + 1) begin : g_theta_c
            assign c[x] = a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20];
        end
        for (x = 0; x < 5; x = x + 1) begin : g_theta_d
            assign d[x] = c[(x+4)%5] ^ {c[(x+1)%5][62:0], c[(x+1)%5][63]};
        end
        for (i = 0; i < 25; i = i + 1) begin : g_theta
            assign t[i] = a[i] ^ d[i%5];
        end

        // rho + pi: B[y, 2x+3y] = rot(A[x, y], r[x, y])
        for (x = 0; x < 5; x = x + 1) begin : g_rp_x
            for (y = 0; y < 5; y = y + 1) begin : g_rp_y
                localparam integer SRC = x + 5*y;
                localparam integer DST = y + 5*((2*x + 3*y) % 5);
                localparam integer R   = {26'd0, RHO[6*SRC +: 6]};
                if (R == 0) begin : g_norot
                    assign b[DST] = t[SRC];
                end else begin : g_rot
                    assign b[DST] = {t[SRC][63-R:0], t[SRC][63:64-R]};
                end
            end
        end

        // chi (+ iota on lane 0)
        for (x = 0; x < 5; x = x + 1) begin : g_chi_x
            for (y = 0; y < 5; y = y + 1) begin : g_chi_y
                wire [63:0] chi = b[x+5*y] ^ (~b[(x+1)%5 + 5*y] & b[(x+2)%5 + 5*y]);
                if (x == 0 && y == 0) begin : g_iota
                    assign o[0] = chi ^ rc;
                end else begin : g_noiota
                    assign o[x+5*y] = chi;
                end
            end
        end
    endgenerate

endmodule
