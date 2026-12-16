// Keccak-f[1600] with fault detection by duplication and comparison (beads fpga-3qk.7).
//
// The countermeasure for the ML-DSA challenge-hash fault attack: a fault in the permutation
// that computes c_tilde = H(mu || w1) makes deterministic signing release
// z' = y + c' s1 next to the correct z = y + c s1, and z - z' = (c - c') s1 gives s1 away.
// Two keccak cores compute every permutation, and the state is released only if they agree;
// otherwise `error` is raised and state_out is 0. Software must check `error` (the ISE
// model: kc.rd of lane 25) and withhold the signature: zeroing the state alone is not
// enough, since a signature built on the zeroed state still leaks (c - c') s1.
//
// Lane diversity, as in aes_fault.v: lane B starts one cycle after lane A, from a copy of
// the input captured on the same edge, so a global glitch in one clock cycle hits different
// rounds of the two lanes. Not detected: faults on state_in before capture, and two
// separate, precisely timed faults that give both lanes the same wrong state.
//
// Interface and timing as keccak.v (start when ready; state_in latched on start), plus
// `error`. Latency: 25 cycles (keccak's 24 plus lane B's offset). About twice the area.
module keccak_dup (
    input  wire          clk,
    input  wire          rst_n,
    input  wire          start,
    input  wire [1599:0] state_in,
    output wire [1599:0] state_out,
    output wire          ready,
    output wire          error
);

    wire [1599:0] out_a, out_b;
    wire          ready_a, ready_b;
    reg  [1599:0] in_b;
    reg           start_b;

    wire go = start && ready;
    wire agree = out_a == out_b;

    keccak u_lane_a (
        .clk(clk),
        .rst_n(rst_n),
        .start(go),
        .state_in(state_in),
        .state_out(out_a),
        .ready(ready_a)
    );

    (* keep_hierarchy *) keccak u_lane_b (
        .clk(clk),
        .rst_n(rst_n),
        .start(start_b),
        .state_in(in_b),
        .state_out(out_b),
        .ready(ready_b)
    );

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            in_b    <= 1600'b0;
            start_b <= 1'b0;
        end else begin
            start_b <= go;
            if (go) in_b <= state_in;
        end
    end

    assign ready = ready_a && ready_b && !start_b;
    assign state_out = agree ? out_a : 1600'b0;
    assign error = ready && !agree;

endmodule
