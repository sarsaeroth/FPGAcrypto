// Timing-only wrapper for `make synth`, not used in simulation. It registers every
// input so that nextpnr times the paths through the core's input logic, which it
// skips for port-to-register paths out of context. That models operands held in
// registers, which is how a real core is fed. See designs/synth_wrappers/ntt_bf_reg.v.

module aes_fault_reg (
    input  wire clk,
    input  wire rst_n,
    input  wire start,
    input  wire [127:0] key,
    input  wire [127:0] plaintext,
    input  wire [127:0] fault_inject,
    input  wire [127:0] fault_key,
    input  wire [3:0] fault_round,
    input  wire [127:0] glitch_state,
    input  wire [127:0] glitch_key,
    input  wire [3:0] glitch_cycle,
    output wire [127:0] ciphertext,
    output wire ready,
    output wire error
);
    reg start_q;
    reg [127:0] key_q;
    reg [127:0] plaintext_q;
    reg [127:0] fault_inject_q;
    reg [127:0] fault_key_q;
    reg [3:0] fault_round_q;
    reg [127:0] glitch_state_q;
    reg [127:0] glitch_key_q;
    reg [3:0] glitch_cycle_q;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            start_q <= 1'b0;
            key_q <= 128'b0;
            plaintext_q <= 128'b0;
            fault_inject_q <= 128'b0;
            fault_key_q <= 128'b0;
            fault_round_q <= 4'b0;
            glitch_state_q <= 128'b0;
            glitch_key_q <= 128'b0;
            glitch_cycle_q <= 4'b0;
        end else begin
            start_q <= start;
            key_q <= key;
            plaintext_q <= plaintext;
            fault_inject_q <= fault_inject;
            fault_key_q <= fault_key;
            fault_round_q <= fault_round;
            glitch_state_q <= glitch_state;
            glitch_key_q <= glitch_key;
            glitch_cycle_q <= glitch_cycle;
        end
    end

    aes u_core (
        .clk(clk),
        .rst_n(rst_n),
        .start(start_q),
        .key(key_q),
        .plaintext(plaintext_q),
        .fault_inject(fault_inject_q),
        .fault_key(fault_key_q),
        .fault_round(fault_round_q),
        .glitch_state(glitch_state_q),
        .glitch_key(glitch_key_q),
        .glitch_cycle(glitch_cycle_q),
        .ciphertext(ciphertext),
        .ready(ready),
        .error(error)
    );
endmodule
