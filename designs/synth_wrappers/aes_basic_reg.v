// Timing-only wrapper for `make synth`, not used in simulation. It registers every
// input so that nextpnr times the paths through the core's input logic, which it
// skips for port-to-register paths out of context. That models operands held in
// registers, which is how a real core is fed. See designs/synth_wrappers/ntt_bf_reg.v.

module aes_basic_reg (
    input  wire clk,
    input  wire rst_n,
    input  wire start,
    input  wire [127:0] key,
    input  wire [127:0] plaintext,
    output wire [127:0] ciphertext,
    output wire ready
);
    reg start_q;
    reg [127:0] key_q;
    reg [127:0] plaintext_q;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            start_q <= 1'b0;
            key_q <= 128'b0;
            plaintext_q <= 128'b0;
        end else begin
            start_q <= start;
            key_q <= key;
            plaintext_q <= plaintext;
        end
    end

    aes u_core (
        .clk(clk),
        .rst_n(rst_n),
        .start(start_q),
        .key(key_q),
        .plaintext(plaintext_q),
        .ciphertext(ciphertext),
        .ready(ready)
    );
endmodule
