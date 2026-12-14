module aes (
    input wire clk,
    input wire rst_n,
    input wire start,
    input wire [127:0] key,
    input wire [127:0] plaintext,
    output reg [127:0] ciphertext,
    output reg ready
);

    reg [127:0] state;
    reg [3:0] round;
    reg processing;


    // Combinational chain wires
    wire [127:0] sub_bytes_out;
    wire [127:0] shift_rows_out;
    wire [127:0] mix_columns_out;
    wire [127:0] add_round_key_out;

    // Round key for current round
    reg [127:0] round_key;

    // On-the-fly key schedule (beads fpga-q3l): `key` is read only on start; each
    // cycle derives the next round key from the current one in `round_key`.
    wire [127:0] key_step_in    = processing ? round_key : key;
    wire [3:0]   key_step_round = processing ? round + 4'd1 : 4'd1;
    wire [127:0] next_round_key;
    aes_key_step u_key_step (
        .rk_in(key_step_in),
        .round(key_step_round),
        .rk_out(next_round_key)
    );

    sub_bytes u_sub_bytes(
        .old_state(state),
        .new_state(sub_bytes_out)
    );

    shift_rows u_shift_rows(
        .old_state(sub_bytes_out),
        .new_state(shift_rows_out)
    );

    mix_columns u_mix_columns(
        .old_state(shift_rows_out),
        .new_state(mix_columns_out)
    );

    // Bypass MixColumns on round 10
    wire [127:0] mc_or_bypass;
    assign mc_or_bypass = (round == 4'd10) ? shift_rows_out : mix_columns_out;

    add_round_key u_add_round_key(
        .old_state(mc_or_bypass),
        .round_key(round_key),
        .new_state(add_round_key_out)
    );

    // Process AES encryption rounds
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            round <= 4'b0;
            state <= 128'b0;
            ciphertext <= 128'b0;
            ready <= 1'b1;
            processing <= 1'b0;
            round_key <= 128'b0;
        end else if (start && !processing) begin
            state <= plaintext ^ key;
            round_key <= next_round_key;
            round <= 4'd1;
            processing <= 1'b1;
            ready <= 1'b0;
        end else if (processing) begin
            if (round <= 4'd10) begin
                state <= add_round_key_out;
                if (round < 4'd10) begin
                    round_key <= next_round_key;
                end
                round <= round + 1;
            end else begin
                ciphertext <= state;
                ready <= 1'b1;
                processing <= 1'b0;
            end
        end
    end

endmodule
