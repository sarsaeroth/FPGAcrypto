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

    // Round keys from combinational key expansion
    wire [127:0] round_keys [0:10];
    wire [1407:0] round_keys_flat;
    genvar round_keys_i;
    generate
        for (round_keys_i = 0; round_keys_i <= 10; round_keys_i = round_keys_i + 1) begin : g_unpack_round_keys
            assign round_keys[round_keys_i] = round_keys_flat[128*round_keys_i +: 128];
        end
    endgenerate

    // Combinational chain wires
    wire [127:0] sub_bytes_out;
    wire [127:0] shift_rows_out;
    wire [127:0] mix_columns_out;
    wire [127:0] add_round_key_out;

    // Round key for current round
    reg [127:0] round_key;

    key_expansion u_key_expansion(
        .key(key),
        .round_keys(round_keys_flat)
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
            state <= plaintext ^ round_keys[0];
            round_key <= round_keys[1];
            round <= 4'd1;
            processing <= 1'b1;
            ready <= 1'b0;
        end else if (processing) begin
            if (round <= 4'd10) begin
                state <= add_round_key_out;
                if (round < 4'd10) begin
                    round_key <= round_keys[round + 1];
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
