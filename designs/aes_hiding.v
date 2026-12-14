// AES-128 with hiding countermeasure
// Based on: Lumbriarres-López et al.
// Two parallel AES datapaths: real key + fake key
module aes (
    input wire clk,
    input wire rst_n,
    input wire start,
    input wire [127:0] key,
    input wire [127:0] plaintext,
    input wire [127:0] fake_key,
    output reg [127:0] ciphertext,
    output reg ready
);

    reg [127:0] real_state;
    reg [3:0] real_round;
    reg processing;

    wire [127:0] real_round_keys [0:10];
    wire [1407:0] real_round_keys_flat;
    genvar real_round_keys_i;
    generate
        for (real_round_keys_i = 0; real_round_keys_i <= 10; real_round_keys_i = real_round_keys_i + 1) begin : g_unpack_real_round_keys
            assign real_round_keys[real_round_keys_i] = real_round_keys_flat[128*real_round_keys_i +: 128];
        end
    endgenerate
    wire [127:0] real_sub_bytes_out;
    wire [127:0] real_shift_rows_out;
    wire [127:0] real_mix_columns_out;
    wire [127:0] real_mc_or_bypass;
    wire [127:0] real_add_round_key_out;
    reg [127:0] real_round_key;

    key_expansion u_real_key_expansion(
        .key(key),
        .round_keys(real_round_keys_flat)
    );

    sub_bytes u_real_sub_bytes(
        .old_state(real_state),
        .new_state(real_sub_bytes_out)
    );

    shift_rows u_real_shift_rows(
        .old_state(real_sub_bytes_out),
        .new_state(real_shift_rows_out)
    );

    mix_columns u_real_mix_columns(
        .old_state(real_shift_rows_out),
        .new_state(real_mix_columns_out)
    );

    assign real_mc_or_bypass = (real_round == 4'd10) ? real_shift_rows_out : real_mix_columns_out;

    add_round_key u_real_add_round_key(
        .old_state(real_mc_or_bypass),
        .round_key(real_round_key),
        .new_state(real_add_round_key_out)
    );

    reg [127:0] fake_state;

    wire [127:0] fake_round_keys [0:10];
    wire [1407:0] fake_round_keys_flat;
    genvar fake_round_keys_i;
    generate
        for (fake_round_keys_i = 0; fake_round_keys_i <= 10; fake_round_keys_i = fake_round_keys_i + 1) begin : g_unpack_fake_round_keys
            assign fake_round_keys[fake_round_keys_i] = fake_round_keys_flat[128*fake_round_keys_i +: 128];
        end
    endgenerate
    wire [127:0] fake_sub_bytes_out;
    wire [127:0] fake_shift_rows_out;
    wire [127:0] fake_mix_columns_out;
    wire [127:0] fake_mc_or_bypass;
    wire [127:0] fake_add_round_key_out;
    reg [127:0] fake_round_key;

    key_expansion u_fake_key_expansion(
        .key(fake_key),
        .round_keys(fake_round_keys_flat)
    );

    sub_bytes u_fake_sub_bytes(
        .old_state(fake_state),
        .new_state(fake_sub_bytes_out)
    );

    shift_rows u_fake_shift_rows(
        .old_state(fake_sub_bytes_out),
        .new_state(fake_shift_rows_out)
    );

    mix_columns u_fake_mix_columns(
        .old_state(fake_shift_rows_out),
        .new_state(fake_mix_columns_out)
    );

    assign fake_mc_or_bypass = (real_round == 4'd10) ? fake_shift_rows_out : fake_mix_columns_out;

    add_round_key u_fake_add_round_key(
        .old_state(fake_mc_or_bypass),
        .round_key(fake_round_key),
        .new_state(fake_add_round_key_out)
    );

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            real_round <= 4'b0;
            real_state <= 128'b0;
            fake_state <= 128'b0;
            ciphertext <= 128'b0;
            ready <= 1'b1;
            processing <= 1'b0;
            real_round_key <= 128'b0;
            fake_round_key <= 128'b0;
        end else if (start && !processing) begin
            // Both paths start with same plaintext, different keys
            real_state <= plaintext ^ real_round_keys[0];
            fake_state <= plaintext ^ fake_round_keys[0];
            real_round_key <= real_round_keys[1];
            fake_round_key <= fake_round_keys[1];
            real_round <= 4'd1;
            processing <= 1'b1;
            ready <= 1'b0;
        end else if (processing) begin
            if (real_round <= 4'd10) begin
                // Both paths execute identical operations each cycle
                real_state <= real_add_round_key_out;
                fake_state <= fake_add_round_key_out;
                if (real_round < 4'd10) begin
                    real_round_key <= real_round_keys[real_round + 1];
                    fake_round_key <= fake_round_keys[real_round + 1];
                end
                real_round <= real_round + 1;
            end else begin
                // Only output the real path's result
                ciphertext <= real_state;
                ready <= 1'b1;
                processing <= 1'b0;
            end
        end
    end

endmodule
