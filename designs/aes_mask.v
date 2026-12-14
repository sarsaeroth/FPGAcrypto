// AES-128 with first-order Boolean masking
module aes (
    input wire clk,
    input wire rst_n,
    input wire start,
    input wire [127:0] key,
    input wire [127:0] plaintext,
    input wire [127:0] mask,
    output reg [127:0] ciphertext,
    output reg ready
);

    reg [127:0] state;
    reg [127:0] mask_state;
    reg [3:0] round;
    reg processing;
    reg sub_phase;

    wire [127:0] round_keys [0:10];
    wire [1407:0] round_keys_flat;
    genvar round_keys_i;
    generate
        for (round_keys_i = 0; round_keys_i <= 10; round_keys_i = round_keys_i + 1) begin : g_unpack_round_keys
            assign round_keys[round_keys_i] = round_keys_flat[128*round_keys_i +: 128];
        end
    endgenerate

    wire [127:0] sub_bytes_out;
    wire [127:0] sub_bytes_mask_out;

    wire [127:0] shift_rows_out;
    wire [127:0] shift_rows_mask_out;
    wire [127:0] mix_columns_out;
    wire [127:0] mix_columns_mask_out;
    wire [127:0] mc_or_bypass;
    wire [127:0] mc_or_bypass_mask;
    wire [127:0] add_round_key_out;

    reg [127:0] round_key;

    key_expansion u_key_expansion(
        .key(key),
        .round_keys(round_keys_flat)
    );

    sub_bytes_masked u_sub_bytes(
        .old_state(state),
        .mask_in(mask_state),
        .new_state(sub_bytes_out),
        .mask_out(sub_bytes_mask_out)
    );

    shift_rows u_shift_rows(
        .old_state(state),
        .new_state(shift_rows_out)
    );
    shift_rows u_shift_rows_mask(
        .old_state(mask_state),
        .new_state(shift_rows_mask_out)
    );

    mix_columns u_mix_columns(
        .old_state(shift_rows_out),
        .new_state(mix_columns_out)
    );
    mix_columns u_mix_columns_mask(
        .old_state(shift_rows_mask_out),
        .new_state(mix_columns_mask_out)
    );

    assign mc_or_bypass = (round == 4'd10) ? shift_rows_out : mix_columns_out;
    assign mc_or_bypass_mask = (round == 4'd10) ? shift_rows_mask_out : mix_columns_mask_out;

    add_round_key u_add_round_key(
        .old_state(mc_or_bypass),
        .round_key(round_key),
        .new_state(add_round_key_out)
    );

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            round <= 4'b0;
            state <= 128'b0;
            mask_state <= 128'b0;
            ciphertext <= 128'b0;
            ready <= 1'b1;
            processing <= 1'b0;
            sub_phase <= 1'b0;
            round_key <= 128'b0;
        end else if (start && !processing) begin
            // Apply mask to plaintext, then initial AddRoundKey
            // state = (plaintext ^ mask) ^ round_keys[0]
            state <= (plaintext ^ mask) ^ round_keys[0];
            mask_state <= mask;
            round_key <= round_keys[1];
            round <= 4'd1;
            processing <= 1'b1;
            ready <= 1'b0;
            sub_phase <= 1'b0;  // Start with SubBytes phase
        end else if (processing) begin
            if (round <= 4'd10) begin
                if (sub_phase == 1'b0) begin
                    state <= sub_bytes_out;
                    mask_state <= sub_bytes_mask_out;
                    sub_phase <= 1'b1;
                end else begin
                    state <= add_round_key_out;
                    mask_state <= mc_or_bypass_mask;
                    if (round < 4'd10) begin
                        round_key <= round_keys[round + 1];
                    end
                    round <= round + 1;
                    sub_phase <= 1'b0;
                end
            end else begin
                // Remove mask from final state
                ciphertext <= state ^ mask_state;
                ready <= 1'b1;
                processing <= 1'b0;
            end
        end
    end

endmodule

// Masked SubBytes with per-byte masks.
// NOTE (beads fpga-shh): the S-box is indexed with old_state ^ mask_in, which is the
// UNMASKED byte, so this gives no first-order protection. Kept as-is until that fix.
module sub_bytes_masked (
    input  wire [127:0] old_state,
    input  wire [127:0] mask_in,
    output wire [127:0] new_state,
    output wire [127:0] mask_out
);
    assign mask_out = mask_in;

    genvar b;
    generate
        for (b = 0; b < 16; b = b + 1) begin : g_sbox
            wire [7:0] sb;
            aes_sbox u_sbox (.in(old_state[8*b +: 8] ^ mask_in[8*b +: 8]), .out(sb));
            assign new_state[8*b +: 8] = sb ^ mask_in[8*b +: 8];
        end
    endgenerate
endmodule
