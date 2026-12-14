// AES-128 with parity-based concurrent error detection (CED)
module aes (
    input wire clk,
    input wire rst_n,
    input wire start,
    input wire [127:0] key,
    input wire [127:0] plaintext,
    input wire [127:0] fault_inject,  // XOR'd into state for fault injection testing
    input wire [3:0] fault_round,     // Which round to inject fault (0 = no fault)
    output reg [127:0] ciphertext,
    output reg ready,
    output reg error
);

    reg [127:0] state;
    reg [15:0] parity;  // 16 parity bits, one per state byte
    reg [3:0] round;
    reg processing;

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
    wire [15:0] sub_bytes_parity;
    wire [127:0] shift_rows_out;
    wire [15:0] shift_rows_parity;
    wire [127:0] mix_columns_out;
    wire [15:0] mix_columns_parity;
    wire [127:0] mc_or_bypass;
    wire [15:0] mc_or_bypass_parity;
    wire [127:0] add_round_key_out;
    wire [15:0] add_round_key_parity;

    reg [127:0] round_key;

    // Fault injection: XOR fault into state at specified round
    wire [127:0] fault_state;
    assign fault_state = (processing && round == fault_round && fault_round != 4'd0) ?
                         (state ^ fault_inject) : state;

    // Compute actual parity of fault_state for checking
    wire [15:0] actual_parity;
    assign actual_parity[15] = ^fault_state[127:120];
    assign actual_parity[14] = ^fault_state[119:112];
    assign actual_parity[13] = ^fault_state[111:104];
    assign actual_parity[12] = ^fault_state[103:96];
    assign actual_parity[11] = ^fault_state[95:88];
    assign actual_parity[10] = ^fault_state[87:80];
    assign actual_parity[9]  = ^fault_state[79:72];
    assign actual_parity[8]  = ^fault_state[71:64];
    assign actual_parity[7]  = ^fault_state[63:56];
    assign actual_parity[6]  = ^fault_state[55:48];
    assign actual_parity[5]  = ^fault_state[47:40];
    assign actual_parity[4]  = ^fault_state[39:32];
    assign actual_parity[3]  = ^fault_state[31:24];
    assign actual_parity[2]  = ^fault_state[23:16];
    assign actual_parity[1]  = ^fault_state[15:8];
    assign actual_parity[0]  = ^fault_state[7:0];

    // Parity mismatch detection (compare tracked parity vs actual)
    wire parity_error;
    assign parity_error = (actual_parity != parity) && processing;

    key_expansion u_key_expansion(
        .key(key),
        .round_keys(round_keys_flat)
    );

    sub_bytes u_sub_bytes(
        .old_state(fault_state),
        .new_state(sub_bytes_out)
    );

    // SubBytes parity prediction: parity of sbox output
    sub_bytes_parity_pred u_sb_parity(
        .old_state(fault_state),
        .parity_out(sub_bytes_parity)
    );

    shift_rows u_shift_rows(
        .old_state(sub_bytes_out),
        .new_state(shift_rows_out)
    );

    // ShiftRows parity: same permutation applied to parity bits
    shift_rows_parity_pred u_sr_parity(
        .old_parity(sub_bytes_parity),
        .new_parity(shift_rows_parity)
    );

    mix_columns u_mix_columns(
        .old_state(shift_rows_out),
        .new_state(mix_columns_out)
    );

    // MixColumns parity prediction
    mix_columns_parity_pred u_mc_parity(
        .old_state(shift_rows_out),
        .parity_out(mix_columns_parity)
    );

    // Bypass MixColumns on round 10
    assign mc_or_bypass = (round == 4'd10) ? shift_rows_out : mix_columns_out;
    assign mc_or_bypass_parity = (round == 4'd10) ? shift_rows_parity : mix_columns_parity;

    add_round_key u_add_round_key(
        .old_state(mc_or_bypass),
        .round_key(round_key),
        .new_state(add_round_key_out)
    );

    // AddRoundKey parity: parity(a ^ k) = parity(a) ^ parity(k)
    wire [15:0] round_key_parity;
    assign round_key_parity[15] = ^round_key[127:120];
    assign round_key_parity[14] = ^round_key[119:112];
    assign round_key_parity[13] = ^round_key[111:104];
    assign round_key_parity[12] = ^round_key[103:96];
    assign round_key_parity[11] = ^round_key[95:88];
    assign round_key_parity[10] = ^round_key[87:80];
    assign round_key_parity[9]  = ^round_key[79:72];
    assign round_key_parity[8]  = ^round_key[71:64];
    assign round_key_parity[7]  = ^round_key[63:56];
    assign round_key_parity[6]  = ^round_key[55:48];
    assign round_key_parity[5]  = ^round_key[47:40];
    assign round_key_parity[4]  = ^round_key[39:32];
    assign round_key_parity[3]  = ^round_key[31:24];
    assign round_key_parity[2]  = ^round_key[23:16];
    assign round_key_parity[1]  = ^round_key[15:8];
    assign round_key_parity[0]  = ^round_key[7:0];

    assign add_round_key_parity = mc_or_bypass_parity ^ round_key_parity;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            round <= 4'b0;
            state <= 128'b0;
            parity <= 16'b0;
            ciphertext <= 128'b0;
            ready <= 1'b1;
            processing <= 1'b0;
            round_key <= 128'b0;
            error <= 1'b0;
        end else if (start && !processing) begin
            state <= plaintext ^ round_keys[0];
            // Compute initial parity
            parity[15] <= ^(plaintext[127:120] ^ round_keys[0][127:120]);
            parity[14] <= ^(plaintext[119:112] ^ round_keys[0][119:112]);
            parity[13] <= ^(plaintext[111:104] ^ round_keys[0][111:104]);
            parity[12] <= ^(plaintext[103:96]  ^ round_keys[0][103:96]);
            parity[11] <= ^(plaintext[95:88]   ^ round_keys[0][95:88]);
            parity[10] <= ^(plaintext[87:80]   ^ round_keys[0][87:80]);
            parity[9]  <= ^(plaintext[79:72]   ^ round_keys[0][79:72]);
            parity[8]  <= ^(plaintext[71:64]   ^ round_keys[0][71:64]);
            parity[7]  <= ^(plaintext[63:56]   ^ round_keys[0][63:56]);
            parity[6]  <= ^(plaintext[55:48]   ^ round_keys[0][55:48]);
            parity[5]  <= ^(plaintext[47:40]   ^ round_keys[0][47:40]);
            parity[4]  <= ^(plaintext[39:32]   ^ round_keys[0][39:32]);
            parity[3]  <= ^(plaintext[31:24]   ^ round_keys[0][31:24]);
            parity[2]  <= ^(plaintext[23:16]   ^ round_keys[0][23:16]);
            parity[1]  <= ^(plaintext[15:8]    ^ round_keys[0][15:8]);
            parity[0]  <= ^(plaintext[7:0]     ^ round_keys[0][7:0]);
            round_key <= round_keys[1];
            round <= 4'd1;
            processing <= 1'b1;
            ready <= 1'b0;
            error <= 1'b0;
        end else if (processing) begin
            if (parity_error) begin
                // Fault detected: suppress output
                error <= 1'b1;
                ciphertext <= 128'b0;
                ready <= 1'b1;
                processing <= 1'b0;
            end else if (round <= 4'd10) begin
                state <= add_round_key_out;
                parity <= add_round_key_parity;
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

// SubBytes parity prediction: parity of sbox[byte] for each state byte.
// parity_out[k] covers byte k (bits [8k+7:8k]), so parity bit 15 is the MSB byte.
module sub_bytes_parity_pred (
    input  wire [127:0] old_state,
    output wire [15:0]  parity_out
);
    genvar b;
    generate
        for (b = 0; b < 16; b = b + 1) begin : g_sbox
            wire [7:0] sb;
            aes_sbox u_sbox (.in(old_state[8*b +: 8]), .out(sb));
            assign parity_out[b] = ^sb;
        end
    endgenerate
endmodule

// ShiftRows parity prediction: same permutation as shift_rows on data
module shift_rows_parity_pred (
    input wire [15:0] old_parity,
    output wire [15:0] new_parity
);
    // Row 0 (bits 15,11,7,3): no shift
    assign new_parity[15] = old_parity[15];
    assign new_parity[11] = old_parity[11];
    assign new_parity[7]  = old_parity[7];
    assign new_parity[3]  = old_parity[3];

    // Row 1 (bits 14,10,6,2): shift left by 1
    assign new_parity[14] = old_parity[10];
    assign new_parity[10] = old_parity[6];
    assign new_parity[6]  = old_parity[2];
    assign new_parity[2]  = old_parity[14];

    // Row 2 (bits 13,9,5,1): shift left by 2
    assign new_parity[13] = old_parity[5];
    assign new_parity[9]  = old_parity[1];
    assign new_parity[5]  = old_parity[13];
    assign new_parity[1]  = old_parity[9];

    // Row 3 (bits 12,8,4,0): shift left by 3
    assign new_parity[12] = old_parity[0];
    assign new_parity[8]  = old_parity[12];
    assign new_parity[4]  = old_parity[8];
    assign new_parity[0]  = old_parity[4];
endmodule

// MixColumns parity prediction
module mix_columns_parity_pred (
    input wire [127:0] old_state,
    output wire [15:0] parity_out
);
    function [7:0] gmul2(input [7:0] data_byte);
    begin
        if (data_byte[7])
            gmul2 = (data_byte << 1) ^ 8'h1b;
        else
            gmul2 = data_byte << 1;
    end
    endfunction

    function [7:0] gmul3(input [7:0] data_byte);
    begin
        gmul3 = gmul2(data_byte) ^ data_byte;
    end
    endfunction

    // Column 0: bytes [127:120], [119:112], [111:104], [103:96]
    assign parity_out[15] = ^(gmul2(old_state[127:120]) ^ gmul3(old_state[119:112]) ^ old_state[111:104] ^ old_state[103:96]);
    assign parity_out[14] = ^(old_state[127:120] ^ gmul2(old_state[119:112]) ^ gmul3(old_state[111:104]) ^ old_state[103:96]);
    assign parity_out[13] = ^(old_state[127:120] ^ old_state[119:112] ^ gmul2(old_state[111:104]) ^ gmul3(old_state[103:96]));
    assign parity_out[12] = ^(gmul3(old_state[127:120]) ^ old_state[119:112] ^ old_state[111:104] ^ gmul2(old_state[103:96]));

    // Column 1: bytes [95:88], [87:80], [79:72], [71:64]
    assign parity_out[11] = ^(gmul2(old_state[95:88]) ^ gmul3(old_state[87:80]) ^ old_state[79:72] ^ old_state[71:64]);
    assign parity_out[10] = ^(old_state[95:88] ^ gmul2(old_state[87:80]) ^ gmul3(old_state[79:72]) ^ old_state[71:64]);
    assign parity_out[9]  = ^(old_state[95:88] ^ old_state[87:80] ^ gmul2(old_state[79:72]) ^ gmul3(old_state[71:64]));
    assign parity_out[8]  = ^(gmul3(old_state[95:88]) ^ old_state[87:80] ^ old_state[79:72] ^ gmul2(old_state[71:64]));

    // Column 2: bytes [63:56], [55:48], [47:40], [39:32]
    assign parity_out[7]  = ^(gmul2(old_state[63:56]) ^ gmul3(old_state[55:48]) ^ old_state[47:40] ^ old_state[39:32]);
    assign parity_out[6]  = ^(old_state[63:56] ^ gmul2(old_state[55:48]) ^ gmul3(old_state[47:40]) ^ old_state[39:32]);
    assign parity_out[5]  = ^(old_state[63:56] ^ old_state[55:48] ^ gmul2(old_state[47:40]) ^ gmul3(old_state[39:32]));
    assign parity_out[4]  = ^(gmul3(old_state[63:56]) ^ old_state[55:48] ^ old_state[47:40] ^ gmul2(old_state[39:32]));

    // Column 3: bytes [31:24], [23:16], [15:8], [7:0]
    assign parity_out[3]  = ^(gmul2(old_state[31:24]) ^ gmul3(old_state[23:16]) ^ old_state[15:8] ^ old_state[7:0]);
    assign parity_out[2]  = ^(old_state[31:24] ^ gmul2(old_state[23:16]) ^ gmul3(old_state[15:8]) ^ old_state[7:0]);
    assign parity_out[1]  = ^(old_state[31:24] ^ old_state[23:16] ^ gmul2(old_state[15:8]) ^ gmul3(old_state[7:0]));
    assign parity_out[0]  = ^(gmul3(old_state[31:24]) ^ old_state[23:16] ^ old_state[15:8] ^ gmul2(old_state[7:0]));
endmodule
