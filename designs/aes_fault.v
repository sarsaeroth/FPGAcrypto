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

module key_expansion (
    input wire [127:0] key,
    output wire [1407:0] round_keys   // round key g is round_keys[128*g +: 128]
);
    reg [7:0] sbox [0:255];
    initial begin
        sbox[8'h00]=8'h63; sbox[8'h01]=8'h7c; sbox[8'h02]=8'h77; sbox[8'h03]=8'h7b; sbox[8'h04]=8'hf2; sbox[8'h05]=8'h6b; sbox[8'h06]=8'h6f; sbox[8'h07]=8'hc5; sbox[8'h08]=8'h30; sbox[8'h09]=8'h01; sbox[8'h0a]=8'h67; sbox[8'h0b]=8'h2b; sbox[8'h0c]=8'hfe; sbox[8'h0d]=8'hd7; sbox[8'h0e]=8'hab; sbox[8'h0f]=8'h76;
        sbox[8'h10]=8'hca; sbox[8'h11]=8'h82; sbox[8'h12]=8'hc9; sbox[8'h13]=8'h7d; sbox[8'h14]=8'hfa; sbox[8'h15]=8'h59; sbox[8'h16]=8'h47; sbox[8'h17]=8'hf0; sbox[8'h18]=8'had; sbox[8'h19]=8'hd4; sbox[8'h1a]=8'ha2; sbox[8'h1b]=8'haf; sbox[8'h1c]=8'h9c; sbox[8'h1d]=8'ha4; sbox[8'h1e]=8'h72; sbox[8'h1f]=8'hc0;
        sbox[8'h20]=8'hb7; sbox[8'h21]=8'hfd; sbox[8'h22]=8'h93; sbox[8'h23]=8'h26; sbox[8'h24]=8'h36; sbox[8'h25]=8'h3f; sbox[8'h26]=8'hf7; sbox[8'h27]=8'hcc; sbox[8'h28]=8'h34; sbox[8'h29]=8'ha5; sbox[8'h2a]=8'he5; sbox[8'h2b]=8'hf1; sbox[8'h2c]=8'h71; sbox[8'h2d]=8'hd8; sbox[8'h2e]=8'h31; sbox[8'h2f]=8'h15;
        sbox[8'h30]=8'h04; sbox[8'h31]=8'hc7; sbox[8'h32]=8'h23; sbox[8'h33]=8'hc3; sbox[8'h34]=8'h18; sbox[8'h35]=8'h96; sbox[8'h36]=8'h05; sbox[8'h37]=8'h9a; sbox[8'h38]=8'h07; sbox[8'h39]=8'h12; sbox[8'h3a]=8'h80; sbox[8'h3b]=8'he2; sbox[8'h3c]=8'heb; sbox[8'h3d]=8'h27; sbox[8'h3e]=8'hb2; sbox[8'h3f]=8'h75;
        sbox[8'h40]=8'h09; sbox[8'h41]=8'h83; sbox[8'h42]=8'h2c; sbox[8'h43]=8'h1a; sbox[8'h44]=8'h1b; sbox[8'h45]=8'h6e; sbox[8'h46]=8'h5a; sbox[8'h47]=8'ha0; sbox[8'h48]=8'h52; sbox[8'h49]=8'h3b; sbox[8'h4a]=8'hd6; sbox[8'h4b]=8'hb3; sbox[8'h4c]=8'h29; sbox[8'h4d]=8'he3; sbox[8'h4e]=8'h2f; sbox[8'h4f]=8'h84;
        sbox[8'h50]=8'h53; sbox[8'h51]=8'hd1; sbox[8'h52]=8'h00; sbox[8'h53]=8'hed; sbox[8'h54]=8'h20; sbox[8'h55]=8'hfc; sbox[8'h56]=8'hb1; sbox[8'h57]=8'h5b; sbox[8'h58]=8'h6a; sbox[8'h59]=8'hcb; sbox[8'h5a]=8'hbe; sbox[8'h5b]=8'h39; sbox[8'h5c]=8'h4a; sbox[8'h5d]=8'h4c; sbox[8'h5e]=8'h58; sbox[8'h5f]=8'hcf;
        sbox[8'h60]=8'hd0; sbox[8'h61]=8'hef; sbox[8'h62]=8'haa; sbox[8'h63]=8'hfb; sbox[8'h64]=8'h43; sbox[8'h65]=8'h4d; sbox[8'h66]=8'h33; sbox[8'h67]=8'h85; sbox[8'h68]=8'h45; sbox[8'h69]=8'hf9; sbox[8'h6a]=8'h02; sbox[8'h6b]=8'h7f; sbox[8'h6c]=8'h50; sbox[8'h6d]=8'h3c; sbox[8'h6e]=8'h9f; sbox[8'h6f]=8'ha8;
        sbox[8'h70]=8'h51; sbox[8'h71]=8'ha3; sbox[8'h72]=8'h40; sbox[8'h73]=8'h8f; sbox[8'h74]=8'h92; sbox[8'h75]=8'h9d; sbox[8'h76]=8'h38; sbox[8'h77]=8'hf5; sbox[8'h78]=8'hbc; sbox[8'h79]=8'hb6; sbox[8'h7a]=8'hda; sbox[8'h7b]=8'h21; sbox[8'h7c]=8'h10; sbox[8'h7d]=8'hff; sbox[8'h7e]=8'hf3; sbox[8'h7f]=8'hd2;
        sbox[8'h80]=8'hcd; sbox[8'h81]=8'h0c; sbox[8'h82]=8'h13; sbox[8'h83]=8'hec; sbox[8'h84]=8'h5f; sbox[8'h85]=8'h97; sbox[8'h86]=8'h44; sbox[8'h87]=8'h17; sbox[8'h88]=8'hc4; sbox[8'h89]=8'ha7; sbox[8'h8a]=8'h7e; sbox[8'h8b]=8'h3d; sbox[8'h8c]=8'h64; sbox[8'h8d]=8'h5d; sbox[8'h8e]=8'h19; sbox[8'h8f]=8'h73;
        sbox[8'h90]=8'h60; sbox[8'h91]=8'h81; sbox[8'h92]=8'h4f; sbox[8'h93]=8'hdc; sbox[8'h94]=8'h22; sbox[8'h95]=8'h2a; sbox[8'h96]=8'h90; sbox[8'h97]=8'h88; sbox[8'h98]=8'h46; sbox[8'h99]=8'hee; sbox[8'h9a]=8'hb8; sbox[8'h9b]=8'h14; sbox[8'h9c]=8'hde; sbox[8'h9d]=8'h5e; sbox[8'h9e]=8'h0b; sbox[8'h9f]=8'hdb;
        sbox[8'ha0]=8'he0; sbox[8'ha1]=8'h32; sbox[8'ha2]=8'h3a; sbox[8'ha3]=8'h0a; sbox[8'ha4]=8'h49; sbox[8'ha5]=8'h06; sbox[8'ha6]=8'h24; sbox[8'ha7]=8'h5c; sbox[8'ha8]=8'hc2; sbox[8'ha9]=8'hd3; sbox[8'haa]=8'hac; sbox[8'hab]=8'h62; sbox[8'hac]=8'h91; sbox[8'had]=8'h95; sbox[8'hae]=8'he4; sbox[8'haf]=8'h79;
        sbox[8'hb0]=8'he7; sbox[8'hb1]=8'hc8; sbox[8'hb2]=8'h37; sbox[8'hb3]=8'h6d; sbox[8'hb4]=8'h8d; sbox[8'hb5]=8'hd5; sbox[8'hb6]=8'h4e; sbox[8'hb7]=8'ha9; sbox[8'hb8]=8'h6c; sbox[8'hb9]=8'h56; sbox[8'hba]=8'hf4; sbox[8'hbb]=8'hea; sbox[8'hbc]=8'h65; sbox[8'hbd]=8'h7a; sbox[8'hbe]=8'hae; sbox[8'hbf]=8'h08;
        sbox[8'hc0]=8'hba; sbox[8'hc1]=8'h78; sbox[8'hc2]=8'h25; sbox[8'hc3]=8'h2e; sbox[8'hc4]=8'h1c; sbox[8'hc5]=8'ha6; sbox[8'hc6]=8'hb4; sbox[8'hc7]=8'hc6; sbox[8'hc8]=8'he8; sbox[8'hc9]=8'hdd; sbox[8'hca]=8'h74; sbox[8'hcb]=8'h1f; sbox[8'hcc]=8'h4b; sbox[8'hcd]=8'hbd; sbox[8'hce]=8'h8b; sbox[8'hcf]=8'h8a;
        sbox[8'hd0]=8'h70; sbox[8'hd1]=8'h3e; sbox[8'hd2]=8'hb5; sbox[8'hd3]=8'h66; sbox[8'hd4]=8'h48; sbox[8'hd5]=8'h03; sbox[8'hd6]=8'hf6; sbox[8'hd7]=8'h0e; sbox[8'hd8]=8'h61; sbox[8'hd9]=8'h35; sbox[8'hda]=8'h57; sbox[8'hdb]=8'hb9; sbox[8'hdc]=8'h86; sbox[8'hdd]=8'hc1; sbox[8'hde]=8'h1d; sbox[8'hdf]=8'h9e;
        sbox[8'he0]=8'he1; sbox[8'he1]=8'hf8; sbox[8'he2]=8'h98; sbox[8'he3]=8'h11; sbox[8'he4]=8'h69; sbox[8'he5]=8'hd9; sbox[8'he6]=8'h8e; sbox[8'he7]=8'h94; sbox[8'he8]=8'h9b; sbox[8'he9]=8'h1e; sbox[8'hea]=8'h87; sbox[8'heb]=8'he9; sbox[8'hec]=8'hce; sbox[8'hed]=8'h55; sbox[8'hee]=8'h28; sbox[8'hef]=8'hdf;
        sbox[8'hf0]=8'h8c; sbox[8'hf1]=8'ha1; sbox[8'hf2]=8'h89; sbox[8'hf3]=8'h0d; sbox[8'hf4]=8'hbf; sbox[8'hf5]=8'he6; sbox[8'hf6]=8'h42; sbox[8'hf7]=8'h68; sbox[8'hf8]=8'h41; sbox[8'hf9]=8'h99; sbox[8'hfa]=8'h2d; sbox[8'hfb]=8'h0f; sbox[8'hfc]=8'hb0; sbox[8'hfd]=8'h54; sbox[8'hfe]=8'hbb; sbox[8'hff]=8'h16;
    end

    reg [31:0] rcon [1:10];
    initial begin
        rcon[1]  = 32'h01000000;
        rcon[2]  = 32'h02000000;
        rcon[3]  = 32'h04000000;
        rcon[4]  = 32'h08000000;
        rcon[5]  = 32'h10000000;
        rcon[6]  = 32'h20000000;
        rcon[7]  = 32'h40000000;
        rcon[8]  = 32'h80000000;
        rcon[9]  = 32'h1b000000;
        rcon[10] = 32'h36000000;
    end

    reg [127:0] rk [0:10];
    reg [31:0] temp;
    integer i;

    always @(*) begin
        rk[0] = key;
        for (i = 1; i <= 10; i = i + 1) begin
            temp = rk[i-1][31:0];
            temp[31:24] = sbox[temp[31:24]];
            temp[23:16] = sbox[temp[23:16]];
            temp[15:8]  = sbox[temp[15:8]];
            temp[7:0]   = sbox[temp[7:0]];
            temp = {temp[23:0], temp[31:24]};
            rk[i][127:96] = rk[i-1][127:96] ^ temp ^ rcon[i];
            rk[i][95:64]  = rk[i-1][95:64]  ^ rk[i][127:96];
            rk[i][63:32]  = rk[i-1][63:32]  ^ rk[i][95:64];
            rk[i][31:0]   = rk[i-1][31:0]   ^ rk[i][63:32];
        end
    end

    genvar g;
    generate
        for (g = 0; g <= 10; g = g + 1) begin : gen_rk
            assign round_keys[128*g +: 128] = rk[g];
        end
    endgenerate

endmodule

module sub_bytes (
    input wire [127:0] old_state,
    output reg [127:0] new_state
);
    reg [7:0] sbox [0:255];
    initial begin
        sbox[8'h00]=8'h63; sbox[8'h01]=8'h7c; sbox[8'h02]=8'h77; sbox[8'h03]=8'h7b; sbox[8'h04]=8'hf2; sbox[8'h05]=8'h6b; sbox[8'h06]=8'h6f; sbox[8'h07]=8'hc5; sbox[8'h08]=8'h30; sbox[8'h09]=8'h01; sbox[8'h0a]=8'h67; sbox[8'h0b]=8'h2b; sbox[8'h0c]=8'hfe; sbox[8'h0d]=8'hd7; sbox[8'h0e]=8'hab; sbox[8'h0f]=8'h76;
        sbox[8'h10]=8'hca; sbox[8'h11]=8'h82; sbox[8'h12]=8'hc9; sbox[8'h13]=8'h7d; sbox[8'h14]=8'hfa; sbox[8'h15]=8'h59; sbox[8'h16]=8'h47; sbox[8'h17]=8'hf0; sbox[8'h18]=8'had; sbox[8'h19]=8'hd4; sbox[8'h1a]=8'ha2; sbox[8'h1b]=8'haf; sbox[8'h1c]=8'h9c; sbox[8'h1d]=8'ha4; sbox[8'h1e]=8'h72; sbox[8'h1f]=8'hc0;
        sbox[8'h20]=8'hb7; sbox[8'h21]=8'hfd; sbox[8'h22]=8'h93; sbox[8'h23]=8'h26; sbox[8'h24]=8'h36; sbox[8'h25]=8'h3f; sbox[8'h26]=8'hf7; sbox[8'h27]=8'hcc; sbox[8'h28]=8'h34; sbox[8'h29]=8'ha5; sbox[8'h2a]=8'he5; sbox[8'h2b]=8'hf1; sbox[8'h2c]=8'h71; sbox[8'h2d]=8'hd8; sbox[8'h2e]=8'h31; sbox[8'h2f]=8'h15;
        sbox[8'h30]=8'h04; sbox[8'h31]=8'hc7; sbox[8'h32]=8'h23; sbox[8'h33]=8'hc3; sbox[8'h34]=8'h18; sbox[8'h35]=8'h96; sbox[8'h36]=8'h05; sbox[8'h37]=8'h9a; sbox[8'h38]=8'h07; sbox[8'h39]=8'h12; sbox[8'h3a]=8'h80; sbox[8'h3b]=8'he2; sbox[8'h3c]=8'heb; sbox[8'h3d]=8'h27; sbox[8'h3e]=8'hb2; sbox[8'h3f]=8'h75;
        sbox[8'h40]=8'h09; sbox[8'h41]=8'h83; sbox[8'h42]=8'h2c; sbox[8'h43]=8'h1a; sbox[8'h44]=8'h1b; sbox[8'h45]=8'h6e; sbox[8'h46]=8'h5a; sbox[8'h47]=8'ha0; sbox[8'h48]=8'h52; sbox[8'h49]=8'h3b; sbox[8'h4a]=8'hd6; sbox[8'h4b]=8'hb3; sbox[8'h4c]=8'h29; sbox[8'h4d]=8'he3; sbox[8'h4e]=8'h2f; sbox[8'h4f]=8'h84;
        sbox[8'h50]=8'h53; sbox[8'h51]=8'hd1; sbox[8'h52]=8'h00; sbox[8'h53]=8'hed; sbox[8'h54]=8'h20; sbox[8'h55]=8'hfc; sbox[8'h56]=8'hb1; sbox[8'h57]=8'h5b; sbox[8'h58]=8'h6a; sbox[8'h59]=8'hcb; sbox[8'h5a]=8'hbe; sbox[8'h5b]=8'h39; sbox[8'h5c]=8'h4a; sbox[8'h5d]=8'h4c; sbox[8'h5e]=8'h58; sbox[8'h5f]=8'hcf;
        sbox[8'h60]=8'hd0; sbox[8'h61]=8'hef; sbox[8'h62]=8'haa; sbox[8'h63]=8'hfb; sbox[8'h64]=8'h43; sbox[8'h65]=8'h4d; sbox[8'h66]=8'h33; sbox[8'h67]=8'h85; sbox[8'h68]=8'h45; sbox[8'h69]=8'hf9; sbox[8'h6a]=8'h02; sbox[8'h6b]=8'h7f; sbox[8'h6c]=8'h50; sbox[8'h6d]=8'h3c; sbox[8'h6e]=8'h9f; sbox[8'h6f]=8'ha8;
        sbox[8'h70]=8'h51; sbox[8'h71]=8'ha3; sbox[8'h72]=8'h40; sbox[8'h73]=8'h8f; sbox[8'h74]=8'h92; sbox[8'h75]=8'h9d; sbox[8'h76]=8'h38; sbox[8'h77]=8'hf5; sbox[8'h78]=8'hbc; sbox[8'h79]=8'hb6; sbox[8'h7a]=8'hda; sbox[8'h7b]=8'h21; sbox[8'h7c]=8'h10; sbox[8'h7d]=8'hff; sbox[8'h7e]=8'hf3; sbox[8'h7f]=8'hd2;
        sbox[8'h80]=8'hcd; sbox[8'h81]=8'h0c; sbox[8'h82]=8'h13; sbox[8'h83]=8'hec; sbox[8'h84]=8'h5f; sbox[8'h85]=8'h97; sbox[8'h86]=8'h44; sbox[8'h87]=8'h17; sbox[8'h88]=8'hc4; sbox[8'h89]=8'ha7; sbox[8'h8a]=8'h7e; sbox[8'h8b]=8'h3d; sbox[8'h8c]=8'h64; sbox[8'h8d]=8'h5d; sbox[8'h8e]=8'h19; sbox[8'h8f]=8'h73;
        sbox[8'h90]=8'h60; sbox[8'h91]=8'h81; sbox[8'h92]=8'h4f; sbox[8'h93]=8'hdc; sbox[8'h94]=8'h22; sbox[8'h95]=8'h2a; sbox[8'h96]=8'h90; sbox[8'h97]=8'h88; sbox[8'h98]=8'h46; sbox[8'h99]=8'hee; sbox[8'h9a]=8'hb8; sbox[8'h9b]=8'h14; sbox[8'h9c]=8'hde; sbox[8'h9d]=8'h5e; sbox[8'h9e]=8'h0b; sbox[8'h9f]=8'hdb;
        sbox[8'ha0]=8'he0; sbox[8'ha1]=8'h32; sbox[8'ha2]=8'h3a; sbox[8'ha3]=8'h0a; sbox[8'ha4]=8'h49; sbox[8'ha5]=8'h06; sbox[8'ha6]=8'h24; sbox[8'ha7]=8'h5c; sbox[8'ha8]=8'hc2; sbox[8'ha9]=8'hd3; sbox[8'haa]=8'hac; sbox[8'hab]=8'h62; sbox[8'hac]=8'h91; sbox[8'had]=8'h95; sbox[8'hae]=8'he4; sbox[8'haf]=8'h79;
        sbox[8'hb0]=8'he7; sbox[8'hb1]=8'hc8; sbox[8'hb2]=8'h37; sbox[8'hb3]=8'h6d; sbox[8'hb4]=8'h8d; sbox[8'hb5]=8'hd5; sbox[8'hb6]=8'h4e; sbox[8'hb7]=8'ha9; sbox[8'hb8]=8'h6c; sbox[8'hb9]=8'h56; sbox[8'hba]=8'hf4; sbox[8'hbb]=8'hea; sbox[8'hbc]=8'h65; sbox[8'hbd]=8'h7a; sbox[8'hbe]=8'hae; sbox[8'hbf]=8'h08;
        sbox[8'hc0]=8'hba; sbox[8'hc1]=8'h78; sbox[8'hc2]=8'h25; sbox[8'hc3]=8'h2e; sbox[8'hc4]=8'h1c; sbox[8'hc5]=8'ha6; sbox[8'hc6]=8'hb4; sbox[8'hc7]=8'hc6; sbox[8'hc8]=8'he8; sbox[8'hc9]=8'hdd; sbox[8'hca]=8'h74; sbox[8'hcb]=8'h1f; sbox[8'hcc]=8'h4b; sbox[8'hcd]=8'hbd; sbox[8'hce]=8'h8b; sbox[8'hcf]=8'h8a;
        sbox[8'hd0]=8'h70; sbox[8'hd1]=8'h3e; sbox[8'hd2]=8'hb5; sbox[8'hd3]=8'h66; sbox[8'hd4]=8'h48; sbox[8'hd5]=8'h03; sbox[8'hd6]=8'hf6; sbox[8'hd7]=8'h0e; sbox[8'hd8]=8'h61; sbox[8'hd9]=8'h35; sbox[8'hda]=8'h57; sbox[8'hdb]=8'hb9; sbox[8'hdc]=8'h86; sbox[8'hdd]=8'hc1; sbox[8'hde]=8'h1d; sbox[8'hdf]=8'h9e;
        sbox[8'he0]=8'he1; sbox[8'he1]=8'hf8; sbox[8'he2]=8'h98; sbox[8'he3]=8'h11; sbox[8'he4]=8'h69; sbox[8'he5]=8'hd9; sbox[8'he6]=8'h8e; sbox[8'he7]=8'h94; sbox[8'he8]=8'h9b; sbox[8'he9]=8'h1e; sbox[8'hea]=8'h87; sbox[8'heb]=8'he9; sbox[8'hec]=8'hce; sbox[8'hed]=8'h55; sbox[8'hee]=8'h28; sbox[8'hef]=8'hdf;
        sbox[8'hf0]=8'h8c; sbox[8'hf1]=8'ha1; sbox[8'hf2]=8'h89; sbox[8'hf3]=8'h0d; sbox[8'hf4]=8'hbf; sbox[8'hf5]=8'he6; sbox[8'hf6]=8'h42; sbox[8'hf7]=8'h68; sbox[8'hf8]=8'h41; sbox[8'hf9]=8'h99; sbox[8'hfa]=8'h2d; sbox[8'hfb]=8'h0f; sbox[8'hfc]=8'hb0; sbox[8'hfd]=8'h54; sbox[8'hfe]=8'hbb; sbox[8'hff]=8'h16;
    end

    always @(*) begin
        new_state[127:120] = sbox[old_state[127:120]];
        new_state[119:112] = sbox[old_state[119:112]];
        new_state[111:104] = sbox[old_state[111:104]];
        new_state[103:96]  = sbox[old_state[103:96]];
        new_state[95:88]   = sbox[old_state[95:88]];
        new_state[87:80]   = sbox[old_state[87:80]];
        new_state[79:72]   = sbox[old_state[79:72]];
        new_state[71:64]   = sbox[old_state[71:64]];
        new_state[63:56]   = sbox[old_state[63:56]];
        new_state[55:48]   = sbox[old_state[55:48]];
        new_state[47:40]   = sbox[old_state[47:40]];
        new_state[39:32]   = sbox[old_state[39:32]];
        new_state[31:24]   = sbox[old_state[31:24]];
        new_state[23:16]   = sbox[old_state[23:16]];
        new_state[15:8]    = sbox[old_state[15:8]];
        new_state[7:0]     = sbox[old_state[7:0]];
    end
endmodule

// SubBytes parity prediction: compute parity of sbox[byte] for each state byte
module sub_bytes_parity_pred (
    input wire [127:0] old_state,
    output wire [15:0] parity_out
);
    reg [7:0] sbox [0:255];
    initial begin
        sbox[8'h00]=8'h63; sbox[8'h01]=8'h7c; sbox[8'h02]=8'h77; sbox[8'h03]=8'h7b; sbox[8'h04]=8'hf2; sbox[8'h05]=8'h6b; sbox[8'h06]=8'h6f; sbox[8'h07]=8'hc5; sbox[8'h08]=8'h30; sbox[8'h09]=8'h01; sbox[8'h0a]=8'h67; sbox[8'h0b]=8'h2b; sbox[8'h0c]=8'hfe; sbox[8'h0d]=8'hd7; sbox[8'h0e]=8'hab; sbox[8'h0f]=8'h76;
        sbox[8'h10]=8'hca; sbox[8'h11]=8'h82; sbox[8'h12]=8'hc9; sbox[8'h13]=8'h7d; sbox[8'h14]=8'hfa; sbox[8'h15]=8'h59; sbox[8'h16]=8'h47; sbox[8'h17]=8'hf0; sbox[8'h18]=8'had; sbox[8'h19]=8'hd4; sbox[8'h1a]=8'ha2; sbox[8'h1b]=8'haf; sbox[8'h1c]=8'h9c; sbox[8'h1d]=8'ha4; sbox[8'h1e]=8'h72; sbox[8'h1f]=8'hc0;
        sbox[8'h20]=8'hb7; sbox[8'h21]=8'hfd; sbox[8'h22]=8'h93; sbox[8'h23]=8'h26; sbox[8'h24]=8'h36; sbox[8'h25]=8'h3f; sbox[8'h26]=8'hf7; sbox[8'h27]=8'hcc; sbox[8'h28]=8'h34; sbox[8'h29]=8'ha5; sbox[8'h2a]=8'he5; sbox[8'h2b]=8'hf1; sbox[8'h2c]=8'h71; sbox[8'h2d]=8'hd8; sbox[8'h2e]=8'h31; sbox[8'h2f]=8'h15;
        sbox[8'h30]=8'h04; sbox[8'h31]=8'hc7; sbox[8'h32]=8'h23; sbox[8'h33]=8'hc3; sbox[8'h34]=8'h18; sbox[8'h35]=8'h96; sbox[8'h36]=8'h05; sbox[8'h37]=8'h9a; sbox[8'h38]=8'h07; sbox[8'h39]=8'h12; sbox[8'h3a]=8'h80; sbox[8'h3b]=8'he2; sbox[8'h3c]=8'heb; sbox[8'h3d]=8'h27; sbox[8'h3e]=8'hb2; sbox[8'h3f]=8'h75;
        sbox[8'h40]=8'h09; sbox[8'h41]=8'h83; sbox[8'h42]=8'h2c; sbox[8'h43]=8'h1a; sbox[8'h44]=8'h1b; sbox[8'h45]=8'h6e; sbox[8'h46]=8'h5a; sbox[8'h47]=8'ha0; sbox[8'h48]=8'h52; sbox[8'h49]=8'h3b; sbox[8'h4a]=8'hd6; sbox[8'h4b]=8'hb3; sbox[8'h4c]=8'h29; sbox[8'h4d]=8'he3; sbox[8'h4e]=8'h2f; sbox[8'h4f]=8'h84;
        sbox[8'h50]=8'h53; sbox[8'h51]=8'hd1; sbox[8'h52]=8'h00; sbox[8'h53]=8'hed; sbox[8'h54]=8'h20; sbox[8'h55]=8'hfc; sbox[8'h56]=8'hb1; sbox[8'h57]=8'h5b; sbox[8'h58]=8'h6a; sbox[8'h59]=8'hcb; sbox[8'h5a]=8'hbe; sbox[8'h5b]=8'h39; sbox[8'h5c]=8'h4a; sbox[8'h5d]=8'h4c; sbox[8'h5e]=8'h58; sbox[8'h5f]=8'hcf;
        sbox[8'h60]=8'hd0; sbox[8'h61]=8'hef; sbox[8'h62]=8'haa; sbox[8'h63]=8'hfb; sbox[8'h64]=8'h43; sbox[8'h65]=8'h4d; sbox[8'h66]=8'h33; sbox[8'h67]=8'h85; sbox[8'h68]=8'h45; sbox[8'h69]=8'hf9; sbox[8'h6a]=8'h02; sbox[8'h6b]=8'h7f; sbox[8'h6c]=8'h50; sbox[8'h6d]=8'h3c; sbox[8'h6e]=8'h9f; sbox[8'h6f]=8'ha8;
        sbox[8'h70]=8'h51; sbox[8'h71]=8'ha3; sbox[8'h72]=8'h40; sbox[8'h73]=8'h8f; sbox[8'h74]=8'h92; sbox[8'h75]=8'h9d; sbox[8'h76]=8'h38; sbox[8'h77]=8'hf5; sbox[8'h78]=8'hbc; sbox[8'h79]=8'hb6; sbox[8'h7a]=8'hda; sbox[8'h7b]=8'h21; sbox[8'h7c]=8'h10; sbox[8'h7d]=8'hff; sbox[8'h7e]=8'hf3; sbox[8'h7f]=8'hd2;
        sbox[8'h80]=8'hcd; sbox[8'h81]=8'h0c; sbox[8'h82]=8'h13; sbox[8'h83]=8'hec; sbox[8'h84]=8'h5f; sbox[8'h85]=8'h97; sbox[8'h86]=8'h44; sbox[8'h87]=8'h17; sbox[8'h88]=8'hc4; sbox[8'h89]=8'ha7; sbox[8'h8a]=8'h7e; sbox[8'h8b]=8'h3d; sbox[8'h8c]=8'h64; sbox[8'h8d]=8'h5d; sbox[8'h8e]=8'h19; sbox[8'h8f]=8'h73;
        sbox[8'h90]=8'h60; sbox[8'h91]=8'h81; sbox[8'h92]=8'h4f; sbox[8'h93]=8'hdc; sbox[8'h94]=8'h22; sbox[8'h95]=8'h2a; sbox[8'h96]=8'h90; sbox[8'h97]=8'h88; sbox[8'h98]=8'h46; sbox[8'h99]=8'hee; sbox[8'h9a]=8'hb8; sbox[8'h9b]=8'h14; sbox[8'h9c]=8'hde; sbox[8'h9d]=8'h5e; sbox[8'h9e]=8'h0b; sbox[8'h9f]=8'hdb;
        sbox[8'ha0]=8'he0; sbox[8'ha1]=8'h32; sbox[8'ha2]=8'h3a; sbox[8'ha3]=8'h0a; sbox[8'ha4]=8'h49; sbox[8'ha5]=8'h06; sbox[8'ha6]=8'h24; sbox[8'ha7]=8'h5c; sbox[8'ha8]=8'hc2; sbox[8'ha9]=8'hd3; sbox[8'haa]=8'hac; sbox[8'hab]=8'h62; sbox[8'hac]=8'h91; sbox[8'had]=8'h95; sbox[8'hae]=8'he4; sbox[8'haf]=8'h79;
        sbox[8'hb0]=8'he7; sbox[8'hb1]=8'hc8; sbox[8'hb2]=8'h37; sbox[8'hb3]=8'h6d; sbox[8'hb4]=8'h8d; sbox[8'hb5]=8'hd5; sbox[8'hb6]=8'h4e; sbox[8'hb7]=8'ha9; sbox[8'hb8]=8'h6c; sbox[8'hb9]=8'h56; sbox[8'hba]=8'hf4; sbox[8'hbb]=8'hea; sbox[8'hbc]=8'h65; sbox[8'hbd]=8'h7a; sbox[8'hbe]=8'hae; sbox[8'hbf]=8'h08;
        sbox[8'hc0]=8'hba; sbox[8'hc1]=8'h78; sbox[8'hc2]=8'h25; sbox[8'hc3]=8'h2e; sbox[8'hc4]=8'h1c; sbox[8'hc5]=8'ha6; sbox[8'hc6]=8'hb4; sbox[8'hc7]=8'hc6; sbox[8'hc8]=8'he8; sbox[8'hc9]=8'hdd; sbox[8'hca]=8'h74; sbox[8'hcb]=8'h1f; sbox[8'hcc]=8'h4b; sbox[8'hcd]=8'hbd; sbox[8'hce]=8'h8b; sbox[8'hcf]=8'h8a;
        sbox[8'hd0]=8'h70; sbox[8'hd1]=8'h3e; sbox[8'hd2]=8'hb5; sbox[8'hd3]=8'h66; sbox[8'hd4]=8'h48; sbox[8'hd5]=8'h03; sbox[8'hd6]=8'hf6; sbox[8'hd7]=8'h0e; sbox[8'hd8]=8'h61; sbox[8'hd9]=8'h35; sbox[8'hda]=8'h57; sbox[8'hdb]=8'hb9; sbox[8'hdc]=8'h86; sbox[8'hdd]=8'hc1; sbox[8'hde]=8'h1d; sbox[8'hdf]=8'h9e;
        sbox[8'he0]=8'he1; sbox[8'he1]=8'hf8; sbox[8'he2]=8'h98; sbox[8'he3]=8'h11; sbox[8'he4]=8'h69; sbox[8'he5]=8'hd9; sbox[8'he6]=8'h8e; sbox[8'he7]=8'h94; sbox[8'he8]=8'h9b; sbox[8'he9]=8'h1e; sbox[8'hea]=8'h87; sbox[8'heb]=8'he9; sbox[8'hec]=8'hce; sbox[8'hed]=8'h55; sbox[8'hee]=8'h28; sbox[8'hef]=8'hdf;
        sbox[8'hf0]=8'h8c; sbox[8'hf1]=8'ha1; sbox[8'hf2]=8'h89; sbox[8'hf3]=8'h0d; sbox[8'hf4]=8'hbf; sbox[8'hf5]=8'he6; sbox[8'hf6]=8'h42; sbox[8'hf7]=8'h68; sbox[8'hf8]=8'h41; sbox[8'hf9]=8'h99; sbox[8'hfa]=8'h2d; sbox[8'hfb]=8'h0f; sbox[8'hfc]=8'hb0; sbox[8'hfd]=8'h54; sbox[8'hfe]=8'hbb; sbox[8'hff]=8'h16;
    end

    // Compute parity(sbox[byte]) for each byte
    assign parity_out[15] = ^sbox[old_state[127:120]];
    assign parity_out[14] = ^sbox[old_state[119:112]];
    assign parity_out[13] = ^sbox[old_state[111:104]];
    assign parity_out[12] = ^sbox[old_state[103:96]];
    assign parity_out[11] = ^sbox[old_state[95:88]];
    assign parity_out[10] = ^sbox[old_state[87:80]];
    assign parity_out[9]  = ^sbox[old_state[79:72]];
    assign parity_out[8]  = ^sbox[old_state[71:64]];
    assign parity_out[7]  = ^sbox[old_state[63:56]];
    assign parity_out[6]  = ^sbox[old_state[55:48]];
    assign parity_out[5]  = ^sbox[old_state[47:40]];
    assign parity_out[4]  = ^sbox[old_state[39:32]];
    assign parity_out[3]  = ^sbox[old_state[31:24]];
    assign parity_out[2]  = ^sbox[old_state[23:16]];
    assign parity_out[1]  = ^sbox[old_state[15:8]];
    assign parity_out[0]  = ^sbox[old_state[7:0]];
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

module shift_rows (
    input wire [127:0] old_state,
    output wire [127:0] new_state
);
    assign new_state[127:120] = old_state[127:120];
    assign new_state[95:88]   = old_state[95:88];
    assign new_state[63:56]   = old_state[63:56];
    assign new_state[31:24]   = old_state[31:24];

    assign new_state[119:112] = old_state[87:80];
    assign new_state[87:80]   = old_state[55:48];
    assign new_state[55:48]   = old_state[23:16];
    assign new_state[23:16]   = old_state[119:112];

    assign new_state[111:104] = old_state[47:40];
    assign new_state[79:72]   = old_state[15:8];
    assign new_state[47:40]   = old_state[111:104];
    assign new_state[15:8]    = old_state[79:72];

    assign new_state[103:96]  = old_state[7:0];
    assign new_state[71:64]   = old_state[103:96];
    assign new_state[39:32]   = old_state[71:64];
    assign new_state[7:0]     = old_state[39:32];
endmodule

module mix_columns (
    input wire [127:0] old_state,
    output reg [127:0] new_state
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

    always @(*) begin
        new_state[127:120] = gmul2(old_state[127:120]) ^ gmul3(old_state[119:112]) ^ old_state[111:104]        ^ old_state[103:96];
        new_state[119:112] = old_state[127:120]         ^ gmul2(old_state[119:112]) ^ gmul3(old_state[111:104]) ^ old_state[103:96];
        new_state[111:104] = old_state[127:120]         ^ old_state[119:112]         ^ gmul2(old_state[111:104]) ^ gmul3(old_state[103:96]);
        new_state[103:96]  = gmul3(old_state[127:120])  ^ old_state[119:112]         ^ old_state[111:104]        ^ gmul2(old_state[103:96]);

        new_state[95:88]   = gmul2(old_state[95:88])    ^ gmul3(old_state[87:80])   ^ old_state[79:72]          ^ old_state[71:64];
        new_state[87:80]   = old_state[95:88]            ^ gmul2(old_state[87:80])   ^ gmul3(old_state[79:72])   ^ old_state[71:64];
        new_state[79:72]   = old_state[95:88]            ^ old_state[87:80]           ^ gmul2(old_state[79:72])   ^ gmul3(old_state[71:64]);
        new_state[71:64]   = gmul3(old_state[95:88])     ^ old_state[87:80]           ^ old_state[79:72]          ^ gmul2(old_state[71:64]);

        new_state[63:56]   = gmul2(old_state[63:56])    ^ gmul3(old_state[55:48])   ^ old_state[47:40]          ^ old_state[39:32];
        new_state[55:48]   = old_state[63:56]            ^ gmul2(old_state[55:48])   ^ gmul3(old_state[47:40])   ^ old_state[39:32];
        new_state[47:40]   = old_state[63:56]            ^ old_state[55:48]           ^ gmul2(old_state[47:40])   ^ gmul3(old_state[39:32]);
        new_state[39:32]   = gmul3(old_state[63:56])     ^ old_state[55:48]           ^ old_state[47:40]          ^ gmul2(old_state[39:32]);

        new_state[31:24]   = gmul2(old_state[31:24])    ^ gmul3(old_state[23:16])   ^ old_state[15:8]           ^ old_state[7:0];
        new_state[23:16]   = old_state[31:24]            ^ gmul2(old_state[23:16])   ^ gmul3(old_state[15:8])    ^ old_state[7:0];
        new_state[15:8]    = old_state[31:24]            ^ old_state[23:16]           ^ gmul2(old_state[15:8])    ^ gmul3(old_state[7:0]);
        new_state[7:0]     = gmul3(old_state[31:24])     ^ old_state[23:16]           ^ old_state[15:8]           ^ gmul2(old_state[7:0]);
    end
endmodule

module add_round_key (
    input wire [127:0] old_state,
    input wire [127:0] round_key,
    output wire [127:0] new_state
);
    assign new_state = old_state ^ round_key;
endmodule
