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

    wire [127:0] real_sub_bytes_out;
    wire [127:0] real_shift_rows_out;
    wire [127:0] real_mix_columns_out;
    wire [127:0] real_mc_or_bypass;
    wire [127:0] real_add_round_key_out;
    reg [127:0] real_round_key;

    // On-the-fly key schedule (beads fpga-q3l): `key` is read only on start; each
    // cycle derives the next round key from the current one in `real_round_key`.
    wire [127:0] real_key_step_in    = processing ? real_round_key : key;
    wire [3:0]   real_key_step_round = processing ? real_round + 4'd1 : 4'd1;
    wire [127:0] real_next_round_key;
    aes_key_step u_real_key_step (
        .rk_in(real_key_step_in),
        .round(real_key_step_round),
        .rk_out(real_next_round_key)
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

    // The fake datapath never reaches an output, so synthesis would delete it as dead
    // logic and the hiding countermeasure would not exist on the FPGA (beads fpga-r9q).
    // `keep` on its registers preserves them and their whole fan-in cone: the fake
    // key schedule, S-boxes and MixColumns. Check after synthesis: aes_hiding needs
    // about twice aes_basic's flip-flops (scripts/synth_report.py enforces this).
    (* keep *) reg [127:0] fake_state;

    wire [127:0] fake_sub_bytes_out;
    wire [127:0] fake_shift_rows_out;
    wire [127:0] fake_mix_columns_out;
    wire [127:0] fake_mc_or_bypass;
    wire [127:0] fake_add_round_key_out;
    (* keep *) reg [127:0] fake_round_key;

    // On-the-fly key schedule (beads fpga-q3l): `fake_key` is read only on start; each
    // cycle derives the next round key from the current one in `fake_round_key`.
    wire [127:0] fake_key_step_in    = processing ? fake_round_key : fake_key;
    wire [3:0]   fake_key_step_round = processing ? real_round + 4'd1 : 4'd1;
    wire [127:0] fake_next_round_key;
    aes_key_step u_fake_key_step (
        .rk_in(fake_key_step_in),
        .round(fake_key_step_round),
        .rk_out(fake_next_round_key)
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
            real_state <= plaintext ^ key;
            fake_state <= plaintext ^ fake_key;
            real_round_key <= real_next_round_key;
            fake_round_key <= fake_next_round_key;
            real_round <= 4'd1;
            processing <= 1'b1;
            ready <= 1'b0;
        end else if (processing) begin
            if (real_round <= 4'd10) begin
                // Both paths execute identical operations each cycle
                real_state <= real_add_round_key_out;
                fake_state <= fake_add_round_key_out;
                if (real_round < 4'd10) begin
                    real_round_key <= real_next_round_key;
                    fake_round_key <= fake_next_round_key;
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
