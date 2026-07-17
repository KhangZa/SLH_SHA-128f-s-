module mgf1_sha256 #(
    parameter MAX_OUT_BYTES = 30   // buffer max (>= out_len)
)(
    input  wire clk,
    input  wire rst_n,

    // -------------------------------------------------
    // Control
    // -------------------------------------------------
    input  wire start,
    output reg  busy,
    output reg  done,

    // -------------------------------------------------
    // MGF1 inputs
    // -------------------------------------------------
    input  wire [511:0] seed_64B,   // R || PK.seed || A
    input  wire [7:0]   out_len,    // number of bytes to generate

    // -------------------------------------------------
    // SHA256 interface
    // -------------------------------------------------
    output reg             sha_init,
    output reg             sha_next,
    output reg [511:0]     sha_block,
    input  wire            sha_ready,
    input  wire [255:0]    sha_digest,
    input  wire            sha_digest_valid,

    // -------------------------------------------------
    // Output
    // -------------------------------------------------
    output reg [MAX_OUT_BYTES*8-1:0] dgst_out
);

    // =====================================================
    // STATE DEFINITIONS
    // =====================================================
    localparam
        IDLE       = 3'd0,
        SEED_INIT  = 3'd1,
        SEED_HASH  = 3'd2,
        DATA_LOAD  = 3'd3,
        DATA_HASH  = 3'd4,
        COPY_BYTE  = 3'd5,
        DONE       = 3'd6;

    reg [2:0] state, next_state;

    // =====================================================
    // INTERNAL REGISTERS
    // =====================================================
    reg [31:0] ctr;            // MGF1 counter
    reg [7:0]  out_ptr;        // bytes already written

    reg [255:0] digest_buf;    // latch SHA digest
    reg [5:0]   byte_idx;      // 0..31
    reg [7:0]   copy_bytes;    // bytes to copy this round

    // =====================================================
    // STATE REGISTER
    // =====================================================
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n)
            state <= IDLE;
        else
            state <= next_state;
    end

    // =====================================================
    // NEXT-STATE LOGIC
    // =====================================================
    always @(*) begin
        next_state = state;

        case (state)

            IDLE:
                if (start)
                    next_state = SEED_INIT;

            SEED_INIT:
                if (sha_ready)
                    next_state = SEED_HASH;

            SEED_HASH:
                if (sha_digest_valid)
                    next_state = DATA_LOAD;

            DATA_LOAD:
                if (sha_ready)
                    next_state = DATA_HASH;

            DATA_HASH:
                if (sha_digest_valid)
                    next_state = COPY_BYTE;

            COPY_BYTE:
                if (byte_idx + 1 >= copy_bytes) begin
                    if (out_ptr + copy_bytes < out_len)
                        next_state = SEED_INIT;
                    else
                        next_state = DONE;
                end

            DONE:
                next_state = IDLE;

            default:
                next_state = IDLE;

        endcase
    end

    // =====================================================
    // OUTPUT / CONTROL LOGIC
    // =====================================================
    always @(*) begin
        // defaults
        sha_init  = 1'b0;
        sha_next  = 1'b0;
        sha_block = 512'b0;
        busy      = (state != IDLE);
        done      = 1'b0;

        case (state)

            IDLE: begin
            end

            // ------------------------------------------------
            // BLOCK 0: seed (64 bytes)
            SEED_INIT: begin
                sha_block = seed_64B;
                if (sha_ready)
                    sha_init = 1'b1;
            end

            // ------------------------------------------------
            SEED_HASH: begin
            end

            // ------------------------------------------------
            // BLOCK 1: ctr || padding || length
            // total = 68 bytes = 544 bits = 0x220
            DATA_LOAD: begin
                sha_block = {
                    ctr,                // 4 bytes
                    1'b1,
                    {512-32-1-64{1'b0}},
                    64'h220
                };
                if (sha_ready)
                    sha_next = 1'b1;
            end

            // ------------------------------------------------
            DATA_HASH: begin
            end

            // ------------------------------------------------
            COPY_BYTE: begin
            end

            // ------------------------------------------------
            DONE: begin
                done = 1'b1; // 1-cycle pulse
            end

        endcase
    end

    // =====================================================
    // DATA PATH (NO FOR LOOP)
    // =====================================================
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            ctr        <= 32'd0;
            out_ptr    <= 8'd0;
            byte_idx   <= 6'd0;
            copy_bytes <= 8'd0;
            digest_buf <= 256'd0;
            dgst_out   <= {MAX_OUT_BYTES*8{1'b0}};
        end
        else begin

            // start new MGF1
            if (state == IDLE && start) begin
                ctr     <= 32'd0;
                out_ptr <= 8'd0;
            end

            // latch digest & compute copy_bytes
            if (state == DATA_HASH && sha_digest_valid) begin
                digest_buf <= sha_digest;
                byte_idx   <= 6'd0;

                copy_bytes <= (out_len - out_ptr >= 8'd32)
                            ? 8'd32
                            : (out_len - out_ptr);
            end

            // copy 1 byte per cycle
            if (state == COPY_BYTE) begin
                dgst_out[(MAX_OUT_BYTES-1-(out_ptr+byte_idx))*8 +: 8]
                    <= digest_buf[255 - byte_idx*8 -: 8];

                byte_idx <= byte_idx + 1'b1;

                if (byte_idx + 1 == copy_bytes) begin
                    out_ptr <= out_ptr + copy_bytes;
                    ctr     <= ctr + 1'b1;
                end
            end
        end
    end

endmodule