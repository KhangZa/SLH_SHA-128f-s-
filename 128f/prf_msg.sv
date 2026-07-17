module prf_msg #(
    parameter int N = 16
)(
    input  logic clk,
    input  logic rst_n,

    input  logic start,
    output logic busy,
    output logic done,

    input  logic [N*8-1:0] sk_prf,
    input  logic [N*8-1:0] opt_rand,

    input  logic [7:0]   msg,
    input  logic         msg_valid,
    input  logic         msg_last,
    input  logic [31:0]  msg_len,
    output logic         msg_ready,

    output logic         sha_init,
    output logic         sha_next,
    output logic [511:0] sha_block,
    input  logic         sha_ready,
    input  logic [255:0] sha_digest,
    input  logic         sha_digest_valid,

    output logic [127:0] R
);

typedef enum logic [4:0] {
    IDLE,
    INNER_IPAD,
    INNER_OPTRAND,
    BUILD_BLOCK,
    PADDING_BLOCK,
    LATCH_BLOCK,
    SEND_BLOCK,
    SHA_WAIT,
    OUTER_LOAD,
    OUTER_PAD,
    OUTER_LATCH,
    OUTER_SEND,
    OUTER_WAIT,
    DONE
} state_t;

state_t state, state_n;

// ============================================================
// INTERNAL
// ============================================================

logic [511:0] block;
logic [6:0]   byte_cnt;
logic [31:0]  msg_cnt;

logic block_ready;
logic last_block;
logic pad2_pending;
logic load_optrand;
logic first_block;

logic [255:0] H1;
logic [63:0]  msg_bits;

logic [N*8-1:0] K_ipad;
logic [N*8-1:0] K_opad;

assign K_ipad = sk_prf ^ {N{8'h36}};
assign K_opad = sk_prf ^ {N{8'h5c}};

assign msg_ready = (state == BUILD_BLOCK) && !block_ready;

// ============================================================
// FSM
// ============================================================

always_ff @(posedge clk or negedge rst_n)
    if (!rst_n) state <= IDLE;
    else        state <= state_n;

always_comb begin
    state_n = state;

    sha_init = 0;
    sha_next = 0;
    busy = 1;
    done = 0;

    case(state)

    IDLE: begin
        busy = 0;
        if (start) state_n = INNER_IPAD;
    end

    INNER_IPAD:     state_n = LATCH_BLOCK;
    INNER_OPTRAND:  state_n = BUILD_BLOCK;

    BUILD_BLOCK:
        if (block_ready) state_n = LATCH_BLOCK;

    PADDING_BLOCK:
        if (block_ready) state_n = LATCH_BLOCK;

    LATCH_BLOCK:
        state_n = SEND_BLOCK;

    SEND_BLOCK:
        if (sha_ready) begin
            if (first_block) sha_init = 1;
            else             sha_next = 1;
            state_n = SHA_WAIT;
        end

    SHA_WAIT:
        if (sha_digest_valid) begin
            if (last_block)
                state_n = OUTER_LOAD;
            else if (pad2_pending)
                state_n = PADDING_BLOCK;
            else if (load_optrand)
                state_n = INNER_OPTRAND;
            else
                state_n = BUILD_BLOCK;
        end

    OUTER_LOAD:  state_n = OUTER_LATCH;
    OUTER_PAD:   state_n = OUTER_LATCH;
    OUTER_LATCH: state_n = OUTER_SEND;

    OUTER_SEND:
        if (sha_ready) begin
            if (first_block) sha_init = 1;
            else             sha_next = 1;
            state_n = OUTER_WAIT;
        end

    OUTER_WAIT:
        if (sha_digest_valid)
            state_n = load_optrand ? OUTER_PAD : DONE;

    DONE: begin
        busy = 0;
        done = 1;
        state_n = IDLE;
    end

    endcase
end

// ============================================================
// DATAPATH (OPTIMIZED)
// ============================================================

always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
        block <= 0;
        byte_cnt <= 0;
        msg_cnt <= 0;
        block_ready <= 0;
        last_block <= 0;
        pad2_pending <= 0;
        load_optrand <= 0;
        msg_bits <= 0;
    end else begin

        block_ready <= 0;

        case(state)

        // ---------------- INNER ----------------

        INNER_IPAD: begin
            block <= {K_ipad, {(64-N){8'h36}}};

            byte_cnt <= 64;
            msg_cnt  <= 0;
            last_block <= 0;
            pad2_pending <= 0;
            load_optrand <= 1;

            msg_bits <= (64 + 16 + msg_len) << 3;
        end

        INNER_OPTRAND: begin
            block <= {opt_rand, {(64-N){8'h0}}};
            byte_cnt <= N;
            load_optrand <= 0;
        end

        BUILD_BLOCK: begin
            if (msg_valid && msg_ready) begin
                // --------------------------------------------------
                // Ghi byte msg đúng vị trí (MSB → LSB)
                // --------------------------------------------------
                block[511 - byte_cnt*8 -: 8] <= msg;
            
                byte_cnt <= byte_cnt + 1;
                msg_cnt  <= msg_cnt + 1;
            
                // --------------------------------------------------
                // Block đầy (chưa phải last)
                // --------------------------------------------------
                if (!msg_last && byte_cnt == 7'd63) begin
                    block_ready <= 1;
                    byte_cnt <= 0;
                end
            
                // --------------------------------------------------
                // LAST BYTE (QUAN TRỌNG)
                // --------------------------------------------------
                if (msg_last) begin
            
                    // --------------------------------------------------
                    // CASE 1: đủ chỗ padding 1 block
                    // --------------------------------------------------
                    if (byte_cnt <= 7'd55) begin
            
                        // write 0x80 ngay sau msg
                        block[511 - (byte_cnt+1)*8 -: 8] <= 8'h80;
            
                        // length (big-endian, đúng như bản gốc)
                        block[63:0] <= msg_bits;
            
                        block_ready <= 1;
                        last_block  <= 1;
                        byte_cnt    <= 0;
                    end
            
                    // --------------------------------------------------
                    // CASE 2: cần 2 block padding
                    // --------------------------------------------------
                    else begin
                        block[511 - (byte_cnt+1)*8 -: 8] <= 8'h80;
            
                        block_ready   <= 1;
                        pad2_pending  <= 1;
                        byte_cnt      <= 0;
                    end
                end
            end 
        end

        PADDING_BLOCK: begin
            if (pad2_pending && sha_ready) begin
                block <= 512'b0;
        
                // chỉ có length ở cuối
                block[63:0] <= msg_bits;
        
                block_ready <= 1;
                last_block  <= 1;
                pad2_pending <= 0;
            end
        end

        SHA_WAIT: begin
            if (sha_digest_valid)
                H1 <= sha_digest;
        end

        // ---------------- OUTER ----------------

        OUTER_LOAD: begin
            block <= {K_opad, {(64-N){8'h5c}}};
            load_optrand <= 1;
        end

        OUTER_PAD: begin
        block <= {
            H1,                    // 32 bytes
            8'h80,                 // padding
            {27{8'h00}},           // zero padding
            ((64 + 32) << 3)       // length (64-bit)
        };
            load_optrand <= 0;
        end

        OUTER_WAIT: begin
            if (sha_digest_valid)
                R <= sha_digest[255:128];
        end

        endcase
    end
end

// ============================================================
// SHA INTERFACE
// ============================================================

always_ff @(posedge clk or negedge rst_n)
    if (!rst_n)
        sha_block <= 0;
    else if (state == LATCH_BLOCK || state == OUTER_LATCH)
        sha_block <= block;

// ============================================================
// FIRST BLOCK TRACKING (OPTIMIZED)
// ============================================================

logic send_fire;

assign send_fire =
    (state == SEND_BLOCK || state == OUTER_SEND) && sha_ready;

always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n)
        first_block <= 1;
    else if (send_fire)
        first_block <= 0;
    else if (state == IDLE || state == OUTER_LOAD)
        first_block <= 1;
end

endmodule