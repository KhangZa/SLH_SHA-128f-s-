// ============================================================
// HASH_MESSAGE – FINAL FIXED VERSION
// Correct SHA256 streaming (init/next)
// Shared SHA256, external MGF1
// ============================================================
module hash_message #(
    parameter int N       = 16,
    parameter int MGF_OUT_LEN = 34,
    parameter int FORS_HEIGHT = 6,
    parameter int FORS_TREES = 33,
    parameter int DIGEST_BITS = FORS_TREES * FORS_HEIGHT,
    parameter int FORS_MSG_BYTES = (DIGEST_BITS+7)/8
)(
    input  logic clk,
    input  logic rst_n,

    // Control
    input  logic start,
    output logic busy,
    output logic done,

    // Inputs
    input  logic [127:0] R,
    input  logic [127:0] pk_seed,
    input  logic [127:0] pk_root,

    input  logic [7:0]   msg,
    input  logic         msg_valid,
    input  logic         msg_last,
    input  logic [31:0]  msg_len,
    output logic         msg_ready,

    // Shared SHA256
    output logic         sha_init,
    output logic         sha_next,
    output logic [511:0] sha_block,
    input  logic         sha_ready,
    input  logic [255:0] sha_digest,
    input  logic         sha_digest_valid,

    // Outputs
    output logic [FORS_MSG_BYTES*8-1:0] digest,
    output logic [63:0]        tree,
    output logic [31:0]        leaf_idx
);


    // MGF1 interface
    logic         mgf_start;
    logic         mgf_busy;
    logic         mgf_done;
    logic [511:0] mgf_seed_64B;
    logic [7:0]   mgf_out_len;
    logic [MGF_OUT_LEN*8-1:0] mgf_dgst_out;

    // From hash_message
    logic         sha_init_hash;
    logic         sha_next_hash;
    logic [511:0] sha_block_hash;
    
    // From mgf1
    logic         mgf_sha_init;
    logic         mgf_sha_next;
    logic [511:0] mgf_sha_block;
    
    mgf1_sha256 #(
        .MAX_OUT_BYTES(MGF_OUT_LEN)
    ) mgf1_u (
        .clk(clk),
        .rst_n(rst_n),

        .start(mgf_start),
        .busy(mgf_busy),
        .done(mgf_done),

        .seed_64B(mgf_seed_64B),
        .out_len(mgf_out_len),

        .sha_init(mgf_sha_init),
        .sha_next(mgf_sha_next),
        .sha_block(mgf_sha_block),
        .sha_ready(sha_ready),
        .sha_digest(sha_digest),
        .sha_digest_valid(sha_digest_valid),

        .dgst_out(mgf_dgst_out)
    );
    
    // ------------------------------------------------------------
    // FSM states
    // ------------------------------------------------------------
    typedef enum logic [3:0] {
        IDLE,
        LOAD_FIXED,
        BUILD_BLOCK,
        PADDING_BLOCK,
        LATCH_BLOCK,
        SEND_BLOCK,
        SHA_WAIT,
        MGF_START,
        MGF_WAIT,
        SPLIT,
        DONE
    } state_t;

    state_t state, state_n;

    // ------------------------------------------------------------
    // Internal registers
    // ------------------------------------------------------------
    logic [7:0]   block [0:63];
    logic [511:0] block_buffer;
    logic [6:0]   byte_cnt;
    logic [31:0]  msg_cnt;
    logic         block_ready;
    logic         last_block;
    logic         first_block;
    logic         pad2_pending;

    
    // Arbiter ownership
    logic sha_owner_mgf;
    
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n)
            sha_owner_mgf <= 1'b0;   // hash_message owns SHA first
        else if (state == MGF_START)
            sha_owner_mgf <= 1'b1;   // give SHA to MGF1
        else if (mgf_done)
            sha_owner_mgf <= 1'b0;   // return SHA to hash_message
    end
    
    assign sha_init  = (sha_owner_mgf) ? mgf_sha_init  : sha_init_hash;
    assign sha_next  = (sha_owner_mgf) ? mgf_sha_next  : sha_next_hash;
    assign sha_block = (sha_owner_mgf) ? mgf_sha_block : sha_block_hash;
    
    // ------------------------------------------------------------
    // Assignments
    // ------------------------------------------------------------
    assign msg_ready = (state == BUILD_BLOCK) && !(state_n == LATCH_BLOCK);
    assign mgf_out_len = MGF_OUT_LEN[7:0];

    // ------------------------------------------------------------
    // FSM sequential
    // ------------------------------------------------------------
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n)
            state <= IDLE;
        else
            state <= state_n;
    end

    // ------------------------------------------------------------
    // FSM combinational
    // ------------------------------------------------------------
    always_comb begin
        state_n   = state;
        sha_init_hash  = 1'b0;
        sha_next_hash  = 1'b0;
        mgf_start = 1'b0;
        busy      = 1'b1;
        done      = 1'b0;

        case (state)

        IDLE: begin
            busy = 1'b0;
            if (start)
                state_n = LOAD_FIXED;
        end

        LOAD_FIXED:
            state_n = BUILD_BLOCK;

        BUILD_BLOCK: begin
            if (block_ready)
                state_n = LATCH_BLOCK;
        end
        PADDING_BLOCK:
            if (block_ready)
                    state_n = LATCH_BLOCK;
        
        LATCH_BLOCK:
            state_n = SEND_BLOCK;

        SEND_BLOCK:
            if (sha_ready) begin
                if (first_block)
                    sha_init_hash = 1'b1;
                else
                    sha_next_hash = 1'b1;
                state_n = SHA_WAIT;
            end

        SHA_WAIT:
            if (sha_digest_valid) begin
                if (last_block)
                    state_n = MGF_START;
                else
                    if (pad2_pending)
                        state_n = PADDING_BLOCK;
                    else 
                        state_n = BUILD_BLOCK;
            end

        MGF_START: begin
            mgf_start = 1'b1;
            state_n   = MGF_WAIT;
        end

        MGF_WAIT:
            if (mgf_done)
                state_n = SPLIT;

        SPLIT:
            state_n = DONE;

        DONE: begin
            done = 1'b1;
            busy = 1'b0;
            state_n = IDLE;
        end

        default:
            state_n = IDLE;
        endcase
    end

    integer i;
    
    // ------------------------------------------------------------
    // Block builder + padding
    // ------------------------------------------------------------
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            for (i = 0; i < 64; i = i + 1)
                block[i] <= 8'h00;
    
            byte_cnt    <= 0;
            msg_cnt     <= 0;
            block_ready <= 1'b0;
            last_block  <= 1'b0;
            pad2_pending <= 1'b0;
    
        end else begin
            block_ready <= 1'b0;
    
            case (state)
    
            // ----------------------------------------------------
            // LOAD R || PK.SEED || PK.ROOT   (48 bytes)
            // ----------------------------------------------------
            LOAD_FIXED: begin
                for (i = 0; i < 64; i = i + 1)
                    block[i] <= 8'h00;
    
                // R → block[63:48]
                for (i = 0; i < 16; i = i + 1)
                    block[63 - i] <= R[8*(15 - i) +: 8];
    
                // pk_seed → block[47:32]
                for (i = 0; i < 16; i = i + 1)
                    block[47 - i] <= pk_seed[8*(15 - i) +: 8];
    
                // pk_root → block[31:16]
                for (i = 0; i < 16; i = i + 1)
                    block[31 - i] <= pk_root[8*(15 - i) +: 8];
    
                byte_cnt    <= 48;   // đã dùng 48 byte
                msg_cnt     <= 0;
                last_block  <= 1'b0;
                pad2_pending <= 1'b0;
            end

            BUILD_BLOCK: begin
                if (msg_valid && msg_ready) begin
                    // write byte message
                    block[63 - byte_cnt] <= msg;
                    byte_cnt <= byte_cnt + 1;
                    msg_cnt  <= msg_cnt + 1;
                
                    // full block not yet end message
                    if (!msg_last && byte_cnt == 7'd63) begin
                        block_ready <= 1'b1;
                        byte_cnt    <= 0;
                    end
                
                    // byte last message
                    if (msg_last) begin
                        if (byte_cnt <= 7'd55) begin
                            // ===== CASE 1: padding 1 block =====
                            block[63 - (byte_cnt + 1)] <= 8'h80;

                            // len_bits (big-endian)
                            { block[7], block[6], block[5], block[4], 
                                block[3], block[2], block[1], block[0] } <= ((48 + msg_len) << 3);
                
                            block_ready <= 1'b1;
                            last_block  <= 1'b1;
                            byte_cnt    <= 0;
                        end
                        else begin
                            // ===== CASE 2: padding 2 block =====
                
                            // block hiện tại: chỉ có 0x80 + zero
                            block[63 - (byte_cnt + 1)] <= 8'h80;
                
                            block_ready <= 1'b1;
                
                            // chuẩn bị block padding thứ hai
                            pad2_pending <= 1'b1;
                            byte_cnt     <= 0;
                        end
                    end
                end
            end
            
            PADDING_BLOCK: begin
                if (pad2_pending && sha_ready) begin
                    { block[7], block[6], block[5], block[4], 
                                block[3], block[2], block[1], block[0] } <= ((48 + msg_len) << 3);
                    block_ready <= 1'b1;
                    last_block  <= 1'b1;
                    pad2_pending <= 1'b0;
                end
            end
            
            SHA_WAIT: begin
                for (int i = 0; i < 64; i = i + 1)
                    block[i] <= 8'h00;
            end
            
            default: begin
                for (int i = 0; i < 64; i = i + 1)
                    block[i] <= 8'h00;
                block_ready <= 1'b0;
            end
            
            endcase
        end
    end    

    always_comb begin
        for (int i = 0; i < 64; i++)
            block_buffer[8*(i) +: 8] = block[i];
    end
    
    // ------------------------------------------------------------
    // Latch block for SHA (CRITICAL FIX)
    // ------------------------------------------------------------
    always_ff @(posedge clk or negedge rst_n) begin
        if(!rst_n)
            sha_block_hash <= '0;
        else
            if (state == LATCH_BLOCK)
                sha_block_hash <= block_buffer;
    end

    
    // ------------------------------------------------------------
    // First block tracking (CRITICAL FIX)
    // ------------------------------------------------------------
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n)
            first_block <= 1'b1;
        else if (state == SEND_BLOCK && sha_ready)
            first_block <= 1'b0;
        else if (state == IDLE)
            first_block <= 1'b1;
    end

    // ------------------------------------------------------------
    // Prepare MGF1 seed
    // ------------------------------------------------------------
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n)
            mgf_seed_64B <= '0;
        else
            if (state == SHA_WAIT && sha_digest_valid && last_block)
                mgf_seed_64B <= {R, pk_seed, sha_digest};
    end
    
    // ------------------------------------------------------------
    // Split MGF1 output
    // ------------------------------------------------------------
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            digest   <= '0;
            tree     <= '0;
            leaf_idx <= '0;
        end else if (state == SPLIT) begin
            digest   <= mgf_dgst_out[MGF_OUT_LEN*8-1 -: FORS_MSG_BYTES*8];
            tree     <= {mgf_dgst_out[71:8]}    & ((1 << 63) - 1);
            leaf_idx <= {24'b0, mgf_dgst_out[7:0]}      & ((1 << 3) - 1);
        end
    end

endmodule