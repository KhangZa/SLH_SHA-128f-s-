`timescale 1ns / 1ps

module controller_no_ram #(
    // ===== CORE =====
    parameter int N           = 16,
    parameter int ADDR_WIDTH  = 256,

    // ===== SIGN BUFFER =====
    parameter int SIG_BYTES = 17088, // SPHINCS+-128f
    parameter int SIG_WORD_BYTES = N, // 16 bytes
    parameter int SIG_WORDS = SIG_BYTES / SIG_WORD_BYTES,
    
    // ===== WOTS =====
    parameter int WOTS_W      = 16,
    parameter int WOTS_LOGW   = 4,
    parameter int WOTS_LEN1   = 32,
    parameter int WOTS_LEN2   = 3,
    parameter int WOTS_LEN    = WOTS_LEN1 + WOTS_LEN2,
    parameter int WOTS_BYTES  = WOTS_LEN * N,
    parameter int CSUM_BITS   = WOTS_LEN2 * WOTS_LOGW,

    // ===== MERKLE =====
    parameter int TREE_HEIGHT   = 3,
    parameter int SUBTREE_LAYER = 22,

    // ===== FORS =====
    parameter int FORS_TREES    = 33,
    parameter int FORS_HEIGHT   = 6,
    parameter int FORS_MSG_BYTES = ((FORS_HEIGHT * FORS_TREES + 7) / 8),

    // ===== HASH MESSAGE =====
    parameter int MGF_OUT_LEN = N + 8 + 4 + 2,

    // ===== DERIVED =====
    parameter int AUTH_PATH_MERKLE = N*8*TREE_HEIGHT,
    parameter int AUTH_PATH_FORS   = N*8*FORS_HEIGHT,
    parameter int AUTH_PATH_W      = N*8*FORS_HEIGHT
)(
    input  logic clk,
    input  logic rst_n,

    // ===== GLOBAL CONTROL =====
    input  logic start,
    input  logic [1:0] mode,   // 0=KEYGEN, 1=SIGN, 2=VERIFY
    // KEY INPUT
    input  logic [8*N-1:0] sk_seed,
    input  logic [8*N-1:0] pub_seed,
    input  logic [8*N-1:0] sk_prf,
    input  logic [8*N-1:0] opt_rand,
    
    input  logic [127:0] pk_root,
    //Message INPUT
    input  logic [7:0]   msg, //WORD
    input  logic         msg_valid,
    input  logic         msg_last,
    input  logic [31:0]  msg_len,
    output logic         msg_ready,

    //KEYGEN OUTPUT
    output logic [32*N-1:0] sk_out,  // 4*N bytes
    output logic [16*N-1:0] pk_out,  // 2*N bytes
    
    //SIGN / VERIFY
    output logic [8*N-1:0]  R_out,
    input  logic [8*N-1:0]  R_in,

    output logic valid, //Verify valid
    output logic done,
    output logic busy,

    // ===== EXTERNAL SIGNATURE RAM ACCESS (MASTER) =====
    output logic         sig_ram_we,
    output logic [10:0]  sig_ram_addr_w,
    output logic [10:0]  sig_ram_addr_r,
    output logic [127:0] sig_ram_data_w,
    input  logic [127:0] sig_ram_data_r,

    // ===== DEBUG OUTPUT =====
    output logic [31:0] debug_status
);

    //Internal signal
    logic [$clog2(SUBTREE_LAYER):0] layer_cnt;
    
    logic [8*N-1:0] merkle_input;
    logic [63:0] tree_reg;
    logic [31:0] idx_leaf_reg;
    logic [8*N-1:0] root_reg;
        
    // ===== OFFSET =====
    localparam int BASE_R          = 0;
    localparam int BASE_FORS       = 1;
    localparam int BASE_MERKLE     = BASE_FORS + (FORS_TREES * (1 + FORS_HEIGHT));
    
    localparam int LAYER_SIZE      = WOTS_LEN + TREE_HEIGHT;
    
    // dynamic base
    logic [$clog2(SIG_WORDS)-1:0] base_merkle;
    
    always_comb begin
        base_merkle = BASE_MERKLE + layer_cnt * LAYER_SIZE;
    end
    
    //Control ADDRs
    logic [7:0]  c_addr_layer;
    logic [63:0] c_addr_tree;
    logic [31:0] c_addr_keypair;

    logic [31:0]                    leaf_idx;
    logic [63:0] tree;

    // ============================================================
    // PRF_MESSAGE signals
    // ============================================================
    logic         prfmsg_start;
    logic         prfmsg_busy;
    logic         prfmsg_done;
    logic [8*N-1:0] prfmsg_R;
    
    logic [8*N-1:0] R_out_reg;
    assign R_out = R_out_reg;
    
    // ============================================================
    // HASH_MESSAGE signals
    // ============================================================
    logic hashmsg_start;
    logic hashmsg_busy;
    logic hashmsg_done;
    
    // ============================================================
    // FORS signals
    // ============================================================
    logic [N*8-1:0] fors_pk;
    logic           fors_start;
    logic           fors_done;
    logic           fors_busy;
    
    // ============================================================
    // MERKLE signals
    // ============================================================
    logic merkle_start;
    logic merkle_done;
    logic merkle_busy;
    logic [8*N-1:0] merkle_root;
    logic [31:0] merkle_leaf_idx;
    
    logic dp_done;
    logic dp_busy;

    // ============================================================
    // 1. STATE DECLARATION
    // ============================================================
    typedef enum logic [4:0] {
        S_IDLE,
        S_PUB_STATE_WAIT,
        S_KEYGEN_INIT,
        S_KEYGEN_WAIT,
        S_PRF_MSG_INIT,
        S_PRF_MSG_WAIT,
        S_HASH_INIT,
        S_HASH_WAIT,
        S_FORS_INIT,
        S_FORS_WAIT,
        S_MERKLE_INIT,
        S_MERKLE_WAIT,
        S_MERKLE_NEXT,
        S_VERIFY,
        S_DONE
    } state_t;

    state_t state, next_state;

    // ============================================================
    // 2. FSM STATE REGISTER
    // ============================================================
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n)
            state <= S_IDLE;
        else
            state <= next_state;
    end
    
    // ============================================================
    // SIGNATURE RAM & STREAM INTERFACES
    // ============================================================
    logic               stream_sig_valid;
    logic [2:0]         stream_sig_type;
    logic [7:0]         stream_sig_idx;
    logic [7:0]         stream_sig_level;
    logic [8*N-1:0]     stream_sig_data;

    logic               top_sig_in_valid;
    logic               top_sig_in_ready;
    logic [8*N-1:0]     top_sig_in_data;

    logic               top_auth_req_valid;
    logic [7:0]         top_auth_req_level;
    logic               top_auth_resp_valid;
    logic [N*8-1:0]     top_auth_resp_data;

    logic [$clog2(SIG_WORDS)-1:0] sig_ptr;
    
    // ===== B? ??M M?I CHO T?I ?U HÓA =====
    logic [$clog2(WOTS_LEN):0] wots_cnt_v;
    logic [$clog2(SUBTREE_LAYER):0] layer_cnt_v;
    logic [$clog2(SIG_WORDS)-1:0] base_layer_v;
    // =====================================

    logic [10:0] sig_addr_w;
    logic [10:0] sig_addr_r;
    logic [8*N-1:0] sig_data_r;
    logic sig_we;

    logic [8*N-1:0] sig_data_w;

    assign sig_ram_we = sig_we;
    assign sig_ram_addr_w = sig_addr_w;
    assign sig_ram_addr_r = sig_addr_r;
    assign sig_ram_data_w = sig_data_w;
    assign sig_data_r = sig_ram_data_r;

    // SIGN Mode: Route stream to RAM Write Port
    always_comb begin
        sig_we = 1'b0;
        sig_addr_w = '0;
        sig_data_w = '0;

        if (mode == 2'd1) begin
            if (state == S_PRF_MSG_WAIT && prfmsg_done) begin
                sig_we = 1'b1;
                sig_addr_w = '0; // Address 0 is R
                sig_data_w = prfmsg_R;
            end
            else if (stream_sig_valid) begin
                sig_we = 1'b1;
                sig_data_w = stream_sig_data;
                case (stream_sig_type)
                    0: sig_addr_w = base_merkle + stream_sig_idx; // WOTS
                    1: sig_addr_w = base_merkle + WOTS_LEN + stream_sig_level; // MERKLE AUTH
                    2: sig_addr_w = BASE_FORS + stream_sig_idx * (1 + FORS_HEIGHT); // FORS SK
                    3: sig_addr_w = BASE_FORS + stream_sig_idx * (1 + FORS_HEIGHT) + 1 + stream_sig_level; // FORS AUTH
                    default: sig_addr_w = '0;
                endcase
            end
        end
    end

    // VERIFY Mode: Route RAM Read Port to stream
    always_comb begin
        if (top_auth_req_valid) begin
            if (fors_busy)
                sig_addr_r = BASE_FORS + stream_sig_idx * (1 + FORS_HEIGHT) + 1 + top_auth_req_level;
            else
                sig_addr_r = base_merkle + WOTS_LEN + top_auth_req_level;
        end else begin
            if (sig_ptr < FORS_TREES) begin
                sig_addr_r = BASE_FORS + sig_ptr * (1 + FORS_HEIGHT);
            end else begin
                // CÔNG TH?C M?I KHÔNG DÙNG PHÉP CHIA VÀ NHÂN!
                sig_addr_r = BASE_MERKLE + base_layer_v + wots_cnt_v;
            end
        end
    end

    // Sequential Signature Stream Fetch logic
    logic top_sig_in_valid_reg;
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            sig_ptr <= '0;
            wots_cnt_v <= '0;
            layer_cnt_v <= '0;
            base_layer_v <= '0;
            top_sig_in_valid_reg <= 1'b0;
            top_auth_resp_valid <= 1'b0;
        end else begin
            if (state == S_IDLE) begin
                sig_ptr <= 0; 
                wots_cnt_v <= '0;
                layer_cnt_v <= '0;
                base_layer_v <= '0;
                top_sig_in_valid_reg <= 1'b0;
            end else if (mode == 2'd2) begin
                // Sequential Read
                if (!top_auth_req_valid) begin
                    top_sig_in_valid_reg <= 1'b1; 
                    if (top_sig_in_ready && top_sig_in_valid_reg) begin
                        
                        // --- OPTIMIZED COUNTER UPDATE ---
                        if (sig_ptr >= FORS_TREES) begin
                            if (wots_cnt_v == WOTS_LEN - 1) begin
                                wots_cnt_v <= '0;
                                layer_cnt_v <= layer_cnt_v + 1;
                                base_layer_v <= base_layer_v + LAYER_SIZE; // Ch? c?n c?ng thêm
                            end else begin
                                wots_cnt_v <= wots_cnt_v + 1;
                            end
                        end
                        // --------------------------------
                        
                        sig_ptr <= sig_ptr + 1;
                        top_sig_in_valid_reg <= 1'b0; 
                    end
                end else begin
                    top_sig_in_valid_reg <= 1'b0; // Handle Race Condition
                end
                
                // Auth path read (1 cycle delay)
                top_auth_resp_valid <= top_auth_req_valid;
            end
        end
    end

    assign top_sig_in_valid = top_sig_in_valid_reg;
    assign top_sig_in_data  = sig_data_r;
    assign top_auth_resp_data = sig_data_r;

    // ============================================================
    // DATAPATH INSTANTIATION
    // ============================================================
    datapath_opt #(
        .N(N)
    ) u_datapath (
        .clk(clk),
        .rst_n(rst_n),

        .start(start),
        .done(dp_done),
        .busy(dp_busy),
        .mode(mode),

        .sk_seed(sk_seed),
        .pub_seed(pub_seed),
        .R_in(R_in),
        .c_addr_layer(c_addr_layer),
        .c_addr_tree(c_addr_tree),
        .c_addr_keypair(c_addr_keypair),
        
        .tree(tree),
        .leaf_idx(leaf_idx),
        
        .message_digest(merkle_input),

        .merkle_start(merkle_start),
        .merkle_done(merkle_done),
        .merkle_busy(merkle_busy),

        .merkle_c_addr_layer(c_addr_layer),
        .merkle_c_addr_tree(c_addr_tree),
        .merkle_c_addr_keypair(c_addr_keypair),
        
        .merkle_leaf_idx(merkle_leaf_idx),
        
        // SIGN
        .stream_sig_valid(stream_sig_valid),
        .stream_sig_type(stream_sig_type),
        .stream_sig_idx(stream_sig_idx),
        .stream_sig_level(stream_sig_level),
        .stream_sig_data(stream_sig_data),

        // VERIFY STREAM
        .top_sig_in_valid(top_sig_in_valid),
        .top_sig_in_ready(top_sig_in_ready),
        .top_sig_in_data(top_sig_in_data),

        .top_auth_req_valid(top_auth_req_valid),
        .top_auth_req_level(top_auth_req_level),
        .top_auth_resp_valid(top_auth_resp_valid),
        .top_auth_resp_data(top_auth_resp_data),

        .merkle_root(merkle_root),
        
        .sk_prf(sk_prf),
        .opt_rand(opt_rand),
        
        .prfmsg_start(prfmsg_start),
        .prfmsg_busy(prfmsg_busy),
        .prfmsg_done(prfmsg_done),
        
        .hashmsg_start(hashmsg_start),
        .hashmsg_busy(hashmsg_busy),
        .hashmsg_done(hashmsg_done),
        .R_out(prfmsg_R),
        .pk_root(pk_root),
        .msg(msg),
        .msg_valid(msg_valid),
        .msg_last(msg_last),
        .msg_len(msg_len),
        .msg_ready(msg_ready),
        
        .fors_start(fors_start),
        .fors_done(fors_done),
        .fors_busy(fors_busy),

        .fors_c_addr_layer(c_addr_layer),
        .fors_c_addr_tree(c_addr_tree),
        .fors_c_addr_keypair(c_addr_keypair),

        .fors_pk(fors_pk)
    );
        
    // ============================================================
    // 3. FSM NEXT STATE LOGIC
    // ============================================================
    always_comb begin
        next_state = state;

        case (state)

            S_IDLE: begin
                if (start) begin
                    next_state = S_PUB_STATE_WAIT;
                end
            end

            S_PUB_STATE_WAIT: begin
                if (dp_done) begin
                    case (mode)
                        2'd0: next_state = S_KEYGEN_INIT;
                        2'd1: next_state = S_PRF_MSG_INIT;
                        2'd2: next_state = S_HASH_INIT;
                        default: next_state = S_IDLE;
                    endcase
                end
            end

            // ---------------- KEYGEN ----------------
            S_KEYGEN_INIT: begin
                next_state = S_KEYGEN_WAIT;
            end

            S_KEYGEN_WAIT: begin
                if (merkle_done)
                    next_state = S_DONE;
            end
            // ---------------- SIGN/VERIFY ----------------
            S_PRF_MSG_INIT: begin
                next_state = S_PRF_MSG_WAIT;
            end
            
            S_PRF_MSG_WAIT: begin
                if (prfmsg_done)
                    next_state = S_HASH_INIT;
            end
            
            S_HASH_INIT: begin
                next_state = S_HASH_WAIT;
            end
            
            S_HASH_WAIT: begin
                if (hashmsg_done)
                    next_state = S_FORS_INIT;
            end

            S_FORS_INIT: begin
                next_state = S_FORS_WAIT;
            end
            
            S_FORS_WAIT: begin
                if (fors_done)
                    next_state = S_MERKLE_INIT;
            end

            S_MERKLE_INIT: begin
                next_state = S_MERKLE_WAIT;
            end
            
            S_MERKLE_WAIT: begin
                if (merkle_done) begin
                    if (layer_cnt == SUBTREE_LAYER-1) begin
                        if (mode == 2'd2)
                            next_state = S_VERIFY;
                        else
                            next_state = S_DONE;    
                    end    
                    else
                        next_state = S_MERKLE_NEXT;
                end
            end

            S_MERKLE_NEXT: begin
                if (!merkle_done)
                    next_state = S_MERKLE_INIT;
            end

            // ---------------- VERIFY ----------------
            S_VERIFY: begin
                next_state = S_DONE;    
            end
            
            // ---------------- DONE ----------------
            S_DONE: begin
                next_state = S_IDLE;
            end

        endcase
    end

    // ============================================================
    // 4. FSM CONTROL LOGIC
    // ============================================================
    always_comb begin
        // DEFAULT
        busy           = 1'b0;
        done           = 1'b0;

        merkle_start   = 1'b0;
        hashmsg_start  = 1'b0;
        fors_start     = 1'b0;
        valid          = 1'b0;
        
        c_addr_layer   = layer_cnt;
        c_addr_tree    = tree_reg;
        c_addr_keypair = idx_leaf_reg;

        prfmsg_start   = 1'b0;
        
        merkle_leaf_idx = idx_leaf_reg;
        merkle_input    = root_reg;
        
        case (state)

            S_IDLE: begin
                busy           = 1'b0;
                done           = 1'b0;
                valid          = 1'b0;
                c_addr_layer   = 8'h00;
                c_addr_tree    = 64'h0;
                c_addr_keypair = 32'h0;
            end

            S_PUB_STATE_WAIT: begin
                busy           = 1'b1;
                c_addr_layer   = 8'h00;
                c_addr_tree    = 64'h0;
                c_addr_keypair = 32'h0;
            end

            // ===== KEYGEN =====
            S_KEYGEN_INIT: begin
                merkle_start   = 1'b1;
                c_addr_layer   = SUBTREE_LAYER - 1;
                c_addr_tree    = 64'h0;
                c_addr_keypair = 32'h0;
                merkle_leaf_idx = 32'h0;
            end
            S_KEYGEN_WAIT: begin
                busy         = 1'b1;
                merkle_start = 1'b0;
                c_addr_layer = SUBTREE_LAYER - 1;
            end
            
            // ===== SIGN =====
            
            S_PRF_MSG_INIT: begin
                busy          = 1'b1;
                prfmsg_start  = 1'b1;
            end
            
            S_PRF_MSG_WAIT: begin
                busy          = 1'b1;
                prfmsg_start  = 1'b0;
            end
            
            S_HASH_INIT: begin
                busy          = 1'b1;
                hashmsg_start = 1'b1;
                c_addr_layer   = 'h0;
                c_addr_tree    = 64'h0;
                c_addr_keypair = 32'h0;
            end

            S_HASH_WAIT: begin
                busy          = 1'b1;
                hashmsg_start = 1'b0;
            end
            
            S_FORS_INIT: begin
                busy       = 1'b1;
                fors_start = 1'b1;
                c_addr_layer   = 'h0;
                c_addr_tree    = tree_reg;
                c_addr_keypair = idx_leaf_reg;
            end

            S_FORS_WAIT: begin
                busy       = 1'b1;
                fors_start = 1'b0;
            end
            
            S_MERKLE_INIT: begin
                busy         = 1'b1;
                merkle_start = 1'b1;
                c_addr_layer = layer_cnt;
                c_addr_tree    = tree_reg;
                c_addr_keypair = idx_leaf_reg;
            end

            S_MERKLE_WAIT: begin
                busy         = 1'b1;
                merkle_start = 1'b0;
            end

            S_MERKLE_NEXT: begin
                busy         = 1'b1;
            end
            
            // ===== VERIFY =====
            S_VERIFY: begin
                busy         = 1'b1;
                $display("[CTRL_OPT] VERIFY MODE FINISHED. root_reg = %h, pk_root = %h", root_reg, pk_root);
                if(root_reg == pk_root)
                    valid = 1'b1;
            end
            // ===== DONE =====
            S_DONE: begin
                done = 1'b1;
                if(mode == 2'd2 && root_reg == pk_root)
                    valid = 1'b1;
            end

        endcase
    end

    // ============================================================
    // 5. FSM DATA CONTROL 
    // ============================================================
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n)
            layer_cnt <= 0;
        else if (state == S_FORS_INIT)
            layer_cnt <= 0;
        else if (state == S_MERKLE_WAIT && merkle_done)
            layer_cnt <= layer_cnt + 1;
    end
    
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            tree_reg     <= '0;
            idx_leaf_reg <= '0;
            root_reg <= '0;
            R_out_reg    <= '0;
        end
    
        else if (state == S_PRF_MSG_WAIT && prfmsg_done) begin
            R_out_reg <= prfmsg_R;
        end
        else if (state == S_HASH_WAIT && hashmsg_done) begin
            tree_reg     <= tree;       
            idx_leaf_reg <= leaf_idx;
        end
        else if (state == S_FORS_WAIT && fors_done) begin
            root_reg <= fors_pk;
        end
        else if ((state == S_MERKLE_WAIT || state == S_KEYGEN_WAIT) && merkle_done) begin
            if (state == S_MERKLE_WAIT) begin
                idx_leaf_reg    <= tree_reg & ((1 << TREE_HEIGHT) - 1);
                tree_reg        <= tree_reg >> TREE_HEIGHT;
            end
            root_reg        <= merkle_root;
        end
    end
    
    // ============================================================
    // DEBUG STATUS REGISTER
    // ============================================================
    always_comb begin
        debug_status = 32'b0;

        debug_status[4:0]   = state;
        debug_status[6:5]   = mode;
        debug_status[12:7]  = layer_cnt[5:0];

        debug_status[13]    = prfmsg_busy;
        debug_status[14]    = prfmsg_done;
        debug_status[15]    = hashmsg_busy;
        debug_status[16]    = hashmsg_done;
        debug_status[17]    = fors_busy;
        debug_status[18]    = fors_done;
        debug_status[19]    = merkle_busy;
        debug_status[20]    = merkle_done;
        debug_status[21]    = dp_busy;
        debug_status[22]    = dp_done;
        debug_status[23]    = msg_ready;

        debug_status[26:24] = stream_sig_type;
        debug_status[27]    = stream_sig_valid;
        debug_status[28]    = top_sig_in_ready;
        debug_status[29]    = top_sig_in_valid;
        debug_status[30]    = top_auth_req_valid;
        debug_status[31]    = top_auth_resp_valid;
    end

    assign sk_out = {sk_seed, sk_prf, pub_seed, root_reg};
    assign pk_out = {pub_seed, root_reg};

endmodule
