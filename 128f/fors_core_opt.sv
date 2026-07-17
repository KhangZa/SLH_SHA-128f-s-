//STREAM SK AUTH PATH
module fors_core_opt
#(
    parameter int N = 16,
    parameter int FORS_TREES = 33,
    parameter int FORS_HEIGHT = 6,
    parameter int DIGEST_BITS = FORS_TREES * FORS_HEIGHT,
    parameter int FORS_MSG_BYTES = (DIGEST_BITS+7)/8,
    parameter int ADDR_WIDTH = 256,
    parameter int AUTH_PATH_W = N*8*FORS_HEIGHT
)
(

    input  logic                           clk,
    input  logic                           rst_n,

    // Control FORS
    input  logic                           start,               // pulse kích hoạt
    input  logic                           is_sign,             // 1 = sign (treehash_x1), 0 = verify (compute_root)
    output logic                           done,                // hoàn thành sign/verify
    output logic                           busy,                // đang xử lý

    // Common inputs
    input  logic [FORS_MSG_BYTES*8-1:0]    digest_in,        // 168-bit digest (message → indices)
    input  logic [N*8-1:0]                 pub_seed,
    input  logic [N*8-1:0]                 sk_seed,             // chỉ dùng khi sign

    // Address từ hypertree
    input  logic [7:0]                     c_addr_layer,
    input  logic [63:0]                    c_addr_tree,
    input  logic [31:0]                    c_addr_keypair,

    // Sign mode outputs
    output logic               sig_valid,
    output logic               sig_is_sk,
    output logic [7:0]         sig_tree,
    output logic [7:0]         sig_level,
    output logic [N*8-1:0]     sig_data,
    
    // Common output
    output logic [N*8-1:0]                 fors_pk,             // FORS public key (thash 14 roots)
    
    // Verify mode inputs
    input  logic               sig_sk_in_valid,
    output logic               sig_sk_in_ready,
    input  logic [8*N-1:0]     sig_sk_in_data,

    // Tree operation interface
    output logic                           tree_start,
    input  logic                           tree_done,
    input  logic                           tree_busy,

    output logic [8*N-1:0]                 tree_pub_seed,
    output logic [31:0]                    tree_leaf_idx,
    output logic [31:0]                    tree_idx_offset,
    output logic [31:0]                    tree_height,

    output logic [7:0]                     tree_c_addr_layer,
    output logic [63:0]                    tree_c_addr_tree,
    output logic [31:0]                    tree_c_addr_keypair,

    // gen_leaf handshake (treehash_x1 gọi fors_gen_leaf - sign mode)
    input  logic                           tree_gen_leaf_start,
    input  logic [31:0]                    tree_gen_leaf_idx,
    input  logic [ADDR_WIDTH-1:0]          tree_gen_leaf_addr,
    input  logic [7:0]                     tree_gen_leaf_addr_layer,
    input  logic [63:0]                    tree_gen_leaf_addr_tree,
    input  logic [31:0]                    tree_gen_leaf_addr_keypair,
    output logic                           tree_gen_leaf_done,
    output logic [N*8-1:0]                 tree_gen_leaf_out,

    // outputs from tree operation
    // outputs from tree operation
    input  logic [N*8-1:0]                 tree_root,

    // ─── Compute_root_128s interface (chỉ verify mode) ──────────────────────
    output logic                           compute_start,
    input  logic                           compute_done,
    input  logic                           compute_busy,
    input  logic [N*8-1:0]                 compute_root,
    input  logic                           compute_valid,
    
    output logic [N*8-1:0]                 compute_leaf,
    output logic [N*8-1:0]                 compute_pub_seed,
    output logic [31:0]                    compute_leaf_idx,
    output logic [31:0]                    compute_idx_offset,
    output logic [31:0]                    compute_tree_height,
    output logic [7:0]                     compute_c_addr_layer,
    output logic [63:0]                    compute_c_addr_tree,
    output logic [31:0]                    compute_c_addr_keypair,

    // ------------------------------------------------------------
    // PRF
    // ------------------------------------------------------------
    output logic               prf_start,
    input  logic               prf_ready,
    output logic [255:0]       prf_addr_in,
    input  logic [8*N-1:0]     prf_out,

    // ------------------------------------------------------------
    // THASH (streaming)
    // ------------------------------------------------------------
    output logic               thash_start,
    output logic [1:0]         thash_mode,
    input  logic               thash_busy,
    input  logic               thash_done,

    output logic               thash_in_valid,
    output logic               thash_in_last,
    output logic [8*N-1:0]     thash_in_block,
    
    output logic               thash_buf_we,
    output logic [5:0]         thash_buf_idx,
    output logic [8*N-1:0]     thash_buf_data,
    
    output logic [255:0]       thash_addr_in,
    input  logic [8*N-1:0]     thash_out,

    // ------------------------------------------------------------
    // FORS SET ADDR CORE
    // ------------------------------------------------------------
    output logic [7:0]         addr_tree_height,  // hashtree/FORS (type 2,3)
    output logic [31:0]        addr_tree_index,   // hashtree/FORS index (type 2,3)
    output logic [2:0]         addr_type,
    output logic [7:0]         addr_chain,
    output logic [7:0]         addr_hash,
    
    input  logic [255:0]       addr_out,

    output logic [7:0]         addr_layer,
    output logic [63:0]        addr_tree,
    output logic [31:0]        addr_keypair
);

    
    //========================================================================
    // Internal signals
    //========================================================================
    logic [$clog2(FORS_TREES)-1:0] tree_cnt;
    logic [31:0] idx_offset;
    logic last_tree;
    logic [31:0] indices [0:FORS_TREES-1];
    logic indices_valid;
    logic [8*N-1:0] sk_part;
    //FORS parameter
    localparam logic [1:0] ADDR_FORS     = 2'd3;
    localparam logic [2:0] ADDR_FORS_PK  = 3'd4;
    localparam logic [2:0] ADDR_FORS_PRF = 3'd6;
    
    // THASH MODE 0 -> 1 input block, MODE 1 -> 2 input block, MODE 2 -> 35 input block, MODE 3 -> 14 input block
    localparam logic [1:0] THASH_1 = 2'd0;
    localparam logic [1:0] THASH_2 = 2'd1;
    localparam logic [1:0] THASH_FORS = 2'd3;
    
    typedef enum logic [3:0] {
        IDLE,
        INIT,
        GEN_INDICES,
        
        LOOP_INIT,
        
        GEN_SK, //SIGN mode
        
        SK_TO_LEAF_REQ,  //Verify mode
        SK_TO_LEAF_INIT, 
        SK_TO_LEAF,
        
        START_TREE,
        RUN_TREE,
        NEXT_TREE,
        // LEAF -> PK
        PK_HASH_INIT,
        PK_HASH_STREAM,
        PK_HASH_DONE,
        DONE
    } state_t;
    
    state_t state, next_state;
    
    assign last_tree = (tree_cnt == FORS_TREES-1);
    
    //========================================================================
    // Lưu ý quan trọng về kết nối
    //========================================================================
    // - gen_prf_* và gen_thash_* sẽ được dùng trong mux nội bộ fors_core
    //   (ưu tiên gen_leaf > tree_op > final/sk_part)
    // - gen_addr_* và gen_addr_out chỉ dùng nội bộ fors_gen_leaf
    //   (không mux ra ngoài, không share với final thash hay tree op)
    // - Final thash dùng addr_* và addr_out riêng (FORSPK)
    // - tree op (treehash_x1 / compute_root) dùng tree_addr_out riêng
 
    // PRF share wires
    logic                          prf_start_gen_leaf;        // từ fors_gen_leaf
    logic [ADDR_WIDTH-1:0]         prf_addr_in_gen_leaf;
    
    logic                          prf_start_state_gen_sk;    // từ state GEN_SK (sign)
    logic [ADDR_WIDTH-1:0]         prf_addr_in_state_gen_sk;
    
    // THASH share wires
    logic                          thash_start_gen_leaf;      // từ fors_gen_leaf
    logic [1:0]                    thash_mode_gen_leaf;
    logic                          thash_in_valid_gen_leaf;
    logic                          thash_in_last_gen_leaf;
    logic [N*8-1:0]                thash_in_block_gen_leaf;
    logic [ADDR_WIDTH-1:0]         thash_addr_in_gen_leaf;

    logic                          thash_start_state_sk_to_leaf;  // từ state SK_TO_LEAF
    logic                          thash_in_valid_state_sk_to_leaf;
    logic                          thash_in_last_state_sk_to_leaf;
    logic [N*8-1:0]                thash_in_block_state_sk_to_leaf;
    logic [ADDR_WIDTH-1:0]         thash_addr_in_state_sk_to_leaf;
    
    logic                          thash_start_state_pk_hash;  // từ state PK_HASH_*
    logic                          thash_busy_state_pk_hash;
    logic                          thash_in_valid_state_pk_hash;
    logic                          thash_in_last_state_pk_hash;
    logic [N*8-1:0]                thash_in_block_state_pk_hash;
    logic [ADDR_WIDTH-1:0]         thash_addr_in_state_pk_hash;
    
    //========================================================================
    // Sub-modules
    //========================================================================
    
    // 1. message_to_fors_indices (tạo indices từ digest)
    logic indices_start;
    
    message_to_fors_indices #(
        .FORS_TREES     (FORS_TREES),
        .FORS_HEIGHT    (FORS_HEIGHT),
        .INDEX_WIDTH    (32)
    ) u_indices (
        .clk            (clk),
        .rst_n          (rst_n),
        .start          (indices_start),
        .digest         (digest_in),
        .indices        (indices),
        .valid          (indices_valid),
        .busy           () // not used
    );
    
    // 2. fors_gen_leaf (nội bộ - chỉ dùng khi sign, treehash_x1 gọi)
    logic gen_leaf_start_int;
    logic gen_leaf_done;
    logic [N*8-1:0] gen_leaf_out_int;
    
    // Wire addr core    
    logic [7:0]                    gen_addr_layer;
    logic [63:0]                   gen_addr_tree;
    logic [31:0]                   gen_addr_keypair;
    logic [2:0]                    gen_addr_type;
    logic [7:0]                    gen_addr_chain;
    logic [7:0]                    gen_addr_hash;
    logic [7:0]                    gen_addr_tree_height;
    logic [31:0]                   gen_addr_tree_index;
    logic [ADDR_WIDTH-1:0]         gen_addr_out;  // addr_out RIÊNG cho gen_leaf
    
    fors_gen_leaf #(
        .N (N)
    ) u_gen_leaf (
        .clk                   (clk),
        .rst_n                 (rst_n),
        .start                 (tree_gen_leaf_start),
        .addr_idx              (tree_gen_leaf_idx),
        .done                  (gen_leaf_done),

        .c_addr_layer          (tree_gen_leaf_addr_layer),
        .c_addr_tree           (tree_gen_leaf_addr_tree),
        .c_addr_keypair        (tree_gen_leaf_addr_keypair),

        // Addr RIÊNG (không share với final thash hay tree op)
        .addr_layer            (gen_addr_layer),
        .addr_tree             (gen_addr_tree),
        .addr_keypair          (gen_addr_keypair),
        .addr_type             (gen_addr_type),
        .addr_chain            (gen_addr_chain),
        .addr_hash             (gen_addr_hash),
        .addr_tree_height      (gen_addr_tree_height),
        .addr_tree_index       (gen_addr_tree_index),
        .addr_out              (gen_addr_out),
    
        // ================================================================
        // PRF share (từ fors_gen_leaf)
        // ================================================================
        .prf_start              (prf_start_gen_leaf),
        .prf_ready              (prf_ready),
        .prf_addr_in            (prf_addr_in_gen_leaf),
        .prf_out                (prf_out),
        
        // ================================================================
        // THASH share (từ fors_gen_leaf)
        // ================================================================
        .thash_start            (thash_start_gen_leaf),
        .thash_mode             (thash_mode_gen_leaf),
        .thash_in_valid         (thash_in_valid_gen_leaf),
        .thash_in_last          (thash_in_last_gen_leaf),
        .thash_in_block         (thash_in_block_gen_leaf),
        .thash_addr_in          (thash_addr_in_gen_leaf),
        .thash_done             (thash_done),
        .thash_busy             (thash_busy),
        .thash_out              (thash_out),

        .leaf_out               (tree_gen_leaf_out)
    );
    
    // 3. addr_core RIÊNG nội bộ cho fors_gen_leaf (không share với ai)
    addr_core u_gen_leaf_addr_core (
        .layer         (gen_addr_layer),
        .tree          (gen_addr_tree),
        .keypair       (gen_addr_keypair),
        .addr_type     (gen_addr_type),
        .chain         (gen_addr_chain),
        .hash          (gen_addr_hash),
        .tree_height   (gen_addr_tree_height),
        .tree_index    (gen_addr_tree_index),
        .addr_out      (gen_addr_out)
    );
    

    // MUX SEL 
    logic gen_leaf_active;
    
   // Mux PRF output (ưu tiên gen_leaf > state GEN_SK)
    always_comb begin
        if (gen_leaf_active) begin
            prf_start     = prf_start_gen_leaf;
            prf_addr_in   = prf_addr_in_gen_leaf;
        end
        else if (state == GEN_SK && is_sign) begin
            prf_start     = prf_start_state_gen_sk;
            prf_addr_in   = prf_addr_in_state_gen_sk;
        end
        else begin
            prf_start     = 1'b0;
            prf_addr_in   = '0;
        end
    end
    
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n)
            gen_leaf_active <= 1'b0;
        else begin
            if (gen_leaf_start_int)
                gen_leaf_active <= 1'b1;
            else if (gen_leaf_done)
                gen_leaf_active <= 1'b0;
        end
    end

    always_comb begin
        // ==========================================================
        // DEFAULT (tránh latch)
        // ==========================================================
        thash_start     = 1'b0;
        thash_mode      = '0;
        thash_in_valid  = 1'b0;
        thash_in_last   = 1'b0;
        thash_in_block  = '0;
        thash_addr_in   = '0;
    
        // ==========================================================
        // PRIORITY MUX
        // ==========================================================
        if (gen_leaf_active) begin
            thash_start     = thash_start_gen_leaf;
            thash_mode      = thash_mode_gen_leaf;
            thash_in_valid  = thash_in_valid_gen_leaf;
            thash_in_last   = thash_in_last_gen_leaf;
            thash_in_block  = thash_in_block_gen_leaf;
            thash_addr_in   = thash_addr_in_gen_leaf;
        end
    
        else if (state == SK_TO_LEAF_INIT || state == SK_TO_LEAF) begin
            thash_start     = thash_start_state_sk_to_leaf;
            thash_mode      = 2'd0;
            thash_in_valid  = thash_in_valid_state_sk_to_leaf;
            thash_in_last   = thash_in_last_state_sk_to_leaf;
            thash_in_block  = thash_in_block_state_sk_to_leaf;
            thash_addr_in   = thash_addr_in_state_sk_to_leaf;
        end
    
        else if (state == PK_HASH_INIT || state == PK_HASH_STREAM || state == PK_HASH_DONE) begin
            thash_start     = thash_start_state_pk_hash;
            thash_mode      = THASH_FORS;
            thash_in_valid  = thash_in_valid_state_pk_hash;
            thash_in_last   = thash_in_last_state_pk_hash;
            thash_in_block  = thash_in_block_state_pk_hash;
            thash_addr_in   = thash_addr_in_state_pk_hash;
            // XÓA dòng thash_busy_state_pk_hash = thash_busy; ở đây
        end
    end
    //========================================================================
    // FSM & logic điều khiển (tách 3 phần chuẩn)
    //========================================================================
    always_ff @(posedge clk or negedge rst_n) begin : fsm_state_reg
        if (!rst_n) begin
            state <= IDLE;
        end else begin
            state <= next_state;
        end
    end
    //========================================================================
    // FSM - Phần 1: FSM STATE TRANSITION (tính next_state + điều khiển tức thời)
    //========================================================================
    always_comb begin : fsm_state_transition
        next_state = state;
        
        case (state)
            IDLE: begin
                if (start) begin
                    next_state = INIT;
                end
            end
    
            INIT: begin
                next_state = GEN_INDICES;
            end
    
            GEN_INDICES: begin
                if (indices_valid) begin
                    next_state = LOOP_INIT;
                end
            end
            
            LOOP_INIT: begin
                next_state = is_sign ? GEN_SK : SK_TO_LEAF_REQ;
            end
            
            GEN_SK: begin
                if (prf_ready) begin
                    next_state = START_TREE;
                end
            end
            
            SK_TO_LEAF_REQ: begin
                if (sig_sk_in_valid) begin
                    next_state = SK_TO_LEAF_INIT;
                end
            end

            SK_TO_LEAF_INIT: begin
                next_state = SK_TO_LEAF;
            end
            
            SK_TO_LEAF: begin
                // Chờ thash hoàn tất để tính leaf từ sk (verify only)
                if (thash_done) begin
                    next_state = START_TREE;
                end
            end
    
            START_TREE: begin
                next_state = RUN_TREE;
            end

            RUN_TREE: begin
                if(tree_done || compute_done)
                    next_state = NEXT_TREE;
            end

            NEXT_TREE: begin
                if (last_tree) begin
                    next_state = PK_HASH_INIT;
                end else begin
                    next_state = LOOP_INIT;
                end
            end
    
            PK_HASH_INIT: begin
                next_state = PK_HASH_STREAM;
            end
            
            PK_HASH_STREAM: begin
                next_state = PK_HASH_DONE;
            end
            
            PK_HASH_DONE: begin
                if (thash_done) begin
                    next_state = DONE;
                end
            end
    
            DONE: begin
                next_state = IDLE;
            end
    
            default: begin
                next_state = IDLE;
            end
        endcase
    end
    
    //========================================================================
    // FSM - Phần 2: FSM CONTROL LOGIC (điều khiển tài nguyên share: prf & thash)
    //========================================================================
    always_comb begin : fsm_control_logic
        
        tree_start     = 1'b0;
        compute_start  = 1'b0;
        gen_leaf_start_int = tree_gen_leaf_start;  // handshake với treehash_x1 (sign)
        sig_sk_in_ready = 1'b0;
        
        if (state == SK_TO_LEAF_REQ) begin
            sig_sk_in_ready = 1'b1;
        end
        
        prf_start_state_gen_sk = 1'b0;
        prf_addr_in_state_gen_sk = '0;
        
        thash_start_state_sk_to_leaf = 1'b0;
        thash_in_valid_state_sk_to_leaf = 1'b0;
        thash_in_last_state_sk_to_leaf = 1'b0;
        thash_in_block_state_sk_to_leaf = '0;
        thash_addr_in_state_sk_to_leaf = '0;
        
        thash_start_state_pk_hash = 1'b0;
        thash_in_valid_state_pk_hash = 1'b0;
        thash_in_last_state_pk_hash = 1'b0;
        thash_in_block_state_pk_hash = '0;
        thash_addr_in_state_pk_hash = '0;

        // THÊM GIÁ TRỊ MẶC ĐỊNH Ở ĐÂY ĐỂ TRÁNH LATCH
        thash_busy_state_pk_hash = 1'b0;

        indices_start = 1'b0;
        
        addr_layer   = c_addr_layer;
        addr_tree    = c_addr_tree;
        addr_keypair = c_addr_keypair;
        addr_type  = ADDR_FORS_PRF;
        addr_tree_height = '0;
        addr_tree_index = '0;
    
        case (state)
            IDLE: begin
                addr_layer   = c_addr_layer;
                addr_tree    = c_addr_tree;
                addr_keypair = c_addr_keypair;
                addr_type  = ADDR_FORS_PRF;
            end
    
            INIT: begin
               
            end
    
            GEN_INDICES: begin
                indices_start = 1'b1;
            end
            
            LOOP_INIT: begin
                prf_start_state_gen_sk = 1'b0;
            end
            
            GEN_SK: begin
                if (is_sign) begin
                    addr_type = ADDR_FORS_PRF;
                    addr_tree_height = 'b0;
                    addr_tree_index = indices[tree_cnt] + idx_offset;
                    prf_addr_in_state_gen_sk = addr_out;
                    prf_start_state_gen_sk = 1'b1;
                end
            end
            
            SK_TO_LEAF_REQ: begin
                addr_type = ADDR_FORS;
                addr_tree_height = 'b0;
                addr_tree_index = indices[tree_cnt] + idx_offset;
            end

            SK_TO_LEAF_INIT: begin
                //FORS set addr
                addr_type = ADDR_FORS; // MUST BE ADDR_FORS (FORSTREE), NOT FORSPRF!
                addr_tree_height = 'b0;
                addr_tree_index = indices[tree_cnt] + idx_offset;
                
                thash_addr_in_state_sk_to_leaf = addr_out;
                thash_start_state_sk_to_leaf = 1'b1;
                thash_in_valid_state_sk_to_leaf = 1'b1;
                thash_in_last_state_sk_to_leaf = 1'b0;
            end
            
            SK_TO_LEAF: begin
                addr_type = ADDR_FORS;
                addr_tree_height = 'b0;
                addr_tree_index = indices[tree_cnt] + idx_offset;
                thash_addr_in_state_sk_to_leaf = addr_out;
                
                thash_in_valid_state_sk_to_leaf = 1'b1;
                thash_in_last_state_sk_to_leaf = 1'b1;
                thash_in_block_state_sk_to_leaf = sk_part;
            end
    
            START_TREE: begin
                if (is_sign) begin
                    if (!tree_busy) begin
                        tree_start = 1'b1;     // kích hoạt treehash_x1
                        addr_type = ADDR_FORS;
                        prf_start_state_gen_sk = 1'b0;
                    end
                end else begin
                    if(!compute_busy) begin
                        compute_start = 1'b1;  // kích hoạt compute_root_128s
                        addr_type = ADDR_FORS;
                        prf_start_state_gen_sk = 1'b0;
                    end
                end
            end
    
            PK_HASH_INIT: begin
                addr_type  = ADDR_FORS_PK;
                thash_addr_in_state_pk_hash = addr_out;
                thash_start_state_pk_hash = 1'b1;
            end
            
            PK_HASH_STREAM: begin
                addr_type  = ADDR_FORS_PK;
                thash_addr_in_state_pk_hash = addr_out;
                thash_start_state_pk_hash = 1'b1;
                thash_busy_state_pk_hash = thash_busy; // ĐƯỢC PHÉP GIỮ Ở ĐÂY VÌ ĐÃ CÓ MẶC ĐỊNH
            end
    
            PK_HASH_DONE: begin
                addr_type  = ADDR_FORS_PK;
                thash_addr_in_state_pk_hash = addr_out;
                thash_start_state_pk_hash = 1'b0;
                thash_in_valid_state_pk_hash = 1'b0;
            end
    
            default: begin
                
            end
        endcase
    end
    
    //========================================================================
    // FSM - Phần 3: FSM CONTROL DATA (cập nhật register & trạng thái)
    //========================================================================
    
    always_ff @(posedge clk or negedge rst_n) begin : fsm_control_data
        if (!rst_n) begin
            idx_offset          <= '0;
            tree_cnt            <= '0;
            
            done                <= 1'b0;
            busy                <= 1'b0;
            thash_buf_we <= 1'b0;
            thash_buf_idx <= 6'd0;
            thash_buf_data <= '0;
        end 
        else begin
            //--------------------------------------------------
            // FSM state-based update
            //--------------------------------------------------
            case (state)

                //--------------------------------------------------
                // SK_TO_LEAF_REQ
                //--------------------------------------------------
                SK_TO_LEAF_REQ: begin
                    if (sig_sk_in_valid) begin
                        sk_part <= sig_sk_in_data;
                    end
                end

                //--------------------------------------------------
                // GEN_INDICES
                //--------------------------------------------------
                GEN_INDICES: begin
                    if (indices_valid) begin
                        tree_cnt <= '0;
                    end
                end
                
                //--------------------------------------------------
                // LOOP FORS
                //--------------------------------------------------
                LOOP_INIT: begin
                    idx_offset <= tree_cnt << FORS_HEIGHT;
                end
                
                //--------------------------------------------------
                // SK_TO_LEAF (verify only)
                //--------------------------------------------------
                SK_TO_LEAF: begin
                    if (!is_sign && thash_done) begin
                        compute_leaf <= thash_out;
                    end
                end
                
                //--------------------------------------------------
                // NEXT_TREE
                //--------------------------------------------------
                NEXT_TREE: begin
                    if (!last_tree) begin
                        tree_cnt <= tree_cnt + 1;
                    end
                end

                //--------------------------------------------------
                // PK_HASH_DONE
                //--------------------------------------------------
                PK_HASH_DONE: begin
                    if (thash_done) begin
                        fors_pk <= thash_out;
                    end
                end
            endcase

            //--------------------------------------------------
            // Store roots from tree / compute
            //--------------------------------------------------
            if (tree_done || compute_done) begin
                thash_buf_we   <= 1'b1;
                thash_buf_idx  <= 6'd2 + 6'(tree_cnt);
                thash_buf_data <= is_sign ? tree_root : compute_root;
            end else begin
                thash_buf_we <= 1'b0;
            end

            //--------------------------------------------------
            // Busy / Done flags
            //--------------------------------------------------
            busy <= (state != IDLE && state != DONE);
            done <= (state == DONE);

        end
    end
    
   always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            sig_valid <= 1'b0;
            sig_is_sk <= 1'b0;
            sig_tree  <= '0;
            sig_level <= '0;
            sig_data  <= '0;
        end else begin
            sig_valid <= 1'b0;
    
            if (is_sign) begin
                if (state == GEN_SK && prf_ready) begin
                    sig_valid <= 1'b1;
                    sig_is_sk <= 1'b1;
                    sig_tree  <= tree_cnt;
                    sig_level <= '0;
                    sig_data  <= prf_out;
                end
            end
        end
    end
    
    //Addr field don't use
    assign addr_chain = 1'b0;
    assign addr_hash  = 1'b0;
    // Pass-through compute operation
    // Pass-through compute operation
    
    assign compute_pub_seed = pub_seed;
    assign compute_leaf_idx = indices[tree_cnt];
    assign compute_idx_offset = idx_offset;
    assign compute_tree_height = FORS_HEIGHT;
    assign compute_c_addr_layer = c_addr_layer;
    assign compute_c_addr_tree = c_addr_tree;
    assign compute_c_addr_keypair = c_addr_keypair;
    
    // Pass-through tree operation
    assign tree_pub_seed = pub_seed;
    assign tree_leaf_idx = indices[tree_cnt];
    assign tree_idx_offset = idx_offset; //tree_cnt * (32'd1 << FORS_HEIGHT);
    assign tree_height = FORS_HEIGHT;
    assign tree_c_addr_layer = c_addr_layer;
    assign tree_c_addr_tree = c_addr_tree;
    assign tree_c_addr_keypair = c_addr_keypair;

    assign tree_gen_leaf_done = gen_leaf_done;
    assign gen_leaf_out_int = tree_gen_leaf_out;

endmodule