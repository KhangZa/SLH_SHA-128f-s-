module datapath_opt #(
    // ===== CORE =====
    parameter int N           = 16,
    parameter int ADDR_WIDTH  = 256,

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
    // ===== COMPUTE ROOT =====
    //parameter int COMPUTE_MAX_HEIGHT = 12,

    // ===== HASH MESSAGE =====
    parameter int MGF_OUT_LEN = 34,

    // ===== DERIVED =====
    parameter int AUTH_PATH_MERKLE = N*8*TREE_HEIGHT,
    parameter int AUTH_PATH_FORS   = N*8*FORS_HEIGHT,
    parameter int AUTH_PATH_W      = N*8*FORS_HEIGHT //+ WOTS_LEN*N*8
)(
    input  logic clk,
    input  logic rst_n,

    // CONTROL
    input  logic start,
    output logic done,
    output logic busy,
    input  logic [1:0]  mode,   // 0=KEYGEN, 1=SIGN, 2=VERIFY
    // KEY INPUT
    input  logic [8*N-1:0] sk_seed,
    input  logic [8*N-1:0] pub_seed,
    input  logic [8*N-1:0] sk_prf,
    //ADDR from top
    input  logic [7:0]     c_addr_layer,
    input  logic [63:0]    c_addr_tree,
    input  logic [31:0]    c_addr_keypair,
    input  logic [8*N-1:0]         message_digest,
    // Control MERKLE
    input  logic merkle_start,
    output logic merkle_done,
    output logic merkle_busy,

    input  logic [7:0]                      merkle_c_addr_layer,
    input  logic [63:0]                     merkle_c_addr_tree,
    input  logic [31:0]                     merkle_c_addr_keypair,

    input  logic [31:0]                     merkle_leaf_idx,
    output logic [8*N-1:0]                  merkle_root,
    
    //PRF MESSAGE
    input  logic         prfmsg_start,
    output logic         prfmsg_busy,
    output logic         prfmsg_done,

    input  logic [N*8-1:0] opt_rand,
    output logic [N*8-1:0] R_out,
    input  logic [N*8-1:0] R_in,
    //HASH MESSAGE
    // Inputs
    input  logic hashmsg_start,
    output logic hashmsg_busy,
    output logic hashmsg_done,
        
    output logic [63:0] tree,
    output logic [31:0] leaf_idx,
    //input  logic [127:0] R,
    input  logic [127:0] pk_root,

    input  logic [7:0]   msg,
    input  logic         msg_valid,
    input  logic         msg_last,
    input  logic [31:0]  msg_len,
    output logic         msg_ready,

    // Control FORS
    input  logic                           fors_start,               // pulse kích hoạt
    //input  logic                           fors_is_sign,             // 1 = sign (treehash_x1), 0 = verify (compute_root)
    output logic                           fors_done,                // hoàn thành sign/verify
    output logic                           fors_busy,                // đang xử lý

    // Address từ hypertree
    input  logic [7:0]                     fors_c_addr_layer,
    input  logic [63:0]                    fors_c_addr_tree,
    input  logic [31:0]                    fors_c_addr_keypair,

    // Sign mode outputs
    // MERKLE SIGN STREAM
    // ============================================================
    
    // unified signature stream
    // output logic               sig_valid,
    // output logic               sig_is_wots,
    // output logic [7:0]         sig_level,
    // output logic [8*N-1:0]     sig_data,
    
    // ============================================================
    // UNIFIED SIGNATURE STREAM (NEW - DIRECT ROUTING FOR TESTING)
    // ============================================================
    output logic               stream_sig_valid,
    output logic [2:0]         stream_sig_type,  // 0: WOTS, 1: MERKLE_AUTH, 2: FORS_SK, 3: FORS_AUTH
    output logic [7:0]         stream_sig_idx,   // Chain Index (WOTS) or Tree Index (FORS)
    output logic [7:0]         stream_sig_level, // Height level in tree
    output logic [8*N-1:0]     stream_sig_data,

    // Common output
    output logic [N*8-1:0]                 fors_pk,             // FORS public key (thash 14 roots)
    
    // Verify mode inputs
        // Verify mode inputs (STREAMING)
    input  logic                    top_sig_in_valid,
    output logic                    top_sig_in_ready,
    input  logic [8*N-1:0]          top_sig_in_data,
    
    // Auth Path Request/Resp (RAM Fetch - dùng Verify Mode)
    output logic                    top_auth_req_valid,
    output logic [7:0]              top_auth_req_level,
    input  logic                    top_auth_resp_valid,
    input  logic [N*8-1:0]          top_auth_resp_data
);

    

    localparam MODE_KEYGEN = 0;
    localparam MODE_SIGN   = 1;
    localparam MODE_VERIFY = 2;
    
    //SIGN STREAM DATA
    logic               wots_sig_valid;
    logic [7:0]         wots_sig_chain;
    logic [8*N-1:0]     wots_sig_data;
    logic               tree_auth_path_valid;
    logic [7:0]         tree_auth_path_level;
    logic [8*N-1:0]     tree_auth_path_data;
    
    // ---------------- FORS SIG EXTRACT ----------------
    logic               fors_sig_valid;
    logic               fors_sig_is_sk;
    logic [7:0]         fors_sig_tree;
    logic [7:0]         fors_sig_level;
    logic [8*N-1:0]     fors_sig_data;

    // ---------------- MERKLE AUTH STREAM ----------------
    logic               merkle_tree_auth_valid;
    logic [7:0]         merkle_tree_auth_level;
    logic [8*N-1:0]     merkle_tree_auth_data;
    
    
    // ---------------- FORS AUTH STREAM ----------------
    logic               fors_tree_auth_valid;
    logic [7:0]         fors_tree_auth_level;
    logic [8*N-1:0]     fors_tree_auth_data;
    
    // =====================
    // MERKLE WIRE
    // =====================
    logic [1:0]  merkle_mode;
    // // MERKLE OUTPUT
    // logic [8*N-1:0] merkle_root;
    
    // ARRAY SIGN DATA REMOVED
    
    logic        merkle_tree_start;
    logic        merkle_tree_done;
    logic        merkle_tree_busy;
 
    logic [31:0] merkle_tree_leaf_idx;
    logic [31:0] merkle_tree_idx_offset;
    logic [31:0]  merkle_tree_height;
    
    logic [7:0]  merkle_tree_c_addr_layer;
    logic [63:0] merkle_tree_c_addr_tree;
    logic [31:0] merkle_tree_c_addr_keypair;
    
    // gen leaf
    logic        merkle_tree_gen_leaf_start;
    logic [31:0] merkle_tree_gen_leaf_idx;
    logic [ADDR_WIDTH-1:0] merkle_tree_gen_leaf_addr;
    
    logic        merkle_tree_gen_leaf_done;
    logic [8*N-1:0] merkle_tree_gen_leaf_out;
    
    logic [7:0]  merkle_tree_gen_leaf_addr_layer;
    logic [63:0] merkle_tree_gen_leaf_addr_tree;
    logic [31:0] merkle_tree_gen_leaf_addr_keypair;
    
    // output
    logic [8*N-1:0] merkle_tree_root;
    logic        merkle_compute_start;
    logic        merkle_compute_done;
    logic [8*N-1:0] merkle_compute_root_node;
    
    logic [8*N-1:0] merkle_compute_leaf;
    logic        merkle_compute_valid;
    
    logic [31:0] merkle_compute_leaf_idx;
    logic [31:0] merkle_compute_idx_offset;
    logic [31:0]  merkle_compute_tree_height;
    
    logic [7:0]  merkle_compute_c_addr_layer;
    logic [63:0] merkle_compute_c_addr_tree;
    logic [31:0] merkle_compute_c_addr_keypair;

    // =====================
    // MERKLE WIRE END
    // =====================
    logic        cl_start;
    logic        cl_busy;
    logic        cl_done;
    logic [8*N-1:0] cl_msg;
    logic [7:0]  cl_lengths [0:WOTS_LEN-1];

    logic        tree_start;
    logic        tree_done;
    logic        tree_busy;

    logic [31:0]            tree_leaf_idx;
    logic [31:0]            tree_idx_offset;
    logic [31:0]            tree_height;
    logic [7:0]             tree_c_addr_layer;
    logic [63:0]            tree_c_addr_tree;
    logic [31:0]            tree_c_addr_keypair;

    logic        tree_gen_leaf_start;
    logic [31:0] tree_gen_leaf_idx;
    logic [ADDR_WIDTH-1:0] tree_gen_leaf_addr;
    logic [7:0]  tree_gen_leaf_addr_layer;
    logic [63:0] tree_gen_leaf_addr_tree;
    logic [31:0] tree_gen_leaf_addr_keypair;
    logic        tree_gen_leaf_done;
    logic [N*8-1:0] tree_gen_leaf_out;

    logic [N*8-1:0]         tree_root;
    logic [8*N-1:0] tree_auth_path [0:FORS_HEIGHT-1];
    
    logic [7:0] tree_addr_layer;
    logic [63:0] tree_addr_tree;
    logic [31:0] tree_addr_keypair;
    logic [2:0] tree_addr_type;
    logic [7:0] tree_addr_tree_height;
    logic [31:0] tree_addr_tree_index;
    logic [ADDR_WIDTH-1:0] tree_addr_out;

    logic        wots_start;
    logic [1:0]  wots_mode;
    logic        wots_done;
    logic [7:0]  wots_msg [0:WOTS_LEN-1];
    logic [7:0]  wots_c_addr_layer;
    logic [63:0] wots_c_addr_tree;
    logic [31:0] wots_c_addr_keypair;
    logic [31:0] wots_leaf_idx;
    logic        wots_leaf_valid;
    logic [8*N-1:0] wots_leaf_out;
   
    logic [7:0] wots_addr_layer;
    logic [63:0] wots_addr_tree;
    logic [31:0] wots_addr_keypair;
    logic [2:0] wots_addr_type;
    logic [7:0] wots_addr_chain;
    logic [7:0] wots_addr_hash;
    logic [7:0] wots_addr_tree_height;
    logic [31:0] wots_addr_tree_index;
    logic [ADDR_WIDTH-1:0] wots_addr_out;
    
    // ===== compute_root wires =====
    logic                        compute_start;
    logic                        compute_done;
    logic                        compute_busy;
    logic [N*8-1:0]              compute_root;
    
    logic [N*8-1:0]              compute_leaf;
    logic [8*N-1:0]              compute_auth_path [0:FORS_HEIGHT-1];

    logic [31:0]                 compute_leaf_idx;
    logic [31:0]                 compute_idx_offset;
    logic [31:0]                 compute_tree_height;
    logic [7:0]                  compute_c_addr_layer;
    logic [63:0]                 compute_c_addr_tree;
    logic [31:0]                 compute_c_addr_keypair;
    
    logic [7:0]   root_addr_layer;
    logic [63:0]  root_addr_tree;
    logic [31:0]  root_addr_keypair;
    logic [2:0]   root_addr_type;
    logic [7:0]   root_addr_height;
    logic [31:0]  root_addr_index;
    logic [255:0] root_addr_out;
    
    // ===== THASH (compute_root) =====
    logic        root_thash_start;
    logic [1:0]  root_thash_mode;
    logic        root_thash_in_valid;
    logic        root_thash_in_last;
    logic [8*N-1:0] root_thash_in_block;
    logic [255:0]   root_thash_addr_in;
    
    logic        root_thash_done;
    logic        root_thash_busy;
    logic        root_thash_out_seed_done;
    logic [8*N-1:0] root_thash_out;
    

    // ===== prf global =====
    logic prf_sha_start;
    logic prf_sha_next;
    logic [511:0] prf_sha_block;
    logic prf_sha_ready;
    logic [255:0] prf_sha_digest;
    logic prf_sha_digest_valid;

    logic wots_thash_start;
    logic [1:0] wots_thash_mode;
    logic wots_thash_busy;
    logic wots_thash_done;
    logic wots_thash_in_valid;
    logic wots_thash_in_last;
    logic [8*N-1:0] wots_thash_in_block;
    logic wots_thash_out_seed_done;
    logic [255:0]   wots_thash_addr_in;
    logic [8*N-1:0] wots_thash_pub_seed;
    logic [8*N-1:0] wots_thash_out;
    
    // THASH (Direct Buffer Write)
    logic           wots_thash_buf_we;
    logic [5:0]     wots_thash_buf_idx;
    logic [8*N-1:0] wots_thash_buf_data;

    logic thash_tree_start;
    logic [1:0] thash_tree_mode;
    logic thash_tree_busy;
    logic thash_tree_done;
    logic thash_tree_in_valid;
    logic thash_tree_in_last;
    logic [8*N-1:0] thash_tree_in_block;
    logic thash_tree_out_seed_done;

    logic [255:0]   thash_tree_addr_in;
    logic [8*N-1:0] thash_tree_out;
    
    logic wots_prf_start;
    logic wots_prf_ready;
    logic [255:0] wots_prf_addr_in;
    logic [8*N-1:0] wots_prf_out;

    //FORS signal
    logic        fors_is_sign;  // 1 = sign (treehash_x1), 0 = verify (compute_root)

    // logic        fors_start;
    // logic        fors_done;
    // logic        fors_busy;
    
    // logic [8*N-1:0] fors_pk;
    
    
    logic        fors_tree_start;
    logic        fors_tree_done;
    logic        fors_tree_busy;

    
    logic [31:0] fors_tree_leaf_idx;
    logic [31:0] fors_tree_idx_offset;
    logic [7:0]  fors_tree_height;
    
    logic [7:0]  fors_tree_c_addr_layer;
    logic [63:0] fors_tree_c_addr_tree;
    logic [31:0] fors_tree_c_addr_keypair;
    
    // gen leaf
    logic        fors_tree_gen_leaf_start;
    logic [31:0] fors_tree_gen_leaf_idx;
    logic [ADDR_WIDTH-1:0] fors_tree_gen_leaf_addr;
    
    logic        fors_tree_gen_leaf_done;
    logic [8*N-1:0] fors_tree_gen_leaf_out;
    
    logic [7:0]  fors_tree_gen_leaf_addr_layer;
    logic [63:0] fors_tree_gen_leaf_addr_tree;
    logic [31:0] fors_tree_gen_leaf_addr_keypair;
    
    // output
    logic [8*N-1:0] fors_tree_root;
    logic [AUTH_PATH_W-1:0] fors_tree_auth_path;
    
    logic        fors_compute_start;
    logic        fors_compute_done;
    
    logic [8*N-1:0] fors_compute_root;
    
    logic [8*N-1:0] fors_compute_leaf;
    logic [AUTH_PATH_W-1:0] fors_compute_auth_path;
    
    logic [31:0] fors_compute_leaf_idx;
    logic [31:0] fors_compute_idx_offset;
    logic [31:0]  fors_compute_tree_height;
    
    logic [7:0]  fors_compute_c_addr_layer;
    logic [63:0] fors_compute_c_addr_tree;
    logic [31:0] fors_compute_c_addr_keypair;
    
    // PRF
    logic        fors_prf_start;
    logic        fors_prf_ready;
    logic [8*N-1:0] fors_prf_sk_seed;
    logic [ADDR_WIDTH-1:0] fors_prf_addr_in;
    logic [8*N-1:0] fors_prf_out;
    
    // THASH
    logic        fors_thash_start;
    logic [1:0]  fors_thash_mode;
    
    logic        fors_thash_in_valid;
    logic        fors_thash_in_last;
    logic [8*N-1:0] fors_thash_in_block;

    logic [ADDR_WIDTH-1:0] fors_thash_addr_in;
    
    logic        fors_thash_done;
    logic        fors_thash_out_seed_done;
    logic [8*N-1:0] fors_thash_out;
    
    logic           fors_thash_buf_we;
    logic [5:0]     fors_thash_buf_idx;
    logic [8*N-1:0] fors_thash_buf_data;

    //ADDR FORS
    logic [31:0] fors_addr_tree_index;
    logic [7:0]  fors_addr_tree_height;
    logic [7:0]  fors_addr_layer;
    logic [63:0] fors_addr_tree;
    logic [31:0] fors_addr_keypair;
    logic [2:0]  fors_addr_type;
    logic [7:0]  fors_addr_chain;
    logic [7:0]  fors_addr_hash;
    logic [ADDR_WIDTH-1:0] fors_addr_out;
    
    //HASH MESSAGE signal
    logic         prfmsg_msg_ready;
    logic [8*N-1:0] prfmsg_R;
    logic [8*N-1:0] hash_msg_R;
    logic         hash_msg_ready;
    //logic [127:0] R;
    logic [FORS_MSG_BYTES*8-1:0] hashmsg_digest;
    logic [63:0] hashmsg_tree;
    logic [31:0] hashmsg_leaf_idx;
    //SHA256
    logic         hashmsg_sha_init;
    logic         hashmsg_sha_next;
    logic [511:0] hashmsg_sha_block;
    logic         hashmsg_sha_ready;
    logic [255:0] hashmsg_sha_digest;
    logic         hashmsg_sha_digest_valid;


    // ============================================================
    // PRF_MSG <-> SHA interface
    // ============================================================
    logic         prfmsg_sha_init;
    logic         prfmsg_sha_next;
    logic [511:0] prfmsg_sha_block;
    logic         prfmsg_sha_ready;
    logic [255:0] prfmsg_sha_digest;
    logic         prfmsg_sha_digest_valid;

    // THASH GLOBAL
    // THASH <-> SHA
    logic          thash_sha_start;
    logic          thash_sha_next;
    logic          thash_sha_ready;
    logic [511:0]  thash_sha_block;
    logic [255:0]  thash_sha_digest;
    logic          thash_sha_digest_valid;
    
    //THASH CONTROL GLOBAL
    logic        thash_start;
    logic [1:0]  thash_mode;
    logic        thash_done;
    logic        thash_busy;
    
    logic        thash_in_valid;
    logic        thash_in_last;
    logic [8*N-1:0] thash_in_block;
    
    logic        thash_out_seed_done;
    logic [ADDR_WIDTH-1:0] thash_addr_in;
    logic [8*N-1:0] thash_out;
    
    
    logic [1:0] thash_owner; // 0: WOTS, 1: FORS, 2: Compute Root
    
    // ──────────────────────────────────────────────────────────────────────
    // Internal signals for datapath modules can be declared here
    // ──────────────────────────────────────────────────────────────────────
    
    // ------------------------------------------------------------
    logic compute_owner;
    logic compute_owner_next;
    // SIGNATURE STREAM ROUTING
    // ------------------------------------------------------------
    logic merkle_top_sig_in_valid, merkle_top_sig_in_ready;
    logic fors_top_sig_in_valid, fors_top_sig_in_ready;
    
    logic merkle_wots_sig_in_valid, merkle_wots_sig_in_ready;
    logic [8*N-1:0] merkle_wots_sig_in_data;

    assign merkle_top_sig_in_valid = (merkle_busy) ? top_sig_in_valid : 1'b0;
    assign fors_top_sig_in_valid   = (fors_busy) ? top_sig_in_valid : 1'b0;
    assign top_sig_in_ready = (merkle_busy) ? merkle_top_sig_in_ready :
                              (fors_busy) ? fors_top_sig_in_ready : 1'b0;

    logic        merkle_compute_auth_req_valid;
    logic [7:0]  merkle_compute_auth_req_level;
    logic        merkle_compute_auth_resp_valid;
    logic [N*8-1:0] merkle_compute_auth_resp_data;

    logic        fors_compute_auth_req_valid;
    logic [7:0]  fors_compute_auth_req_level;
    logic        fors_compute_auth_resp_valid;
    logic [N*8-1:0] fors_compute_auth_resp_data;

    logic        compute_auth_req_valid;
    logic [7:0]  compute_auth_req_level;
    logic        compute_auth_resp_valid;
    logic [N*8-1:0] compute_auth_resp_data;

    
    assign merkle_compute_auth_resp_valid = compute_owner ? compute_auth_resp_valid : 1'b0;
    assign merkle_compute_auth_resp_data  = compute_owner ? compute_auth_resp_data : '0;
    
    assign fors_compute_auth_resp_valid   = (~compute_owner) ? compute_auth_resp_valid : 1'b0;
    assign fors_compute_auth_resp_data    = (~compute_owner) ? compute_auth_resp_data : '0;

    // Output signature requests to Top-level RAM fetch (verify only)
    assign top_auth_req_valid = compute_auth_req_valid;
    assign top_auth_req_level = compute_auth_req_level;
    assign compute_auth_resp_valid = top_auth_resp_valid; // assuming RAM responds on top_auth_resp_valid
    assign compute_auth_resp_data  = top_auth_resp_data;

    assign merkle_mode = mode; // 0=KEYGEN,1=SIGN,2=VERIFY
    assign fors_is_sign = (mode == MODE_SIGN) ? 1'b1 : 1'b0; //mode=01 là sign, 10 là verify

    // ============================================================
    // PUB_STATE GENERATION (SHARED SHA256)
    // ============================================================
    typedef enum logic [1:0] {
        PUB_IDLE,
        PUB_HASH,
        PUB_DONE
    } pub_state_t;
    pub_state_t pub_st;

    logic         pub_sha_init;
    logic         pub_sha_next;
    logic [511:0] pub_sha_block;
    logic         pub_sha_ready;
    logic [255:0] pub_sha_digest;
    logic         pub_sha_digest_valid;
    logic [255:0] pub_state;

    assign pub_sha_block = { pub_seed, 384'b0 };

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            pub_st       <= PUB_IDLE;
            pub_state    <= '0;
            pub_sha_init <= 1'b0;
            pub_sha_next <= 1'b0;
            done         <= 1'b0;
        end else begin
            pub_sha_init <= 1'b0;
            pub_sha_next <= 1'b0;
            done         <= 1'b0;
            case (pub_st)
                PUB_IDLE: begin
                    if (start) begin
                        pub_st       <= PUB_HASH;
                        pub_sha_init <= 1'b1;
                        pub_sha_next <= 1'b1;
                    end
                end
                PUB_HASH: begin
                    if (pub_sha_digest_valid) begin
                        pub_state <= pub_sha_digest;
                        pub_st    <= PUB_DONE;
                        done      <= 1'b1;
                    end
                end
                PUB_DONE: begin
                    pub_st <= PUB_IDLE;
                end
            endcase
        end
    end

    assign busy = (pub_st != PUB_IDLE);

    // ──────────────────────────────────────────────────────────────────────
    // addr_core riêng biệt (không share)
    // ──────────────────────────────────────────────────────────────────────
    addr_core addr_treehash (
        .layer          (tree_addr_layer),
        .tree           (tree_addr_tree),
        .keypair        (tree_addr_keypair),
        .addr_type      (tree_addr_type),
        .chain          (8'd0),
        .hash           (8'd0),
        .tree_height    (tree_addr_tree_height),
        .tree_index     (tree_addr_tree_index),
        .addr_out       (tree_addr_out)
    );

    addr_core addr_wots (
        .layer          (wots_addr_layer),
        .tree           (wots_addr_tree),
        .keypair        (wots_addr_keypair),
        .addr_type      (wots_addr_type),
        .chain          (wots_addr_chain),
        .hash           (wots_addr_hash),
        .tree_height    (wots_addr_tree_height),
        .tree_index     (wots_addr_tree_index),
        .addr_out       (wots_addr_out)
    );

    addr_core addr_compute_root (
        .layer        (root_addr_layer),
        .tree         (root_addr_tree),
        .keypair      (root_addr_keypair),
        .addr_type    (root_addr_type),
        .chain        (8'd0),
        .hash         (8'd0),
        .tree_height  (root_addr_height),
        .tree_index   (root_addr_index),
        .addr_out     (root_addr_out)
    );

    addr_core addr_fors (
        .layer          (fors_addr_layer),
        .tree           (fors_addr_tree),
        .keypair        (fors_addr_keypair),
        .addr_type      (fors_addr_type),
        .chain          (fors_addr_chain),
        .hash           (fors_addr_hash),
        .tree_height    (fors_addr_tree_height),
        .tree_index     (fors_addr_tree_index),
        .addr_out       (fors_addr_out)
    );
    
    merkle_sopt #(
        .N              (N),
        .TREE_HEIGHT    (TREE_HEIGHT),
        .WOTS_W         (WOTS_W),
        .WOTS_LEN       (WOTS_LEN),
        .WOTS_BYTES     (WOTS_BYTES),
        .ADDR_WIDTH     (ADDR_WIDTH)
    ) merkle_opt (
        .clk                    (clk),
        .rst_n                  (rst_n),
        
        .start                  (merkle_start),
        .done                   (merkle_done),
        .busy                   (merkle_busy),
        .mode                   (merkle_mode),
        //Input merkle
        .message_digest         (message_digest),
        .pub_seed               (pub_seed),
        .sk_seed                (sk_seed),
        .leaf_idx               (merkle_leaf_idx),
        .c_addr_layer           (merkle_c_addr_layer),
        .c_addr_tree            (merkle_c_addr_tree),
        .c_addr_keypair         (merkle_c_addr_keypair),
        //Output merkle
        .root                   (merkle_root),

        //Sign and Verify

        // VERIFY STREAM
        .top_sig_in_valid       (merkle_top_sig_in_valid),
        .top_sig_in_ready       (merkle_top_sig_in_ready),
        .top_sig_in_data        (top_sig_in_data),
        
        .wots_sig_in_valid      (merkle_wots_sig_in_valid),
        .wots_sig_in_ready      (merkle_wots_sig_in_ready),
        .wots_sig_in_data       (merkle_wots_sig_in_data),
        
        .wots_sig_out_valid     (1'b0), // Not used at this level for now, wots_sig_valid outputs directly to unified stream
        .wots_sig_out_ready     (),
        .wots_sig_out_data      ('0),

        //Chain lengths
        .cl_start               (cl_start),
        .cl_busy                (cl_busy),
        .cl_done                (cl_done),
        .cl_msg                 (cl_msg),
        .cl_lengths             (cl_lengths),
        
        //treehash KEYGEN + SIGN
        .tree_start              (merkle_tree_start),
        .tree_done               (merkle_tree_done),
        .tree_busy               (tree_busy),

        .tree_pub_seed           (),
        .tree_leaf_idx           (merkle_tree_leaf_idx),
        .tree_idx_offset         (merkle_tree_idx_offset),
        .tree_height             (merkle_tree_height),

        .tree_c_addr_layer       (merkle_tree_c_addr_layer),
        .tree_c_addr_tree        (merkle_tree_c_addr_tree),
        .tree_c_addr_keypair     (merkle_tree_c_addr_keypair),

        .tree_gen_leaf_start     (merkle_tree_gen_leaf_start),
        .tree_gen_leaf_idx       (merkle_tree_gen_leaf_idx),
        .tree_gen_leaf_addr      (merkle_tree_gen_leaf_addr),

        .tree_gen_leaf_addr_layer   (merkle_tree_gen_leaf_addr_layer),
        .tree_gen_leaf_addr_tree    (merkle_tree_gen_leaf_addr_tree),
        .tree_gen_leaf_addr_keypair (merkle_tree_gen_leaf_addr_keypair),

        .tree_gen_leaf_done      (merkle_tree_gen_leaf_done),
        .tree_gen_leaf_out       (merkle_tree_gen_leaf_out),

        .tree_root               (merkle_tree_root),
        
        // streamed auth path
        
        //WOTS gen leaf
        .wots_start             (wots_start),
        .wots_mode              (wots_mode),
        .wots_done              (wots_done),
        .wots_sk_seed           (),
        .wots_pub_seed          (),
        .wots_msg               (wots_msg),
        .wots_c_addr_layer      (wots_c_addr_layer),
        .wots_c_addr_tree       (wots_c_addr_tree),
        .wots_c_addr_keypair    (wots_c_addr_keypair),
        .wots_leaf_idx          (wots_leaf_idx),
        .wots_leaf_valid        (wots_leaf_valid),
        .wots_leaf_out          (wots_leaf_out),
        
        
        // Compute root VERIFY
        .compute_start           (merkle_compute_start),
        .compute_done            (merkle_compute_done),
        .compute_busy            (compute_busy),

        .compute_root            (merkle_compute_root_node),

        .compute_leaf            (merkle_compute_leaf),

        .compute_pub_seed        (),
        .compute_leaf_idx        (merkle_compute_leaf_idx),
        .compute_idx_offset      (merkle_compute_idx_offset),
        .compute_tree_height     (merkle_compute_tree_height),

        .compute_c_addr_layer    (merkle_compute_c_addr_layer),
        .compute_c_addr_tree     (merkle_compute_c_addr_tree),
        .compute_c_addr_keypair  (merkle_compute_c_addr_keypair)
    );

    //============================================================
    //    MERKLE CORE END
    //============================================================
    assign msg_ready = prfmsg_busy ? prfmsg_msg_ready : hashmsg_busy ? hash_msg_ready : 1'b0;
    // ============================================================
    // PRF MESSAGE
    // ============================================================
    prf_msg #(
        .N(N)
    ) u_prf_msg (
        .clk(clk),
        .rst_n(rst_n),

        .start(prfmsg_start),
        .busy(prfmsg_busy),
        .done(prfmsg_done),

        .sk_prf(sk_prf),
        .opt_rand(opt_rand),

        .msg(msg),
        .msg_valid(msg_valid),
        .msg_last(msg_last),
        .msg_len(msg_len),
        .msg_ready(prfmsg_msg_ready),

        // SHA interface
        .sha_init(prfmsg_sha_init),
        .sha_next(prfmsg_sha_next),
        .sha_block(prfmsg_sha_block),

        .sha_ready(prfmsg_sha_ready),
        .sha_digest(prfmsg_sha_digest),
        .sha_digest_valid(prfmsg_sha_digest_valid),

        .R(prfmsg_R)
    );
    
    assign R_out = prfmsg_R;
    // ============================================================
    // PRF MESSAGE END
    // ============================================================

    
    // ============================================================
    // HASH MESSAGE
    // ============================================================
    assign hash_msg_R = (mode == MODE_SIGN) ? prfmsg_R : R_in;
    hash_message #(
        .N(N),
        .MGF_OUT_LEN(MGF_OUT_LEN),
        .FORS_TREES(FORS_TREES),
        .FORS_HEIGHT(FORS_HEIGHT),
        .FORS_MSG_BYTES(FORS_MSG_BYTES)
    ) hash_message (
        .clk(clk),
        .rst_n(rst_n),

        .start(hashmsg_start),
        .busy(hashmsg_busy),
        .done(hashmsg_done),

        .R(hash_msg_R),
        .pk_seed(pub_seed),
        .pk_root(pk_root),

        .msg(msg),
        .msg_valid(msg_valid),
        .msg_last(msg_last),
        .msg_len(msg_len),
        .msg_ready(hash_msg_ready),
        .sha_init        (hashmsg_sha_init),
        .sha_next        (hashmsg_sha_next),
        .sha_block       (hashmsg_sha_block),
        .sha_ready       (hashmsg_sha_ready),
        .sha_digest      (hashmsg_sha_digest),
        .sha_digest_valid(hashmsg_sha_digest_valid),

        .digest(hashmsg_digest),
        .tree(hashmsg_tree),
        .leaf_idx(hashmsg_leaf_idx)
    );
    
    assign tree = hashmsg_tree;
    assign leaf_idx = hashmsg_leaf_idx;
    // ============================================================
    // HASH MESSAGE END
    // ============================================================

    //============================================================
    //    FORS CORE
    //============================================================
    
    fors_core_opt #(
        .N(N),
        .FORS_TREES(FORS_TREES),
        .FORS_HEIGHT(FORS_HEIGHT),
        .ADDR_WIDTH(ADDR_WIDTH),
        .AUTH_PATH_W(AUTH_PATH_W)
    ) fors_core_opt (
        .clk(clk),
        .rst_n(rst_n),

        .start(fors_start),
        .is_sign(fors_is_sign),
        .done(fors_done),
        .busy(fors_busy),

        .digest_in(hashmsg_digest),
        .pub_seed(pub_seed),
        .sk_seed(sk_seed),

        .c_addr_layer(fors_c_addr_layer),
        .c_addr_tree(fors_c_addr_tree),
        .c_addr_keypair(fors_c_addr_keypair),

        //.sig_sk_parts_out(sig_sk_parts_out),
        //.sig_auth_paths_out(sig_auth_paths_out),
        // FORS sign outputs connection
        .sig_valid               (fors_sig_valid),
        .sig_is_sk               (fors_sig_is_sk),
        .sig_tree                (fors_sig_tree),
        .sig_level               (fors_sig_level),
        .sig_data                (fors_sig_data),

        .fors_pk(fors_pk),
        .sig_sk_in_valid         (fors_top_sig_in_valid),
        .sig_sk_in_ready         (fors_top_sig_in_ready),
        .sig_sk_in_data          (top_sig_in_data),

        .compute_valid           (fors_compute_done), // compute_valid

        
        .tree_start              (fors_tree_start),
        .tree_done               (fors_tree_done),
        .tree_busy               (tree_busy),
        
        .tree_pub_seed           (),
        .tree_leaf_idx           (fors_tree_leaf_idx),
        .tree_idx_offset         (fors_tree_idx_offset),
        .tree_height             (fors_tree_height),
        
        .tree_c_addr_layer       (fors_tree_c_addr_layer),
        .tree_c_addr_tree        (fors_tree_c_addr_tree),
        .tree_c_addr_keypair     (fors_tree_c_addr_keypair),
        
        .tree_gen_leaf_start     (fors_tree_gen_leaf_start),
        .tree_gen_leaf_idx       (fors_tree_gen_leaf_idx),
        .tree_gen_leaf_addr      (fors_tree_gen_leaf_addr),
        
        .tree_gen_leaf_addr_layer   (fors_tree_gen_leaf_addr_layer),
        .tree_gen_leaf_addr_tree    (fors_tree_gen_leaf_addr_tree),
        .tree_gen_leaf_addr_keypair (fors_tree_gen_leaf_addr_keypair),
        
        .tree_gen_leaf_done      (fors_tree_gen_leaf_done),
        .tree_gen_leaf_out       (fors_tree_gen_leaf_out),
        
        .tree_root               (fors_tree_root),
        // streamed auth path
        // verify interface
        .compute_start            (fors_compute_start),
        .compute_done             (fors_compute_done),
        .compute_busy             (compute_busy),
        
        .compute_root             (fors_compute_root),
        .compute_leaf             (fors_compute_leaf),
        
        .compute_pub_seed         (),
        .compute_leaf_idx         (fors_compute_leaf_idx),
        .compute_idx_offset       (fors_compute_idx_offset),
        .compute_tree_height      (fors_compute_tree_height),
        
        .compute_c_addr_layer     (fors_compute_c_addr_layer),
        .compute_c_addr_tree      (fors_compute_c_addr_tree),
        .compute_c_addr_keypair   (fors_compute_c_addr_keypair),

        .prf_start(fors_prf_start),
        .prf_ready(fors_prf_ready),
        .prf_addr_in(fors_prf_addr_in),

        .prf_out(fors_prf_out),

        .thash_start(fors_thash_start),
        .thash_mode(fors_thash_mode),
        .thash_in_valid(fors_thash_in_valid),
        .thash_in_last(fors_thash_in_last),
        .thash_in_block(fors_thash_in_block),

        .thash_addr_in(fors_thash_addr_in),
        .thash_done(fors_thash_done),
        .thash_busy(thash_busy),
        .thash_out(fors_thash_out),

        .thash_buf_we(fors_thash_buf_we),
        .thash_buf_idx(fors_thash_buf_idx),
        .thash_buf_data(fors_thash_buf_data),
        
        .addr_tree_index   (fors_addr_tree_index),
        .addr_tree_height  (fors_addr_tree_height),
        .addr_layer        (fors_addr_layer),
        .addr_tree         (fors_addr_tree),
        .addr_keypair      (fors_addr_keypair),
        .addr_type         (fors_addr_type),
        .addr_chain        (fors_addr_chain),
        .addr_hash         (fors_addr_hash),
        .addr_out          (fors_addr_out)
    );
    

    //============================================================
    //    FORS CORE END
    //============================================================

    //============================================================
    wots_chain_lengths #(
        .N          (N),
        .WOTS_W     (WOTS_W),
        .WOTS_LOGW  (WOTS_LOGW),
        .WOTS_LEN1  (WOTS_LEN1),
        .WOTS_LEN2  (WOTS_LEN2),
        .WOTS_LEN   (WOTS_LEN),
        .CSUM_BITS  (CSUM_BITS)
    ) u_chain_lengths (
        .clk        (clk),
        .rst_n      (rst_n),
        .start      (cl_start),
        .busy       (cl_busy),
        .done       (cl_done),
        .msg        (cl_msg),
        .lengths    (cl_lengths)
    );
    //============================================================
    
    // ============================================================
    // WOTS CORE
    // ============================================================
    wots_core_stream #(.N(N), .WOTS_W(WOTS_W), .WOTS_LEN(WOTS_LEN)) u_wots (
        .clk              (clk),
        .rst_n            (rst_n),
        .start            (wots_start),
        .mode             (wots_mode),
        .wots_done        (wots_done),
        .sk_seed          (sk_seed),
        .pub_seed         (pub_seed),
        .msg              (wots_msg),
        .c_addr_layer     (wots_c_addr_layer),
        .c_addr_tree      (wots_c_addr_tree),
        .c_addr_keypair   (wots_c_addr_keypair),
        .wots_leaf_idx    (wots_leaf_idx),
               
        .addr_layer(wots_addr_layer),
        .addr_tree(wots_addr_tree),
        .addr_keypair(wots_addr_keypair),
        .addr_type(wots_addr_type),
        .addr_chain(wots_addr_chain),
        .addr_hash(wots_addr_hash),
        .addr_out(wots_addr_out),
        
        .prf_start        (wots_prf_start),
        .prf_ready        (wots_prf_ready),
        .prf_addr_in      (wots_prf_addr_in),
        .prf_sk_seed      (), // Not used top level, tied internally or omitted
        .prf_pub_seed     (), // Not used top level

        .prf_out          (wots_prf_out),
        .thash_start      (wots_thash_start),
        .thash_mode       (wots_thash_mode),
        .thash_busy       (wots_thash_busy),
        .thash_done       (wots_thash_done),
        .thash_in_valid   (wots_thash_in_valid),
        .thash_in_last    (wots_thash_in_last),
        .thash_in_block   (wots_thash_in_block),

        .thash_addr_in    (wots_thash_addr_in),
        .thash_pub_seed   (wots_thash_pub_seed),
        .thash_out        (wots_thash_out),
        
        .thash_buf_we     (wots_thash_buf_we),
        .thash_buf_idx    (wots_thash_buf_idx),
        .thash_buf_data   (wots_thash_buf_data),

        .leaf_valid       (wots_leaf_valid),
        .leaf_out         (wots_leaf_out),
        
        // Verify stream input
        .sig_in_valid     (merkle_wots_sig_in_valid),
        .sig_in_ready     (merkle_wots_sig_in_ready),
        .sig_in_data      (merkle_wots_sig_in_data),
        
        //Sign stream output
        .sig_valid        (wots_sig_valid),
        .sig_chain        (wots_sig_chain),
        .sig_data         (wots_sig_data)
    );
    // ============================================================
    // WOTS CORE END
    // ============================================================
    
    // ============================================================
    // TREEHASH CORE SHARE
    // ============================================================
    // TREEHASH

    treehash_opt #(
        .N(N),
        .MAX_HEIGHT(FORS_HEIGHT)
    ) u_treehash_opt (
        .clk(clk),
        .rst_n(rst_n),

        .start(tree_start),
        .busy(tree_busy),
        .leaf_idx(tree_leaf_idx),
        .idx_offset(tree_idx_offset),
        .tree_height(tree_height),
        
        .c_addr_layer(tree_c_addr_layer),
        .c_addr_tree(tree_c_addr_tree),
        .c_addr_keypair(tree_c_addr_keypair),
        
        .done(tree_done),
        .root(tree_root),
        //.auth_path(tree_auth_path),
        //SIGN authpath stream
        .auth_path_valid(tree_auth_path_valid),
        .auth_path_level(tree_auth_path_level),
        .auth_path_data (tree_auth_path_data),

        .gen_leaf_start(tree_gen_leaf_start),
        .gen_leaf_idx(tree_gen_leaf_idx),
        .gen_leaf_addr(tree_gen_leaf_addr),
        .gen_leaf_done(tree_gen_leaf_done),
        .gen_leaf_out(tree_gen_leaf_out),
        .gen_leaf_addr_layer(tree_gen_leaf_addr_layer),
        .gen_leaf_addr_tree(tree_gen_leaf_addr_tree),
        .gen_leaf_addr_keypair(tree_gen_leaf_addr_keypair),

        .thash_start(thash_tree_start),
        .thash_mode(thash_tree_mode),
        .thash_in_valid(thash_tree_in_valid),
        .thash_in_last(thash_tree_in_last),
        .thash_in_block(thash_tree_in_block),

        .thash_addr_in(thash_tree_addr_in),
        .thash_seed_done(thash_tree_out_seed_done),
        .thash_busy(thash_tree_busy),
        .thash_done(thash_tree_done),
        .thash_out(thash_tree_out),

        .addr_layer(tree_addr_layer),
        .addr_tree(tree_addr_tree),
        .addr_keypair(tree_addr_keypair),
        .addr_type(tree_addr_type),
        .addr_tree_height(tree_addr_tree_height),
        .addr_tree_index(tree_addr_tree_index),
        .addr_out(tree_addr_out)
    );

    // ============================================================
    // MUX TREEHASH
    // ============================================================
    logic tree_owner;
    logic tree_owner_next;
    // ============================
    // STATE REGISTER
    // ============================
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            tree_owner <= 1'b1;
        end else begin
            tree_owner <= tree_owner_next;
        end
    end
    // ============================
    // NEXT STATE (COMBINATIONAL)
    // ============================
    assign tree_owner_next =
        (!tree_busy) ? (
            fors_start   ? 1'b0 :
            merkle_start ? 1'b1 :
            tree_owner
        ) :
        tree_owner;
        
    assign tree_start      = tree_owner ? merkle_tree_start      : fors_tree_start;
    assign tree_leaf_idx   = tree_owner ? merkle_tree_leaf_idx   : fors_tree_leaf_idx;
    assign tree_idx_offset = tree_owner ? merkle_tree_idx_offset : fors_tree_idx_offset;
    assign tree_height     = tree_owner ? merkle_tree_height     : fors_tree_height;
    
    assign tree_c_addr_layer   = tree_owner ? merkle_tree_c_addr_layer   : fors_tree_c_addr_layer;
    assign tree_c_addr_tree    = tree_owner ? merkle_tree_c_addr_tree    : fors_tree_c_addr_tree;
    assign tree_c_addr_keypair = tree_owner ? merkle_tree_c_addr_keypair : fors_tree_c_addr_keypair;

    assign fors_tree_done   = (~tree_owner) & tree_done;
    assign merkle_tree_done = ( tree_owner) & tree_done;

    assign fors_tree_root   = (~tree_owner) ? tree_root : '0;
    assign merkle_tree_root = ( tree_owner) ? tree_root : '0;

//    genvar i;    
//    generate
//        for (i = 0; i < FORS_HEIGHT; i++) begin : GEN_TREEHASH_PACK
//            // FORS path (flatten)
//            assign fors_tree_auth_path[i*8*N +: 8*N] =
//                (tree_owner == 1'b0) ? tree_auth_path[i] : '0;
//            // MERKLE path (only valid range)
//            if (i < TREE_HEIGHT) begin
//                assign merkle_tree_auth_path[i] =
//                    (tree_owner == 1'b1) ? tree_auth_path[i] : '0;
//            end
//        end
//    endgenerate
// ============================================================
// TREEHASH AUTH STREAM ROUTING
// ============================================================

// ---------------- FORS STREAM ----------------
assign fors_tree_auth_valid =
    (~tree_owner) & tree_auth_path_valid;

assign fors_tree_auth_level =
    tree_auth_path_level;

assign fors_tree_auth_data =
    tree_auth_path_data;


// ---------------- MERKLE STREAM ----------------
assign merkle_tree_auth_valid =
    (tree_owner) & tree_auth_path_valid;

assign merkle_tree_auth_level =
    tree_auth_path_level;

assign merkle_tree_auth_data =
    tree_auth_path_data;
    
    
    assign fors_tree_gen_leaf_start   = (~tree_owner) & tree_gen_leaf_start;
    assign merkle_tree_gen_leaf_start = ( tree_owner) & tree_gen_leaf_start;
    
    assign fors_tree_gen_leaf_idx   = tree_gen_leaf_idx;
    assign merkle_tree_gen_leaf_idx = tree_gen_leaf_idx;
    
    assign fors_tree_gen_leaf_addr   = tree_gen_leaf_addr;
    assign merkle_tree_gen_leaf_addr = tree_gen_leaf_addr;
    
    assign fors_tree_gen_leaf_addr_layer   = tree_gen_leaf_addr_layer;
    assign merkle_tree_gen_leaf_addr_layer = tree_gen_leaf_addr_layer;
    
    assign fors_tree_gen_leaf_addr_tree   = tree_gen_leaf_addr_tree;
    assign merkle_tree_gen_leaf_addr_tree = tree_gen_leaf_addr_tree;
    
    assign fors_tree_gen_leaf_addr_keypair   = tree_gen_leaf_addr_keypair;
    assign merkle_tree_gen_leaf_addr_keypair = tree_gen_leaf_addr_keypair;
    //output leaf
    assign tree_gen_leaf_done   = tree_owner ? merkle_tree_gen_leaf_done : fors_tree_gen_leaf_done;
    assign tree_gen_leaf_out   = tree_owner ? merkle_tree_gen_leaf_out : fors_tree_gen_leaf_out;

    // ============================================================
    // MASTER MULTIPLEXER: UNIFIED SIGNATURE STREAM (TESTING)
    // ============================================================
    // Streams are inherently mutually exclusive because WOTS, FORS, and Treehash
    // run at different cycles during the keygen/sign state machines.
    // ============================================================
    always_comb begin
        stream_sig_valid = 1'b0;
        stream_sig_type  = 3'd0;
        stream_sig_idx   = 8'd0;
        stream_sig_level = 8'd0;
        stream_sig_data  = '0;

        if (wots_sig_valid) begin
            stream_sig_valid = 1'b1;
            stream_sig_type  = 3'd0;                // WOTS Signature
            stream_sig_idx   = wots_sig_chain;
            stream_sig_data  = wots_sig_data;
        end else if (fors_sig_valid && fors_sig_is_sk) begin
            stream_sig_valid = 1'b1;
            stream_sig_type  = 3'd2;                // FORS SK Part (lọc bỏ phần Auth Path bị delay loop-back)
            stream_sig_idx   = fors_sig_tree;
            stream_sig_data  = fors_sig_data;
        end else if (tree_auth_path_valid) begin
            stream_sig_valid = 1'b1;
            stream_sig_type  = tree_owner ? 3'd1 : 3'd3; // 1 = MERKLE AUTH, 3 = FORS AUTH (trực tiếp từ nguồn tính toán)
            stream_sig_idx   = tree_owner ? merkle_tree_c_addr_layer : fors_sig_tree;
            stream_sig_level = tree_auth_path_level;
            stream_sig_data  = tree_auth_path_data;
        end else if (mode == 2'd2) begin
            // In Verify mode, output the current tree/layer index so the testbench/controller knows where to read the auth path from
            stream_sig_idx   = (!compute_owner) ? (fors_compute_idx_offset >> FORS_HEIGHT) : c_addr_layer;
        end
    end
    // ============================================================
    // TREEHASH CORE SHARE END
    // ============================================================
    
    // ============================================================
    // COMPUTE ROOT CORE SHARE
    // ============================================================
     compute_root_sopt #(
        .N(N),
        .MAX_HEIGHT(FORS_HEIGHT)
    ) u_compute_sopt (
    
        .clk(clk),
        .rst_n(rst_n),
    
        .start(compute_start),
        .done(compute_done),
        .leaf(compute_leaf),
                .auth_req_valid(compute_auth_req_valid),
        .auth_req_level(compute_auth_req_level),
        .auth_resp_valid(compute_auth_resp_valid),
        .auth_resp_data(compute_auth_resp_data),
        .tree_height(compute_tree_height),
        .leaf_idx(compute_leaf_idx),
        .idx_offset(compute_idx_offset),
    
        .c_addr_layer(compute_c_addr_layer),
        .c_addr_tree(compute_c_addr_tree),
        .c_addr_keypair(compute_c_addr_keypair),
    
        .root(compute_root),
        .busy(compute_busy),
    
        .thash_start(root_thash_start),
        .thash_mode(root_thash_mode),
    
        .thash_busy(root_thash_busy),
        .thash_done(root_thash_done),
    
        .thash_in_valid(root_thash_in_valid),
        .thash_in_last(root_thash_in_last),
    
        .thash_in_block(root_thash_in_block),
    
    
        .thash_addr_in(root_thash_addr_in),
    
        .thash_block_out(root_thash_out),
    
        .addr_layer(root_addr_layer),
        .addr_tree(root_addr_tree),
        .addr_keypair(root_addr_keypair),
    
        .addr_type(root_addr_type),
        .addr_chain(),
        .addr_hash(),
    
        .addr_tree_height(root_addr_height),
        .addr_tree_index(root_addr_index),
    
        .addr_out(root_addr_out)
    );

    
    // ============================================================
    // MUX COMPUTE ROOT
    // ============================================================

    // ============================
    // STATE REGISTER
    // ============================
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            compute_owner <= 1'b1;
            
        end else begin
            compute_owner <= compute_owner_next;
        end
    end
    // ============================
    // NEXT STATE (COMBINATIONAL)
    // ============================
    assign compute_owner_next =
        (!compute_busy) ? (
            fors_start   ? 1'b0 :
            merkle_start ? 1'b1 :
            compute_owner
        ) :
        compute_owner;

    assign compute_start = compute_owner ? merkle_compute_start : fors_compute_start;

    assign compute_leaf = compute_owner ? merkle_compute_leaf : fors_compute_leaf;
    
    assign compute_tree_height =
        compute_owner ? merkle_compute_tree_height : fors_compute_tree_height;
    
    assign compute_leaf_idx =
        compute_owner ? merkle_compute_leaf_idx : fors_compute_leaf_idx;
    
    assign compute_idx_offset =
        compute_owner ? merkle_compute_idx_offset : fors_compute_idx_offset;
    
    assign compute_c_addr_layer =
        compute_owner ? merkle_compute_c_addr_layer : fors_compute_c_addr_layer;
    
    assign compute_c_addr_tree =
        compute_owner ? merkle_compute_c_addr_tree : fors_compute_c_addr_tree;
    
    assign compute_c_addr_keypair =
        compute_owner ? merkle_compute_c_addr_keypair : fors_compute_c_addr_keypair;
    assign fors_compute_done   = (!compute_owner) & compute_done;
    assign merkle_compute_done = (compute_owner) & compute_done;
    
    assign fors_compute_root        = (!compute_owner) ? compute_root : '0;
    assign merkle_compute_root_node = (compute_owner) ? compute_root : '0;
    // ============================================================
    // COMPUTE ROOT CORE SHARE END
    // ============================================================
    
    // ============================================================
    
    
    thash_stream_128f #(.N(N)) u_thash_stream_opt (
        .clk              (clk),
        .rst_n            (rst_n),
        .start            (thash_start),
        .mode             (thash_mode),
        .busy             (thash_busy),
        .done             (thash_done),
        .in_valid         (thash_in_valid),
        .in_last          (thash_in_last),
        .in_block         (thash_in_block),

        .addr_in          (thash_addr_in),
        .sha_start        (thash_sha_start),
        .sha_next         (thash_sha_next),
        .sha_block        (thash_sha_block),
        .sha_ready        (thash_sha_ready),
        .sha_digest       (thash_sha_digest),
        .sha_digest_valid (thash_sha_digest_valid),
        .out_block(thash_out),
        .buf_we           (wots_thash_buf_we | fors_thash_buf_we),
        .buf_idx          (wots_thash_buf_we ? wots_thash_buf_idx : fors_thash_buf_idx),
        .buf_data         (wots_thash_buf_we ? wots_thash_buf_data : fors_thash_buf_data)
    );

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n)
            thash_owner <= 2'b10;
        else if (wots_thash_start)
            thash_owner <= 2'b10;
        else if (thash_tree_start)
            thash_owner <= 2'b01;
        else if (root_thash_start)
            thash_owner <= 2'b11;
        else if (fors_thash_start)
            thash_owner <= 2'b00;
    end
    
    logic [1:0] thash_owner_comb;
    always_comb begin
        if (wots_thash_start || (thash_owner == 2'b10 && thash_busy))
            thash_owner_comb = 2'b10;
        else if (thash_tree_start || (thash_owner == 2'b01 && thash_busy))
            thash_owner_comb = 2'b01;
        else if (root_thash_start || (thash_owner == 2'b11 && thash_busy))
            thash_owner_comb = 2'b11;
        else if (fors_thash_start || (thash_owner == 2'b00 && thash_busy))
            thash_owner_comb = 2'b00;
        else
            thash_owner_comb = thash_owner;
    end
    
    assign thash_start = wots_thash_start | thash_tree_start | root_thash_start | fors_thash_start;
    
    assign thash_mode =
        (thash_owner_comb == 2'b10) ? wots_thash_mode :
        (thash_owner_comb == 2'b01) ? thash_tree_mode :
        (thash_owner_comb == 2'b11) ? root_thash_mode :
                                      fors_thash_mode;
    
    assign thash_in_valid =
        (thash_owner_comb == 2'b10) ? wots_thash_in_valid :
        (thash_owner_comb == 2'b01) ? thash_tree_in_valid :
        (thash_owner_comb == 2'b11) ? root_thash_in_valid :
                                      fors_thash_in_valid;
    
    assign thash_in_last =
        (thash_owner_comb == 2'b10) ? wots_thash_in_last :
        (thash_owner_comb == 2'b01) ? thash_tree_in_last :
        (thash_owner_comb == 2'b11) ? root_thash_in_last :
                                      fors_thash_in_last;
    
    assign thash_in_block =
        (thash_owner_comb == 2'b10) ? wots_thash_in_block :
        (thash_owner_comb == 2'b01) ? thash_tree_in_block :
        (thash_owner_comb == 2'b11) ? root_thash_in_block :
                                      fors_thash_in_block;
    
    assign thash_addr_in =
        (thash_owner_comb == 2'b10) ? wots_thash_addr_in :
        (thash_owner_comb == 2'b01) ? thash_tree_addr_in :
        (thash_owner_comb == 2'b11) ? root_thash_addr_in :
                                      fors_thash_addr_in;
    
    // DONE
    assign wots_thash_done = (thash_owner_comb == 2'b10) & thash_done;
    assign thash_tree_done = (thash_owner_comb == 2'b01) & thash_done;
    assign root_thash_done = (thash_owner_comb == 2'b11) & thash_done;
    assign fors_thash_done = (thash_owner_comb == 2'b00) & thash_done;
    
    // BUSY
    assign wots_thash_busy = (thash_owner_comb == 2'b10) & thash_busy;
    assign thash_tree_busy = (thash_owner_comb == 2'b01) & thash_busy;
    assign root_thash_busy = (thash_owner_comb == 2'b11) & thash_busy;
 
    // OUT
    assign wots_thash_out = (thash_owner_comb == 2'b10) ? thash_out : '0;
    assign thash_tree_out = (thash_owner_comb == 2'b01) ? thash_out : '0;
    assign root_thash_out = (thash_owner_comb == 2'b11) ? thash_out : '0;
    assign fors_thash_out = (thash_owner_comb == 2'b00) ? thash_out : '0;
    
    // THASH GLOBAL END
    // ============================================================


    // ============================================================
    // PRF GLOBAL

    logic        prf_start;
    logic        prf_ready;
    logic [ADDR_WIDTH-1:0] prf_addr_in;
    logic [8*N-1:0] prf_out;
    
    prf_addr #(.N(N)) u_prf_addr (
        .clk                    (clk),
        .rst_n                  (rst_n),
        .start                  (prf_start),
        .ready                  (prf_ready),
        .sk_seed                (sk_seed),
        .addr_in                (prf_addr_in),
        .pub_seed               (pub_seed),
        .sha_start              (prf_sha_start),
        .sha_next               (prf_sha_next),
        .sha_block              (prf_sha_block),
        .sha_ready              (prf_sha_ready),
        .sha_digest             (prf_sha_digest),
        .sha_digest_valid       (prf_sha_digest_valid),
        .prf_out                (prf_out)
    );
    
    logic prf_owner; // 0 FORS; 1 WOTS
    
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n)
            prf_owner <= 1'b0;
    
        else if (prf_ready)
            prf_owner <= prf_owner; // optional reset
    
        else begin
            if (wots_start)
                prf_owner <= 1'b1;
            else if (fors_start)
                prf_owner <= 1'b0;
        end
    end
    assign prf_start = prf_owner ? wots_prf_start : fors_prf_start;

    assign prf_addr_in = prf_owner ? wots_prf_addr_in : fors_prf_addr_in;
    assign wots_prf_ready = (prf_owner)   ? prf_ready : 1'b0;
    assign fors_prf_ready = (~prf_owner)  ? prf_ready : 1'b0;
    
    assign wots_prf_out = (prf_owner)   ? prf_out : '0;
    assign fors_prf_out = (~prf_owner)  ? prf_out : '0;

    // PRF GLOBAL END
    // ============================================================

    // ============================================================
    // MUX SHA256
    // ============================================================
    // ------------------------------------------------------------
    // SHA OWNER ENUM
    // ------------------------------------------------------------
    localparam  SHA_OWNER_THASH  = 3'd0,
                SHA_OWNER_PRF   = 3'd1,
                SHA_OWNER_MSG = 3'd2,
                SHA_OWNER_PRFMSG = 3'd3,
                SHA_OWNER_PUB = 3'd4;

    logic [2:0] sha_owner;


    // ------------------------------------------------------------
    // SHARED SHA256 CORE SIGNALS
    // ------------------------------------------------------------
    logic        sha_core_init;
    logic        sha_core_start;
    logic        sha_core_next;
    logic [511:0] sha_core_block;

    logic        sha_core_ready;
    logic [255:0] sha_core_digest;
    logic        sha_core_digest_valid;


    // ------------------------------------------------------------
    // SHA256 CORE INSTANCE
    // ------------------------------------------------------------
    //sha256_seed sha256_u (
    sha256_core_33c sha256_u (
        .clk            (clk),
        .reset_n        (rst_n),

        .init           (sha_core_init),
        .start          (sha_core_start),
        .next           (sha_core_next),
        .seed           (pub_state),
        .block          (sha_core_block),

        .ready          (sha_core_ready),
        .digest         (sha_core_digest),
        .digest_valid   (sha_core_digest_valid)
    );

    // ------------------------------------------------------------
    // OWNER FSM (ARBITRATION)
    // ------------------------------------------------------------
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n)
            sha_owner <= SHA_OWNER_THASH;

        else begin
            if (start)
                sha_owner <= SHA_OWNER_PUB;
            else if (prf_start)
                sha_owner <= SHA_OWNER_PRF;
            else if (thash_start)
                sha_owner <= SHA_OWNER_THASH;
            else if (prfmsg_start)
                sha_owner <= SHA_OWNER_PRFMSG;
            else if (hashmsg_start)
                sha_owner <= SHA_OWNER_MSG;
        end
    end


    // ------------------------------------------------------------
    // INPUT MUX → SHA CORE
    // ------------------------------------------------------------
    always_comb begin
        sha_core_init  = 1'b0;
        sha_core_start  = 1'b0;
        sha_core_next  = 1'b0;
        sha_core_block = '0;

        case (sha_owner)

            SHA_OWNER_PUB: begin
                sha_core_init  = pub_sha_init;
                sha_core_next  = pub_sha_next;
                sha_core_block = pub_sha_block;
            end

            SHA_OWNER_PRF: begin
                sha_core_start  = prf_sha_start;
                sha_core_next  = prf_sha_next;
                sha_core_block = prf_sha_block;
            end

            SHA_OWNER_THASH: begin
                sha_core_start = thash_sha_start;
                sha_core_next  = thash_sha_next;
                sha_core_block = thash_sha_block;
            end

            SHA_OWNER_MSG: begin
                sha_core_init  = hashmsg_sha_init;
                sha_core_next  = hashmsg_sha_next;
                sha_core_block = hashmsg_sha_block;
            end

            SHA_OWNER_PRFMSG: begin
                sha_core_init  = prfmsg_sha_init;
                sha_core_next  = prfmsg_sha_next;
                sha_core_block = prfmsg_sha_block;
            end

            default: begin
                // giữ default = 0
            end
        endcase
    end


    // ------------------------------------------------------------
    // OUTPUT DEMUX (READY)
    // ------------------------------------------------------------
    assign pub_sha_ready      = (sha_owner == SHA_OWNER_PUB)   ? sha_core_ready : 1'b0;
    assign prf_sha_ready      = (sha_owner == SHA_OWNER_PRF)   ? sha_core_ready : 1'b0;
    assign thash_sha_ready    = (sha_owner == SHA_OWNER_THASH) ? sha_core_ready : 1'b0;
    assign hashmsg_sha_ready  = (sha_owner == SHA_OWNER_MSG)   ? sha_core_ready : 1'b0;
    assign prfmsg_sha_ready      = (sha_owner == SHA_OWNER_PRFMSG)   ? sha_core_ready : 1'b0;

    // ------------------------------------------------------------
    // OUTPUT DEMUX (DIGEST)
    // ------------------------------------------------------------
    assign pub_sha_digest =
        (sha_owner == SHA_OWNER_PUB) ? sha_core_digest : '0;

    assign pub_sha_digest_valid =
        (sha_owner == SHA_OWNER_PUB) ? sha_core_digest_valid : 1'b0;

    assign prf_sha_digest =
        (sha_owner == SHA_OWNER_PRF) ? sha_core_digest : '0;

    assign prf_sha_digest_valid =
        (sha_owner == SHA_OWNER_PRF) ? sha_core_digest_valid : 1'b0;


    assign thash_sha_digest =
        (sha_owner == SHA_OWNER_THASH) ? sha_core_digest : '0;

    assign thash_sha_digest_valid =
        (sha_owner == SHA_OWNER_THASH) ? sha_core_digest_valid : 1'b0;


    assign hashmsg_sha_digest =
        (sha_owner == SHA_OWNER_MSG) ? sha_core_digest : '0;

    assign hashmsg_sha_digest_valid =
        (sha_owner == SHA_OWNER_MSG) ? sha_core_digest_valid : 1'b0;

    assign prfmsg_sha_digest =
        (sha_owner == SHA_OWNER_PRFMSG) ? sha_core_digest : '0;

    assign prfmsg_sha_digest_valid =
        (sha_owner == SHA_OWNER_PRFMSG) ? sha_core_digest_valid : 1'b0;
    // ============================================================
    // SHA256 END
    // ============================================================

endmodule