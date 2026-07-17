`timescale 1ns / 1ps
`default_nettype wire

module merkle_sopt
#(
    parameter int N = 16,
    parameter int TREE_HEIGHT = 3,
    parameter int SUBTREE_LAYER  = 22,
    parameter int WOTS_W    = 16,   // Winternitz parameter
    parameter int WOTS_LEN  = 35,
    parameter int WOTS_BYTES = 1072,
    parameter int ADDR_WIDTH = 256
)
(
    input  logic                           clk,
    input  logic                           rst_n,

    // Control MERKLE
    input  logic                           start,               // pulse kích hoạt
    output logic                           done,                // hoàn thành sign/verify
    output logic                           busy,                // đang xử lý
    
    input  logic [8*N-1:0]                 message_digest,      // message digest / root dưới / root from fors_pk
    input  logic [N*8-1:0]                 pub_seed,
    input  logic [N*8-1:0]                 sk_seed,             // chỉ dùng khi sign

    input  logic [1:0]                     mode,   // 0=KEYGEN,1=SIGN,2=VERIFY
    input  logic [31:0]                    leaf_idx,
    // Address từ hypertree
    input  logic [7:0]                     c_addr_layer,
    input  logic [63:0]                    c_addr_tree,
    input  logic [31:0]                    c_addr_keypair,

    // ---------------------------
    // OUTPUT MERKLE
    // ---------------------------
    output logic [8*N-1:0]                 root,         
    
    // ---------------------------
    // CHAIN LENGTHS
    // ---------------------------
    output logic                    cl_start,
    input  logic                    cl_busy,
    input  logic                    cl_done,
    output logic [8*N-1:0]          cl_msg,
    input  logic [7:0]              cl_lengths [0:WOTS_LEN-1],

    // ============================================================
    // GIAO TIẾP VỚI LÕI TREEHASH_OPT (KEYGEN / SIGN)
    // ============================================================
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

    // gen_leaf handshake (treehash_opt gọi wots keygen/sign mode)
    input  logic                           tree_gen_leaf_start,
    input  logic [31:0]                    tree_gen_leaf_idx,
    input  logic [ADDR_WIDTH-1:0]          tree_gen_leaf_addr,
    input  logic [7:0]                     tree_gen_leaf_addr_layer,
    input  logic [63:0]                    tree_gen_leaf_addr_tree,
    input  logic [31:0]                    tree_gen_leaf_addr_keypair,
    output logic                           tree_gen_leaf_done,
    output logic [N*8-1:0]                 tree_gen_leaf_out,

    // outputs from tree operation
    input  logic [N*8-1:0]                 tree_root,

    // ============================================================
    // GIAO TIẾP VỚI LÕI COMPUTE_ROOT_SOPT (VERIFY)
    // ============================================================
    output logic                           compute_start,
    input  logic                           compute_done,
    input  logic                           compute_busy,
    input  logic [N*8-1:0]                 compute_root,
    
    output logic [N*8-1:0]                 compute_leaf,
    output logic [N*8-1:0]                 compute_pub_seed,
    output logic [31:0]                    compute_leaf_idx,
    output logic [31:0]                    compute_idx_offset,
    output logic [31:0]                    compute_tree_height,
    output logic [7:0]                     compute_c_addr_layer,
    output logic [63:0]                    compute_c_addr_tree,
    output logic [31:0]                    compute_c_addr_keypair,
    
    // Auth path fetch stream (gửi req tới RAM, nhận resp từ RAM)

    // ============================================================
    // GIAO TIẾP VỚI LÕI WOTS_CORE_STREAM
    // ============================================================
    output logic                    wots_start,
    output logic [1:0]              wots_mode,
    input  logic                    wots_done,

    output logic [8*N-1:0]          wots_sk_seed,
    output logic [8*N-1:0]          wots_pub_seed,

    output logic [7:0]              wots_msg [0:WOTS_LEN-1],

    output logic [7:0]              wots_c_addr_layer,
    output logic [63:0]             wots_c_addr_tree,
    output logic [31:0]             wots_c_addr_keypair,
    output logic [31:0]             wots_leaf_idx,

    input  logic                    wots_leaf_valid,
    input  logic [8*N-1:0]          wots_leaf_out,

    // WOTS Verify Stream (Nhận chữ ký WOTS từ SSM/Top)
    output logic                    wots_sig_in_valid,
    input  logic                    wots_sig_in_ready,
    output logic [8*N-1:0]          wots_sig_in_data,
    
        // WOTS Sign Stream
    input  logic                    wots_sig_out_valid,
    output logic                    wots_sig_out_ready,
    input  logic [8*N-1:0]          wots_sig_out_data,

    // ============================================================
    // ============================================================
    // 1. Signature In Stream (chỉ dùng Verify Mode)
    input  logic                    top_sig_in_valid,
    output logic                    top_sig_in_ready,
    input  logic [8*N-1:0]          top_sig_in_data
);

    // ============================================================
    // Local parameters
    // ============================================================
    localparam logic [1:0] MODE_KEYGEN = 2'd0;
    localparam logic [1:0] MODE_SIGN   = 2'd1;
    localparam logic [1:0] MODE_VERIFY = 2'd2;
    
    //wots_pk_from_sign
    logic wots_pk_from_sig_start;
    
    // ============================================================
    // FSM STATE (Đã tối ưu, loại bỏ các trạng thái _START và S_DONE)
    // ============================================================
    typedef enum logic [2:0] {
        S_IDLE,
        S_CL_WAIT,
        // VERIFY path
        S_WOTS_VERIFY_WAIT,
        S_COMPUTE_WAIT,
        // SIGN / KEYGEN path
        S_TREE_WAIT
    } state_t;
    
    state_t state, state_n;
 
    //==================================================
    // FSM state register & Data/Done
    //==================================================
    // Tối ưu: Đăng ký (register) tín hiệu done cùng lúc với root
    // để tránh bị lệch chu kỳ khi bỏ S_DONE
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state <= S_IDLE;
            root  <= '0;
            done  <= 1'b0;
        end else begin
            state <= state_n;
            done  <= 1'b0; // Mặc định là 0, sẽ tạo pulse 1 chu kỳ khi xong
            
            case (state)
                S_COMPUTE_WAIT: begin
                    if (compute_done) begin
                        root <= compute_root;
                        done <= 1'b1;
                    end
                end
                
                S_TREE_WAIT: begin
                    if (tree_done) begin
                        root <= tree_root;
                        done <= 1'b1;
                    end
                end
                default: ;
            endcase
        end
    end
    
    //==================================================
    // FSM next state & combinational outputs
    //==================================================
    always_comb begin
        state_n = state;
        
        // Default outputs
        cl_start               = 1'b0;
        wots_pk_from_sig_start = 1'b0;
        compute_start          = 1'b0;
        tree_start             = 1'b0;
        busy                   = 1'b1;
    
        case (state)
            S_IDLE: begin
                busy = 1'b0;
                if (start) begin
                    busy = 1'b1;
                    if (mode == MODE_KEYGEN) begin
                        tree_start = 1'b1;
                        state_n    = S_TREE_WAIT;
                    end else begin
                        cl_start   = 1'b1;
                        state_n    = S_CL_WAIT;
                    end
                end
            end
    
            S_CL_WAIT: begin
                if (cl_done) begin
                    if (mode == MODE_VERIFY) begin
                        wots_pk_from_sig_start = 1'b1; // Bật start ngay lập tức
                        state_n                = S_WOTS_VERIFY_WAIT;
                    end else begin
                        tree_start             = 1'b1; // Bật start ngay lập tức
                        state_n                = S_TREE_WAIT;
                    end
                end
            end
            
            S_WOTS_VERIFY_WAIT: begin
                if (wots_done) begin
                    compute_start = 1'b1; // Bật start ngay lập tức
                    state_n       = S_COMPUTE_WAIT;
                end
            end
            
            S_COMPUTE_WAIT: begin
                if (compute_done) begin
                    state_n = S_IDLE; // Về thẳng IDLE, tín hiệu 'done' đã được xử lý ở always_ff
                end
            end
            
            S_TREE_WAIT: begin
                if (tree_done) begin
                    state_n = S_IDLE; // Về thẳng IDLE
                end
            end
    
            default: state_n = S_IDLE;
        endcase
    end
    
    //==================================================
    // ROUTING STREAM GIAO TIẾP VỚI TOP-LEVEL
    //==================================================
    // Signature Streams

    assign wots_sig_in_valid  = top_sig_in_valid;
    assign top_sig_in_ready   = wots_sig_in_ready;
    assign wots_sig_in_data   = top_sig_in_data;

    // Auth Path Streams
    assign wots_sig_out_ready = 1'b1;

    //==================================================
    // CONSTANT ASSIGNMENTS (Routing Control Data)
    //==================================================
    // Chain length
    assign cl_msg = message_digest;
    always_comb begin
        for (int i = 0; i < WOTS_LEN; i++) begin
            wots_msg[i] = cl_lengths[i];
        end
    end        
    assign tree_pub_seed        = pub_seed;
    assign tree_leaf_idx        = (mode == MODE_KEYGEN) ? 32'hFFFFFFFF : leaf_idx;
    assign tree_idx_offset      = 0;
    assign tree_height          = TREE_HEIGHT;
    
    assign tree_c_addr_layer    = c_addr_layer;
    assign tree_c_addr_tree     = c_addr_tree;
    assign tree_c_addr_keypair  = c_addr_keypair;
    
    //==================================================
    // Pass-through tree <-> wots
    //==================================================
    assign tree_gen_leaf_done = wots_done;
    assign tree_gen_leaf_out  = wots_leaf_out;
    
    assign wots_mode  = mode;
    assign wots_sk_seed  = sk_seed;
    assign wots_pub_seed = pub_seed;
    
    assign wots_start = (mode == MODE_VERIFY) ? wots_pk_from_sig_start : tree_gen_leaf_start;
    
    assign wots_c_addr_layer = (mode == MODE_KEYGEN) ? (SUBTREE_LAYER - 1) : (mode == MODE_VERIFY) ? c_addr_layer : tree_gen_leaf_addr_layer;
    assign wots_c_addr_tree    = (mode == MODE_VERIFY) ? c_addr_tree : tree_gen_leaf_addr_tree;
    assign wots_c_addr_keypair = c_addr_keypair;    //Same leaf idx.
    assign wots_leaf_idx = (mode == MODE_VERIFY) ? c_addr_keypair : tree_gen_leaf_idx; //Copy addr_keypair
    
    //==================================================
    // Pass-through compute_root
    //==================================================
    assign compute_leaf  = wots_leaf_out;
    
    assign compute_pub_seed = pub_seed;
    assign compute_leaf_idx = leaf_idx;
    assign compute_idx_offset = '0;
    assign compute_tree_height = TREE_HEIGHT;
    assign compute_c_addr_layer = c_addr_layer;
    assign compute_c_addr_tree = c_addr_tree;
    assign compute_c_addr_keypair = c_addr_keypair;
    
endmodule
