`timescale 1ns / 1ps
`default_nettype wire

module treehash_opt #(
    parameter int N = 16,
    parameter int MAX_HEIGHT = 12
)(
    // Global signal
    input  logic               clk,
    input  logic               rst_n,
    
    // Control signal
    input  logic               start,
    output logic               done,
    output logic               busy,
        
    input  logic [31:0]        leaf_idx,
    input  logic [31:0]        idx_offset,
    input  logic [31:0]        tree_height, // input FORS TREE HEIGHT 12 or MERKLE TREE HEIGHT 9
    
    // from Merkle / Hypertree controller
    input  logic [7:0]         c_addr_layer,
    input  logic [63:0]        c_addr_tree,
    input  logic [31:0]        c_addr_keypair,

    // gen_leaf from WOTS / FORS
    output logic               gen_leaf_start,
    output logic [31:0]        gen_leaf_idx,  // same gen_leaf_addr_keypair
    output logic [255:0]       gen_leaf_addr, // ignore
    // Subtree context only
    output logic [7:0]         gen_leaf_addr_layer,
    output logic [63:0]        gen_leaf_addr_tree,
    output logic [31:0]        gen_leaf_addr_keypair, // same leaf_idx, ignore
    input  logic               gen_leaf_done,
    input  logic [8*N-1:0]     gen_leaf_out,

    // thash
    output logic               thash_start,
    output logic [1:0]         thash_mode,
    output logic               thash_in_valid,
    output logic               thash_in_last,
    output logic [8*N-1:0]     thash_in_block,
    output logic [255:0]       thash_addr_in,
    input  logic               thash_seed_done,
    input  logic               thash_done,
    input  logic               thash_busy,
    input  logic [8*N-1:0]     thash_out,
    
    // Addr core interface for thash
    output logic [7:0]         addr_layer,
    output logic [63:0]        addr_tree,
    output logic [31:0]        addr_keypair,
    output logic [2:0]         addr_type,  
    output logic [7:0]         addr_tree_height,
    output logic [31:0]        addr_tree_index,
    input  logic [255:0]       addr_out,
    
    // TREEHASH out
    output logic               auth_path_valid,
    output logic [7:0]         auth_path_level,
    output logic [8*N-1:0]     auth_path_data,
    output logic [8*N-1:0]     root
);

    // ============================================================
    // Registers
    // ============================================================
    logic [31:0] idx;
    logic [31:0] h;

    logic [31:0] internal_idx;
    logic [31:0] internal_leaf;
    logic [31:0] internal_idx_offset;

    logic [255:0] tree_addr;
    logic [8*N-1:0] curr_node;
    logic [8*N-1:0] stack_mem [0:MAX_HEIGHT-1];

    wire [31:0] max_idx = (32'd1 << tree_height) - 1;

    // ============================================================
    // FSM (8 Super-States Optimized)
    // ============================================================
    typedef enum logic [3:0] {
        S_IDLE       = 4'd0,
        S_GEN_LEAF   = 4'd1,
        S_WAIT_LEAF  = 4'd2,
        S_EVALUATE   = 4'd3,  // Gộp: Check Root, Left/Right Node, Stack, AuthPath
        S_THASH_INIT = 4'd4,
        S_THASH_PHASE = 4'd5,
        S_THASH_L    = 4'd6,  // Đẩy Node Trái (Từ Stack)
        S_THASH_R    = 4'd7,  // Đẩy Node Phải (Từ Curr)
        S_WAIT_THASH = 4'd8
    } state_t;

    state_t state, state_n;

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) state <= S_IDLE;
        else        state <= state_n;
    end

    // ============================================================
    // Next State Logic
    // ============================================================
    always_comb begin
        state_n = state;
        case (state)
            S_IDLE:       
                if (start) state_n = S_GEN_LEAF;
                
            S_GEN_LEAF:   
                state_n = S_WAIT_LEAF;
                
            S_WAIT_LEAF:  
                if (gen_leaf_done) state_n = S_EVALUATE;
                
            S_EVALUATE: begin
                if (h == tree_height) begin
                    state_n = S_IDLE; // Hoàn tất tính toán root
                end else if ((internal_idx & 1) == 0 && idx < max_idx) begin
                    state_n = S_GEN_LEAF; // Là Node trái -> Quay lại tạo lá
                end else begin
                    state_n = S_THASH_INIT; // Là Node phải -> Gộp nhánh
                end
            end
                
            S_THASH_INIT:                  state_n = S_THASH_PHASE;
            S_THASH_PHASE:                 state_n = S_THASH_L;
            S_THASH_L:    state_n = S_THASH_R;
            S_THASH_R:    state_n = S_WAIT_THASH;
            
            S_WAIT_THASH: 
                if (thash_done) state_n = S_EVALUATE; // Vòng lặp đệ quy gộp
                
            default: state_n = S_IDLE;
        endcase
    end

    // ============================================================
    // Datapath Output Decode
    // ============================================================
    always_comb begin
        // Defaults
        gen_leaf_start = 1'b0;
        gen_leaf_idx   = idx + idx_offset;
        gen_leaf_addr  = tree_addr;

        thash_start    = 1'b0;
        thash_mode     = 2'd1; // THASH_2 (Merge 2 blocks)
        thash_in_valid = 1'b0;
        thash_in_last  = 1'b0;
        thash_in_block = '0;
        thash_addr_in  = tree_addr;

        root = curr_node;
        done = 1'b0;
        busy = (state != S_IDLE);

        case (state)
            S_GEN_LEAF: begin
                gen_leaf_start = 1'b1;
            end
            S_EVALUATE: begin
                // Cấp cờ done nội suy trong 1 chu kỳ khi đạt đỉnh cây
                if (h == tree_height) done = 1'b1;
            end
            S_THASH_INIT: begin
                thash_start = 1'b1;
            end

            S_THASH_PHASE: begin    //WHEN SHARE thash need 1 cycle to change all driect signal 
                thash_start = 1;
            end

            S_THASH_L: begin
                thash_start = 0;
                thash_in_valid = 1'b1;
                thash_in_block = stack_mem[h];
            end
            S_THASH_R: begin
                thash_start = 0;
                thash_in_valid = 1'b1;
                thash_in_last  = 1'b1;
                thash_in_block = curr_node;
            end
            default: ;
        endcase
    end

    // ============================================================
    // Address Core pre-configuration
    // ============================================================
    always_comb begin
        addr_layer   = c_addr_layer;
        addr_tree    = c_addr_tree;
        addr_keypair = c_addr_keypair;
        
        if (state == S_EVALUATE || state == S_THASH_INIT || state == S_THASH_L || state == S_THASH_R || state == S_WAIT_THASH) begin
            addr_type = (tree_height == 31'd3) ? 3'd2 : 3'd3;   //check tree_height merkle type 2 or FORS type 3 to set addr type
            addr_tree_height = h[7:0] + 8'd1;
            addr_tree_index  = (internal_idx_offset >> 1) + (internal_idx >> 1);
        end else begin
            addr_type = 3'd2; // SPX_ADDR_TYPE_HASHTREE
            addr_tree_height = 8'd0;
            addr_tree_index  = 32'd0;
        end
    end

    // ============================================================
    // Sequential Logic & Memory Updates
    // ============================================================
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            idx <= '0;
            h   <= '0;
            for (int i=0; i<MAX_HEIGHT; i++) stack_mem[i] <= '0;
            tree_addr <= '0;
            curr_node <= '0;
            internal_idx <= '0;
            internal_leaf <= '1;
            internal_idx_offset <= '0;
            auth_path_valid <= 1'b0;
            auth_path_level <= '0;
            auth_path_data  <= '0;
        end else begin
            // Tắt cờ valid của AuthPath sau 1 chu kỳ
            auth_path_valid <= 1'b0;

            case (state)
                S_IDLE: begin
                    if (start) begin
                        idx <= '0;
                        tree_addr <= addr_out;
                    end
                end
                S_WAIT_LEAF: begin
                    if (gen_leaf_done) begin
                        curr_node <= gen_leaf_out;
                        h <= '0;
                        internal_idx <= idx;
                        internal_leaf <= leaf_idx;
                        internal_idx_offset <= idx_offset;
                    end
                end
                S_EVALUATE: begin
                    // Bắt trúng Node Siblings -> Sinh AuthPath On-the-fly
                    if ((internal_idx ^ internal_leaf) == 1 && h != tree_height) begin
                        auth_path_valid <= 1'b1;
                        auth_path_level <= h[7:0];
                        auth_path_data  <= curr_node;
                    end

                    if (h == tree_height) begin
                        // Đã lên tới đỉnh
                    end
                    else if ((internal_idx & 1) == 0 && idx < max_idx) begin
                        // Nạp Node trái vào Stack
                        stack_mem[h] <= curr_node;
                        idx <= idx + 1'b1;
                    end
                    else begin
                        // Chuẩn bị địa chỉ cho Node phải băm gộp
                        tree_addr <= addr_out;
                    end
                end
                S_WAIT_THASH: begin
                    if (thash_done) begin
                        // Cập nhật kết quả băm mới, tịnh tiến lên tầng cây kế tiếp
                        curr_node <= thash_out;
                        h <= h + 1'b1;
                        internal_idx <= internal_idx >> 1;
                        internal_leaf <= internal_leaf >> 1;
                        internal_idx_offset <= internal_idx_offset >> 1;
                    end
                end
                default: ;
            endcase
        end
    end

    // ============================================================
    // Forwarding Assignments
    // ============================================================
    assign gen_leaf_addr_layer   = c_addr_layer;
    assign gen_leaf_addr_tree    = c_addr_tree;
    assign gen_leaf_addr_keypair = c_addr_keypair;
    
endmodule
`default_nettype wire
`default_nettype wire