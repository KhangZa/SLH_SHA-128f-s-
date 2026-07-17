`timescale 1ns / 1ps
`default_nettype wire
//300 ALMS 370 FFs
// Ultra-Optimized compute ROOT with streaming auth path interface
// Tối đa hóa tốc độ (giấu độ trễ RAM) và giảm tối đa flip-flops
module compute_root_sopt
#(
    parameter int N = 16,
    parameter int MAX_HEIGHT = 12
)
(
    input  logic clk,
    input  logic rst_n,
    input  logic start,
    
    input  logic [N*8-1:0] leaf,
    
    // ----------------------------------------------------
    // Stream Auth Path Interface (Verify Phase)
    // ----------------------------------------------------
    output logic                           auth_req_valid,
    output logic [7:0]                     auth_req_level,
    input  logic                           auth_resp_valid,
    input  logic [N*8-1:0]                 auth_resp_data,
    // ----------------------------------------------------

    input  logic [31:0] leaf_idx,
    input  logic [31:0] idx_offset,
    input  logic [31:0] tree_height, // input FORS TREE HEIGHT 12 or MERKLE TREE HEIGHT 9
    input  logic [7:0]  c_addr_layer,
    input  logic [63:0] c_addr_tree,
    input  logic [31:0] c_addr_keypair,

    //Output Compute Root
    output logic [N*8-1:0] root,
    output logic done,
    output logic busy,

    // thash_128s IO
    output logic thash_start,
    output logic [1:0] thash_mode,
    input  logic thash_busy,
    input  logic thash_done,
    output logic thash_in_valid,
    output logic thash_in_last,
    output logic [8*N-1:0] thash_in_block,
    output logic [255:0]   thash_addr_in,
    input  logic [8*N-1:0] thash_block_out,

    // addr_core IO
    output logic [7:0]  addr_layer,
    output logic [63:0] addr_tree,
    output logic [31:0] addr_keypair,
    output logic [2:0]  addr_type,
    output logic [7:0]  addr_chain,
    output logic [7:0]  addr_hash,
    output logic [7:0]  addr_tree_height,
    output logic [31:0] addr_tree_index,
    input  logic [255:0] addr_out
);

    localparam int HEIGHT_CNT_W = $clog2(MAX_HEIGHT + 1);

    // ============================================================
    // INTERNAL REGISTERS
    // ============================================================
    logic [HEIGHT_CNT_W-1:0] height_cnt, height_cnt_n;
    logic [31:0] curr_leaf_idx, curr_leaf_idx_n;
    logic [31:0] curr_idx_offset, curr_idx_offset_n;
    logic [7:0]  addr_tree_height_r, addr_tree_height_r_n;
    logic [31:0] addr_tree_index_r, addr_tree_index_r_n;

    // Tối ưu hóa: Dùng 1 node duy nhất thay vì buffer_left/right
    logic [N*8-1:0] current_node, current_node_n;
    logic [N*8-1:0] fetched_auth_node, fetched_auth_node_n;
    logic           auth_node_ready, auth_node_ready_n;

    // ============================================================
    // FSM STATE DECLARATION
    // ============================================================
    typedef enum logic [3:0] {
        S_IDLE,
        S_REQ_FIRST,
        S_WAIT_FIRST,
        S_THASH_START,
        S_STREAM_L,
        S_STREAM_R,
        S_WAIT_HASH,
        S_WAIT_RAM,
        S_UPDATE,
        S_FINISH
    } state_t;

    state_t state, state_n;

    // ============================================================
    // 1) FSM STATE TRANSITION
    // ============================================================
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) state <= S_IDLE;
        else        state <= state_n;
    end

    always_comb begin
        state_n = state;

        case (state)
            S_IDLE:
                if (start) state_n = S_REQ_FIRST;

            S_REQ_FIRST:
                state_n = S_WAIT_FIRST;

            S_WAIT_FIRST:
                if (auth_node_ready) state_n = S_THASH_START;

            S_THASH_START:
                state_n = S_STREAM_L;

            S_STREAM_L:
                state_n = S_STREAM_R;

            S_STREAM_R:
                state_n = S_WAIT_HASH;

            S_WAIT_HASH: begin
                // Transition depends mainly on thash completion
                if (thash_done) begin
                    if (height_cnt == tree_height - 1)
                        state_n = S_FINISH;
                    else if (auth_node_ready)
                        state_n = S_UPDATE;
                    else
                        state_n = S_WAIT_RAM;
                end
            end

            S_WAIT_RAM: begin
                if (auth_node_ready)
                    state_n = S_UPDATE;
            end

            S_UPDATE:
                state_n = S_THASH_START;

            S_FINISH:
                state_n = S_IDLE;

            default: state_n = S_IDLE;
        endcase
    end

    assign busy = (state != S_IDLE && state != S_FINISH);
    assign done = (state == S_FINISH);
    assign root = current_node; // Gán trực tiếp, xóa biến root dư thừa

    // ============================================================
    // 2) FSM CONTROL LOGIC (thash & auth_req)
    // ============================================================
    always_comb begin
        thash_start     = 1'b0;
        thash_in_valid  = 1'b0;
        thash_in_last   = 1'b0;
        thash_in_block  = '0;
        thash_mode      = 2'd1;
        thash_addr_in   = addr_out;

        auth_req_valid  = 1'b0;
        auth_req_level  = 8'd0;

        case (state)
            S_REQ_FIRST: begin
                auth_req_valid = 1'b1;
                auth_req_level = 8'd0;
            end

            S_THASH_START: begin
                thash_start = 1'b1;
            end

            S_STREAM_L: begin
                thash_in_valid = 1'b1;
                thash_in_last  = 1'b0;
                // ULTRA-OPT: Mux trực tiếp, bỏ buffer_left/right
                if (curr_leaf_idx & 1) thash_in_block = fetched_auth_node;
                else                   thash_in_block = current_node;
            end

            S_STREAM_R: begin
                thash_in_valid = 1'b1;
                thash_in_last  = 1'b1;
                if (curr_leaf_idx & 1) thash_in_block = current_node;
                else                   thash_in_block = fetched_auth_node;

                // ULTRA-OPT: Pre-fetch node tiếp theo NGAY KHI tiêu thụ xong node hiện tại
                // Nhờ vậy toàn bộ độ trễ truy xuất RAM sẽ bị che lấp bởi thời gian SHA băm
                if (height_cnt < tree_height - 1) begin
                    auth_req_valid = 1'b1;
                    auth_req_level = 8'(height_cnt) + 8'd1;
                end
            end
        endcase
    end

    // ============================================================
    // 3) REGISTER UPDATE (DATA LOGIC)
    // ============================================================
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            height_cnt         <= '0;
            curr_leaf_idx      <= '0;
            curr_idx_offset    <= '0;
            addr_tree_height_r <= '0;
            addr_tree_index_r  <= '0;
            current_node       <= '0;
            fetched_auth_node  <= '0;
            auth_node_ready    <= 1'b0;
        end else begin
            height_cnt         <= height_cnt_n;
            curr_leaf_idx      <= curr_leaf_idx_n;
            curr_idx_offset    <= curr_idx_offset_n;
            addr_tree_height_r <= addr_tree_height_r_n;
            addr_tree_index_r  <= addr_tree_index_r_n;
            current_node       <= current_node_n;
            fetched_auth_node  <= fetched_auth_node_n;
            auth_node_ready    <= auth_node_ready_n;
        end
    end

    always_comb begin
        height_cnt_n         = height_cnt;
        curr_leaf_idx_n      = curr_leaf_idx;
        curr_idx_offset_n    = curr_idx_offset;
        addr_tree_height_r_n = addr_tree_height_r;
        addr_tree_index_r_n  = addr_tree_index_r;
        current_node_n       = current_node;
        fetched_auth_node_n  = fetched_auth_node;
        auth_node_ready_n    = auth_node_ready;

        case (state)
            S_IDLE: begin
                if (start) begin
                    current_node_n       = leaf;
                    curr_leaf_idx_n      = leaf_idx;      // BUG FIX: Do NOT shift here!
                    curr_idx_offset_n    = idx_offset;    // BUG FIX: Do NOT shift here!
                    height_cnt_n         = '0;
                    addr_tree_height_r_n = 8'd1;
                    addr_tree_index_r_n  = (leaf_idx >> 1) + (idx_offset >> 1);
                end
            end

            S_REQ_FIRST: begin
                auth_node_ready_n = 1'b0;
            end

            S_STREAM_R: begin
                if (height_cnt < tree_height - 1) begin
                    auth_node_ready_n = 1'b0;
                end
            end

            S_WAIT_HASH: begin
                if (thash_done) begin
                    // Bắt kết quả SHA ngay khi có done
                    current_node_n = thash_block_out;
                end
            end

            S_UPDATE: begin
                // Tính toán địa chỉ trước cho chu kỳ sau, xóa bỏ state S_PREPARE để chạy nhanh hơn
                height_cnt_n         = height_cnt + 1;
                curr_leaf_idx_n      = curr_leaf_idx >> 1;
                curr_idx_offset_n    = curr_idx_offset >> 1;
                addr_tree_height_r_n = height_cnt_n + 8'd1;
                // Sử dụng giá trị NEXT của curr_leaf_idx_n vì S_PREPARE đã bị loại bỏ
                addr_tree_index_r_n  = (curr_leaf_idx_n >> 1) + (curr_idx_offset_n >> 1);
            end
        endcase

        // Global capture logic cho RAM: Đặt sau block case để ưu tiên ghi đè, 
        // phòng trường hợp RAM cực nhanh phản hồi trong 0 chu kỳ.
        if (auth_resp_valid) begin
            fetched_auth_node_n = auth_resp_data;
            auth_node_ready_n   = 1'b1;
        end
    end

    // ============================================================
    // ADDR CORE FIXED CONNECTIONS
    // ============================================================
    assign addr_layer       = c_addr_layer;
    assign addr_tree        = c_addr_tree;
    assign addr_keypair     = c_addr_keypair;
    assign addr_type        = (tree_height == 31'd3) ? 3'd2 : 3'd3;  //check tree_height merkle type 2 or FORS type 3 to set addr type
    assign addr_chain       = 8'd0;
    assign addr_hash        = 8'd0;
    
    // Gán trực tiếp từ thanh ghi
    assign addr_tree_height = addr_tree_height_r;
    assign addr_tree_index  = addr_tree_index_r;

endmodule
