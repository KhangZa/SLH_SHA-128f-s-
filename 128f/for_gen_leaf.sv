module fors_gen_leaf #(
    parameter int N = 16
)(
    input  logic             clk,
    input  logic             rst_n,
    
    // Control từ treehash_x1
    input  logic             start,
    input  logic [31:0]      addr_idx,          // tree_index từ treehash
    output logic             done,

    // Các trường addr cơ bản từ cấp trên (layer/tree/keypair đã set)
    input  logic [7:0]       c_addr_layer,
    input  logic [63:0]      c_addr_tree,
    input  logic [31:0]      c_addr_keypair,
    
    // ─── Giao tiếp addr_core (chuẩn tên port) ──────────────────────────────
    output logic [7:0]       addr_layer,
    output logic [63:0]      addr_tree,
    output logic [31:0]      addr_keypair,
    output logic [2:0]       addr_type,
    output logic [7:0]       addr_chain,
    output logic [7:0]       addr_hash,
    output logic [7:0]       addr_tree_height,
    output logic [31:0]      addr_tree_index,
    input  logic [255:0]     addr_out,          // addr hoàn chỉnh từ addr_core
    
    // prf_addr interface
    output logic             prf_start,
    input  logic             prf_ready,
    output logic [255:0]     prf_addr_in,
    input  logic [N*8-1:0]   prf_out,
    
    // thash_128s interface
    output logic             thash_start,
    output logic [1:0]       thash_mode,
    output logic             thash_in_valid,
    output logic             thash_in_last,
    output logic [N*8-1:0]   thash_in_block,
    output logic [255:0]     thash_addr_in,
    input  logic             thash_done,
    input  logic             thash_busy,
    input  logic [N*8-1:0]   thash_out,
    
    output logic [N*8-1:0]   leaf_out
);

    localparam logic [2:0] ADDR_FORSPRF  = 3'd6;  // SPX_ADDR_TYPE_FORSPRF = 6
    localparam logic [2:0] ADDR_FORSTREE = 3'd3;  // SPX_ADDR_TYPE_FORSTREE = 3
    
    // ─── State (current) và state_n (next) ─────────────────────────────────
    typedef enum logic [3:0] {
        IDLE         = 4'd0,
        PRF_PHASE    = 4'd1,    // set FORSPRF + start PRF
        WAIT_PRF     = 4'd2,
        THASH_INIT   = 4'd3,    // set FORSTREE + start THASH
        THASH_PHASE  = 4'd4,    // set FORSTREE + start THASH
        WAIT_SEED    = 4'd5,    // chờ thash_out_seed_done
        STREAM       = 4'd6,
        WAIT_THASH   = 4'd7,
        DONE         = 4'd8
    } state_t;

    state_t state, state_n;

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n)
            state <= IDLE;
        else
            state <= state_n;
    end

    always_comb begin
        state_n = state;

        case (state)
            IDLE:         if (start)                    state_n = PRF_PHASE;
            PRF_PHASE:                                  state_n = WAIT_PRF;
            WAIT_PRF:     if (prf_ready)                state_n = THASH_INIT;
            THASH_INIT:                                 state_n = THASH_PHASE;
            THASH_PHASE:                                state_n = STREAM;
            STREAM:                                     state_n = WAIT_THASH;
            WAIT_THASH:   if (thash_done)               state_n = DONE;
            DONE:                                       state_n = IDLE;
            default:                                    state_n = IDLE;
        endcase
    end

    // ─── Addr_core control (set động type & index) ─────────────────────────
    always_comb begin
        // Copy base từ cấp trên
        addr_layer       = c_addr_layer;
        addr_tree        = c_addr_tree;
        addr_keypair     = c_addr_keypair;

        // FORS không dùng
        addr_chain       = 8'h00;
        addr_hash        = 8'h00;
        addr_tree_height = 8'h00;

        // Set động
        addr_tree_index  = addr_idx;           // từ treehash
        addr_type = ADDR_FORSPRF;              // FORSPRF
        case (state)
            PRF_PHASE: begin
                addr_type = ADDR_FORSPRF;              // FORSPRF
            end

            THASH_INIT, THASH_PHASE, WAIT_SEED, STREAM, WAIT_THASH: begin
                addr_type = ADDR_FORSTREE;              // FORSTREE
            end

            default: ;
        endcase
    end

    // ─── Output logic ──────────────────────────────────────────────────────
    always_comb begin
        prf_start       = 1'b0;
        thash_start     = 1'b0;
        thash_in_valid  = 1'b0;
        thash_in_last   = 1'b0;
        done            = 1'b0;

        prf_addr_in     = addr_out;            // addr đã set từ addr_core

        thash_addr_in   = addr_out;
        thash_in_block  = prf_out;
        thash_mode      = 2'b00;               // THASH_1

        case (state)
            PRF_PHASE: begin
                prf_start = 1'b1;
            end

            THASH_INIT: begin
                thash_start = 1'b1;
            end

            STREAM: begin
                if(thash_busy)
                    thash_start     = 1'b0;
                thash_in_valid  = 1'b1;
                thash_in_last   = 1'b1;
            end

            DONE: begin
                done       = 1'b1;
            end

            default: ;
        endcase
    end

    // ─── Leaf output đồng bộ ───────────────────────────────────────────────
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            leaf_out <= '0;
        end else if (state == WAIT_THASH && thash_done) begin
            leaf_out <= thash_out;
        end
    end
    
endmodule