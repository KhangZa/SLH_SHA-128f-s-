`timescale 1ns / 1ps
//293 ALMs 289 FFs
module wots_core_stream #(
    parameter int N         = 16,   // hash size in bytes
    parameter int WOTS_W    = 16,   // Winternitz parameter
    parameter int WOTS_LEN  = 35
)(
    input  logic               clk,
    input  logic               rst_n,

    // ------------------------------------------------------------
    // Control
    // ------------------------------------------------------------
    input  logic               start,
    input  logic [1:0]         mode,        // 0=KEYGEN,1=SIGN,2=VERIFY
    output logic               wots_done,

    // ------------------------------------------------------------
    // Seeds
    // ------------------------------------------------------------
    input  logic [8*N-1:0]     sk_seed,
    input  logic [8*N-1:0]     pub_seed,
    
    // ------------------------------------------------------------
    // Message (base-w)
    // ------------------------------------------------------------
    input  logic [7:0]         msg [0:WOTS_LEN-1],

    // ------------------------------------------------------------
    // ADDR from Tree Hash
    // ------------------------------------------------------------
    input  logic [7:0]   c_addr_layer,
    input  logic [63:0]  c_addr_tree,
    input  logic [31:0]  c_addr_keypair, //same leaf_idx
    input  logic [31:0]  wots_leaf_idx,
    
    // ------------------------------------------------------------
    // WOTS SET ADDR CORE
    // ------------------------------------------------------------
    output logic [2:0]         addr_type,
    output logic [7:0]         addr_chain,
    output logic [7:0]         addr_hash,
    input  logic [255:0]       addr_out,

    output logic [7:0]         addr_layer,
    output logic [63:0]        addr_tree,
    output logic [31:0]        addr_keypair,
    
    // ------------------------------------------------------------
    // PRF
    // ------------------------------------------------------------
    output logic               prf_start,
    input  logic               prf_ready,
    output logic [255:0]       prf_addr_in,
    output logic [8*N-1:0]     prf_sk_seed,  
    output logic [8*N-1:0]     prf_pub_seed, 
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
    input  logic               thash_out_seed_done,
    
    output logic [255:0]       thash_addr_in,
    output logic [8*N-1:0]     thash_pub_seed, 
    input  logic [8*N-1:0]     thash_out,
    
    // ------------------------------------------------------------
    // THASH (Direct Buffer Write)
    // ------------------------------------------------------------
    output logic               thash_buf_we,
    output logic [5:0]         thash_buf_idx,
    output logic [8*N-1:0]     thash_buf_data,

    // ------------------------------------------------------------
    // WOTS signature stream (VERIFY IN)
    // ------------------------------------------------------------
    input  logic               sig_in_valid,
    output logic               sig_in_ready,
    input  logic [8*N-1:0]     sig_in_data,
    
    // ------------------------------------------------------------
    // WOTS signature stream (SIGN OUT)
    // ------------------------------------------------------------
    output logic               sig_valid,
    output logic [7:0]         sig_chain,
    output logic [8*N-1:0]     sig_data,
    
    // ------------------------------------------------------------
    // LEAF output (to Merkle)
    // ------------------------------------------------------------
    output logic               leaf_valid,
    output logic [8*N-1:0]     leaf_out
);

    // ============================================================
    // Local parameters
    // ============================================================
    localparam logic [1:0] MODE_KEYGEN = 2'd0;
    localparam logic [1:0] MODE_SIGN   = 2'd1;
    localparam logic [1:0] MODE_VERIFY = 2'd2;

    localparam logic       ADDR_WOTS     = 1'b0;
    localparam logic       ADDR_WOTS_PK  = 1'b1;
    localparam logic [2:0] ADDR_WOTS_PRF = 3'd5;
    
    localparam logic [1:0] THASH_1 = 2'd0;
    localparam logic [1:0] THASH_2 = 2'd1;
    localparam logic [1:0] THASH_WOTS = 2'd2;
    
    // ============================================================
    // ADDR from Tree Hash
    // ============================================================
    assign addr_layer   = c_addr_layer;
    assign addr_tree    = c_addr_tree;
    assign addr_keypair = wots_leaf_idx;
    
    // ============================================================
    // FSM states
    // ============================================================
    typedef enum logic [4:0] {
        IDLE,
        INIT,
        LOAD_CHAIN,
        GEN_SK,
        CHAIN_CHECK,
        CHAIN_HASH,
        CHAIN_INC,
        CHAIN_DONE,
        NEXT_CHAIN,
        PK_HASH_INIT,
        PK_HASH_DONE,
        DONE
    } wots_state_t;

    wots_state_t state, state_n;

    // ============================================================
    // Internal registers
    // ============================================================
    logic [$clog2(WOTS_LEN)-1:0] chain_idx;
    logic [$clog2(WOTS_W)-1:0]   hash_idx;
    logic [$clog2(WOTS_W)-1:0]   chain_len;

    logic [8*N-1:0] chain_val;

    // ============================================================
    // FSM state register
    // ============================================================
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) state <= IDLE;
        else        state <= state_n;
    end

    // ============================================================
    // Next-state logic
    // ============================================================
    always_comb begin
        state_n = state;
        case (state)
            IDLE:
                if (start) state_n = INIT;

            INIT:
                state_n = LOAD_CHAIN;

            LOAD_CHAIN:
                if (mode == MODE_VERIFY) state_n = sig_in_valid ? CHAIN_CHECK : LOAD_CHAIN;
                else                     state_n = GEN_SK;

            GEN_SK:
                if (prf_ready) state_n = CHAIN_CHECK;

            CHAIN_CHECK:
                state_n = (hash_idx < chain_len) ? CHAIN_HASH : CHAIN_DONE;

            CHAIN_HASH:
                if (thash_done) state_n = CHAIN_INC;

            CHAIN_INC:
                state_n = CHAIN_CHECK;

            CHAIN_DONE:
                state_n = NEXT_CHAIN;

            NEXT_CHAIN:
                if (chain_idx < WOTS_LEN-1) state_n = LOAD_CHAIN;       
                else                        state_n = PK_HASH_INIT; 
            
            PK_HASH_INIT:
                state_n = PK_HASH_DONE;
                    
            PK_HASH_DONE:
                if (thash_done) state_n = DONE;

            DONE:
                if (!start) state_n = IDLE;
        endcase
    end

    // ============================================================
    // Output / control decode
    // ============================================================
    always_comb begin
        wots_done       = 1'b0;
        leaf_valid      = 1'b0;
        sig_in_ready    = 1'b0;
        prf_start       = 1'b0;
        thash_start     = 1'b0;
        thash_in_valid  = 1'b0;
        thash_in_last   = 1'b0;
        thash_buf_we    = 1'b0;
        thash_buf_idx   = '0;
        thash_buf_data  = '0;

        addr_type       = ADDR_WOTS;
        addr_chain      = chain_idx;
        addr_hash       = (mode == MODE_VERIFY) ? msg[chain_idx] + hash_idx : hash_idx;
            
        prf_addr_in     = addr_out;
        prf_sk_seed     = sk_seed;
        prf_pub_seed    = pub_seed;

        thash_addr_in   = addr_out;
        thash_pub_seed  = pub_seed;
        thash_in_block  = chain_val;
        thash_mode      = THASH_1;
        leaf_out        = thash_out;

        case (state)
            LOAD_CHAIN: begin
                if (mode == MODE_VERIFY)
                    sig_in_ready = 1'b1;
            end

            GEN_SK: begin
                if (mode != MODE_VERIFY) begin
                    addr_type = ADDR_WOTS_PRF;
                    prf_start = 1'b1;
                end
            end

            CHAIN_HASH: begin
                thash_start    = 1'b1;
                thash_in_valid = 1'b1;
                thash_in_last  = 1'b1;
            end

            CHAIN_DONE: begin
                // Ghi on-the-fly dữ liệu chuỗi vào buffer thash (offset là 2)
                thash_buf_we   = 1'b1;
                thash_buf_idx  = 6'd2 + chain_idx; 
                thash_buf_data = chain_val;
            end

            PK_HASH_INIT: begin
                addr_type      = ADDR_WOTS_PK;
                addr_chain     = '0; 
                addr_hash      = '0;
                thash_mode     = THASH_WOTS;
                thash_start    = 1'b1;
            end
            
            PK_HASH_DONE: begin
                addr_type      = ADDR_WOTS_PK;
                addr_chain     = '0; 
                addr_hash      = '0;
                thash_mode     = THASH_WOTS;
                if (thash_done) leaf_valid = 1'b1;
            end

            DONE: begin
                wots_done = 1'b1;
            end
        endcase
    end

    // ============================================================
    // Datapath registers
    // ============================================================
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            chain_idx <= '0;
            hash_idx  <= '0;
            chain_val <= '0;
            sig_valid <= 1'b0;
            sig_chain <= '0;
            sig_data  <= '0;
        end else begin
            sig_valid <= 1'b0; // Default deassert
            case (state)
                INIT:
                    chain_idx <= '0;

                LOAD_CHAIN: begin
                    hash_idx <= '0;
                    if (mode == MODE_KEYGEN || mode == MODE_SIGN) begin
                        chain_len <= WOTS_W - 1;
                    end else begin
                        if (sig_in_valid) begin
                            chain_len <= WOTS_W - 1 - msg[chain_idx];
                            chain_val <= sig_in_data;
                        end
                    end
                end

                GEN_SK:
                    if (prf_ready) chain_val <= prf_out;

                CHAIN_HASH: begin
                    if (thash_done) chain_val <= thash_out;
                    if (mode == MODE_SIGN && hash_idx == msg[chain_idx] && wots_leaf_idx == c_addr_keypair) begin 
                        sig_valid <= 1'b1;
                        sig_chain   <= chain_idx;
                        sig_data  <= chain_val;
                    end else
                        sig_valid <= 1'b0;
                end    
                CHAIN_INC: begin
                    hash_idx <= hash_idx + 1'b1;
                end
                        
                CHAIN_DONE: begin
                    if (mode == MODE_SIGN && hash_idx == msg[chain_idx] && wots_leaf_idx == c_addr_keypair) begin 
                            sig_valid <= 1'b1; // sig_i  case msg[chain_idx] == wots_w
                            sig_chain   <= chain_idx;
                            sig_data  <= chain_val;
                        end else
                            sig_valid <= 1'b0;
                end

                NEXT_CHAIN:
                    chain_idx <= chain_idx + 1'b1;
            endcase
        end
    end
endmodule
