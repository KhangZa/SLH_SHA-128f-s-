`timescale 1ns / 1ps
`default_nettype wire
//3832 ALMs 5475 FFs
module thash_stream_128f #(
    parameter int N = 16
)(
    // Global signal
    input  logic               clk,
    input  logic               rst_n,
    
    // Control
    input  logic               start,
    input  logic [1:0]         mode,       // 0: thash_1, 1: thash_2, 2: thash_wots(35), 3: thash_fors(14)
    output logic               busy,
    output logic               done,
    
    // Streaming input
    input  logic               in_valid,
    input  logic               in_last,
    input  logic [8*N-1:0]     in_block,
    
    // Direct Buffer Write Interface
    input  logic               buf_we,
    input  logic [5:0]         buf_idx,
    input  logic [8*N-1:0]     buf_data,
    
    input  logic [255:0]       addr_in,
    
    // SHA256 interface
    output logic               sha_start,
    output logic               sha_next,
    output logic [511:0]       sha_block,
    input  logic               sha_ready,
    input  logic [255:0]       sha_digest,
    input  logic               sha_digest_valid,
    
    // Thash out data
    output logic [8*N-1:0]     out_block
);

    // =====================================================
    // MODE ENCODE
    // =====================================================
    localparam logic [2:0]
        THASH_1    = 3'd0,
        THASH_2    = 3'd1,
        THASH_WOTS = 3'd2,
        THASH_FORS = 3'd3;

    // =====================================================
    // FSM
    // =====================================================
    typedef enum logic [2:0] {
        S_IDLE,
        S_COLLECT,
        S_PREFETCH,
        S_STREAM,
        S_FINAL,
        S_DONE
    } state_t;

    state_t state, next_state;

    // =====================================================
    // Counters & Mode Limits
    // =====================================================
    logic [5:0] blk_cnt;
    logic [5:0] blk_max;
    
    logic [3:0] sha_blk_idx;   // 0..9
    
    always_comb begin
        case (mode)
            THASH_1:    blk_max = 6'd1;
            THASH_2:    blk_max = 6'd2;
            THASH_FORS: blk_max = 6'd33;
            THASH_WOTS: blk_max = 6'd35;
            default:    blk_max = 6'd0;
        endcase
    end

    logic [3:0] sha_blk_max;
    
    always_comb begin
        case (mode)
            THASH_FORS: sha_blk_max = 4'd9;
            THASH_WOTS: sha_blk_max = 4'd10;
            default:    sha_blk_max = 4'd1;
        endcase
    end

    // Dynamic pre-fetch limit calculation based on current sha_blk_idx
    logic [2:0] prefetch_max;
    always_comb begin
        prefetch_max = 3'd5;
        case (mode)
            THASH_1: prefetch_max = 3'd1;
            THASH_2: prefetch_max = 3'd2;
            THASH_FORS: begin
                if (sha_blk_idx == 4'd8)
                    prefetch_max = 3'd3;
            end
            THASH_WOTS: begin
                if (sha_blk_idx == 4'd9)
                    prefetch_max = 3'd1;
            end
            default: ;
        endcase
    end

    // =====================================================
    // STATE REGISTER
    // =====================================================
    logic [2:0] prefetch_cnt;
    logic       prefetch_done;
    
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n)
            state <= S_IDLE;
        else
            state <= next_state;
    end

    // =====================================================
    // NEXT STATE LOGIC
    // =====================================================
    always_comb begin
        next_state = state;

        case (state)
            S_IDLE:
                if (start) begin
                    if (mode == THASH_WOTS || mode == THASH_FORS)
                        next_state = S_PREFETCH;  // Skip S_COLLECT, pre-fetch direct written buffer
                    else
                        next_state = S_COLLECT;
                end
                    
            S_COLLECT:
                if (in_valid && in_last)
                    next_state = S_PREFETCH;

            S_PREFETCH:
                if (prefetch_done)
                    next_state = S_STREAM;
                    
            S_STREAM:
                if (sha_ready && (sha_blk_idx == sha_blk_max - 4'd1))
                    next_state = S_FINAL;

            S_FINAL:
                if (sha_digest_valid)
                    next_state = S_DONE;

            S_DONE:
                next_state = S_IDLE;

            default:
                next_state = S_IDLE;
        endcase
    end

    // =====================================================
    // SIMPLE DUAL-PORT RAM (block_buf)
    // =====================================================
    (* ram_style = "distributed" *) logic [8*N-1:0] block_buf [0:36];
    
    logic           ram_we;
    logic [5:0]     ram_waddr;
    logic [8*N-1:0] ram_wdata;
    
    logic [5:0]     ram_raddr;
    logic [8*N-1:0] ram_rdata;

    // RAM Write Port logic (Multiplexed)
    always_comb begin
        ram_we    = 1'b0;
        ram_waddr = 6'd0;
        ram_wdata = '0;
        
        if (state == S_COLLECT && in_valid && sha_ready) begin
            ram_we    = 1'b1;
            ram_waddr = blk_cnt;
            ram_wdata = in_block;
        end else if (buf_we && (buf_idx < 6'd37)) begin
            ram_we    = 1'b1;
            ram_waddr = buf_idx;
            ram_wdata = buf_data;
        end
    end

    // RAM Write Execution
    always_ff @(posedge clk) begin
        if (ram_we) begin
            block_buf[ram_waddr] <= ram_wdata;
        end
    end

    // RAM Read Execution (Combinational Distributed RAM)
    assign ram_rdata = block_buf[ram_raddr];

    // =====================================================
    // STREAM COLLECTION COUNTER
    // =====================================================
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            blk_cnt <= 6'd0;
        end else begin
            if (state == S_IDLE) begin
                blk_cnt <= 6'd0;
            end else if (state == S_COLLECT && in_valid && sha_ready) begin
                if (blk_cnt < 6'd37) begin
                    blk_cnt <= blk_cnt + 6'd1;
                end
            end
        end
    end

    // =====================================================
    // SHA BLOCK INDEX COUNTER
    // =====================================================
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n)
            sha_blk_idx <= 4'd0;
        else if (state == S_IDLE)
            sha_blk_idx <= 4'd0;
        else if (state == S_STREAM && sha_ready)
            sha_blk_idx <= sha_blk_idx + 4'd1;
    end

    // =====================================================
    // SEQUENTIAL PRE-FETCH LOGIC
    // =====================================================
    logic [5:0] base_idx_read;

    // The index of the block to pre-fetch is always sha_blk_idx * 4
    // (Because keys are intentionally stored starting at offset 2 in block_buf!)
    assign base_idx_read = {sha_blk_idx, 2'b00};
    
    // Done signal when all needed words are pre-fetched
    assign prefetch_done = (prefetch_cnt == prefetch_max - 3'd1);

    // RAM Read Address Logic with Bounds Guarding
    always_comb begin
        ram_raddr = 6'd0;
        if (state == S_PREFETCH || state == S_STREAM) begin
            if (mode == THASH_1 || mode == THASH_2) begin
                if (prefetch_cnt < prefetch_max)
                    ram_raddr = {3'b000, prefetch_cnt};
                else
                    ram_raddr = {3'b000, prefetch_max - 3'd1};
            end else begin
                if (prefetch_cnt < prefetch_max)
                    ram_raddr = base_idx_read + prefetch_cnt;
                else
                    ram_raddr = base_idx_read + (prefetch_max - 3'd1);
            end
        end
    end

    // Prefetch Counter Control
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            prefetch_cnt <= 3'd0;
        end else begin
            if (state == S_PREFETCH) begin
                if (prefetch_done) begin
                    prefetch_cnt <= 3'd0;
                end else begin
                    prefetch_cnt <= prefetch_cnt + 3'd1;
                end
            end else if (state == S_STREAM) begin
                if (sha_ready) begin
                    prefetch_cnt <= 3'd0;
                end else if (sha_blk_idx < sha_blk_max) begin
                    if (prefetch_cnt < prefetch_max) begin
                        prefetch_cnt <= prefetch_cnt + 3'd1;
                    end
                end
            end else begin
                prefetch_cnt <= 3'd0;
            end
        end
    end

    // Temporary Registers for pre-fetched words
    logic [127:0] word_reg [0:4];
    logic [127:0] word0, word1, word2, word3, word4;

    assign word0 = word_reg[0];
    assign word1 = word_reg[1];
    assign word2 = word_reg[2];
    assign word3 = word_reg[3];
    assign word4 = word_reg[4];

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            word_reg[0] <= 128'b0;
            word_reg[1] <= 128'b0;
            word_reg[2] <= 128'b0;
            word_reg[3] <= 128'b0;
            word_reg[4] <= 128'b0;
        end else begin
            if (state == S_PREFETCH || (state == S_STREAM && !sha_ready)) begin
                // Only write to register file during active pre-fetch steps
                if (prefetch_cnt < prefetch_max) begin
                    word_reg[prefetch_cnt] <= ram_rdata;
                end
            end
        end
    end

    // =====================================================
    // SHA CONTROL & BLOCK PACKING
    // =====================================================
    always_comb begin
        sha_start  = 1'b0;
        sha_next   = 1'b0;
        sha_block  = 512'b0;
        
        busy = (state != S_IDLE && state != S_DONE);
        done = (state == S_DONE);

        case (state)
            S_STREAM: begin
                case (mode)
                    THASH_1: begin
                        sha_block = {
                            addr_in[255:80],          // 22 bytes address
                            word0,                    // 16 bytes input
                            1'b1,
                            {143{1'b0}},
                            total_length_bits()       // length = 816 bits
                        }; 
                    end
                    
                    THASH_2: begin
                        sha_block = {
                            addr_in[255:80],        // 22B
                            word0,                  // 16B
                            word1,                  // 16B
                            8'h80,                  // padding '1'
                            8'b0,                   // zero padding 40
                            total_length_bits()     // length = 944 bits
                        };
                    end
                    
                    THASH_WOTS, THASH_FORS: begin
                        if (sha_blk_idx == 4'd0) begin
                            sha_block = {
                                addr_in[255:80],                   // 22B
                                word2,                             // 16B
                                word3,                             // 16B
                                word4[127 -: 80]                   // 10B
                            };
                        end
                        else if (mode == THASH_FORS && sha_blk_idx == 4'd8) begin
                            sha_block = {
                                word0[47:0],
                                word1,
                                word2,
                                8'h80,                    // padding start
                                {136{1'b0}},              // 17 bytes zero
                                total_length_bits()
                            };
                        end
                        else if (mode == THASH_WOTS && sha_blk_idx == 4'd9) begin
                            sha_block = {
                                word0[47:0],               // 6B
                                8'h80,                              // padding '1'
                                {392{1'b0}},                        // zero padding 512-48-8-64
                                total_length_bits()                 // 5168 bits
                            };
                        end
                        else begin
                            sha_block = {
                                word0[47:0],                // 6B
                                word1,
                                word2,
                                word3,
                                word4[127 -: 80]
                            };
                        end
                    end
                    default: sha_block = 512'b0;
                endcase
                
                if (sha_ready) begin
                    if (sha_blk_idx == 0)
                        sha_start = 1'b1;
                    else
                        sha_next  = 1'b1;
                end
            end

            default: ;
        endcase
    end

    // =====================================================
    // TOTAL LENGTH FUNCTION
    // =====================================================
    function automatic logic [63:0] total_length_bits();
        case (mode)
            THASH_1:    total_length_bits = 64'd816;  // 512 + 176 + 128
            THASH_2:    total_length_bits = 64'd944;  // 512 + 176 + 256
            THASH_FORS: total_length_bits = 64'd4912; // 512 + 176 + 33*128  
            THASH_WOTS: total_length_bits = 64'd5168; // 512 + 176 + 35*128
            default:    total_length_bits = 64'd0;
        endcase
    endfunction

    // =====================================================
    // OUTPUT
    // =====================================================
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n)
            out_block <= '0;
        else if (state == S_FINAL && sha_digest_valid)
            out_block <= sha_digest[255 -: 8*N];
    end

endmodule

`default_nettype wire