`timescale 1ns / 1ps
//Ver 2.0
//Change sha256 state seed
module prf_addr #(
    parameter N = 16
)
(
    input wire clk,
    input wire rst_n,
    
    // Control Signal
    input wire start,
    output reg ready,
    
    input wire [N*8 - 1:0] sk_seed,   // 16 bytes
    input wire [255:0]     addr_in,      // 32 bytes
    input wire [N*8 - 1:0] pub_seed,  // 16 bytes
    
    // --- SHA256 interface ---
    output wire            sha_init,
    output reg             sha_next,
    output reg             sha_start, //run with state seed
    output reg [511 : 0]   sha_block,
    input  wire            sha_ready,
    input  wire [255 : 0]  sha_digest,
    input  wire            sha_digest_valid,

    output reg [N*8 - 1:0] prf_out
    
);

    // =====================================================
    // STATE DEFINITIONS
    // =====================================================
    localparam
        IDLE       = 2'd0,
        SEED_INIT  = 2'd1,
        SEED_HASH  = 2'd2,
        DONE       = 2'd3;


    // =====================================================
    // STATE REGISTER
    // =====================================================
    reg [1:0] state, next_state;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n)
            state <= IDLE;
        else
            state <= next_state;
    end

    // =====================================================
    // NEXT-STATE LOGIC
    // =====================================================
    always @(*) begin
        next_state = state;

        case (state)

            IDLE:
                if (start)
                    next_state = SEED_INIT;

            SEED_INIT:
                if (sha_ready)
                    next_state = SEED_HASH;

            SEED_HASH:
                if (sha_digest_valid)
                    next_state = DONE;

            DONE:
                next_state = IDLE;

            default:
                next_state = IDLE;

        endcase
    end

    // =====================================================
    // OUTPUT / CONTROL LOGIC
    // =====================================================
    always @(*) begin
        // Default values
        sha_start = 1'b0;
        sha_next  = 1'b0;
        sha_block = 512'b0;
        ready     = 1'b0;
        case (state)

            // ------------------------------------------------
            IDLE: begin
                sha_next  = 1'b0;
                sha_start = 1'b0;
                sha_block = 512'b0;
                ready     = 1'b0;
            end

            // ------------------------------------------------
            // Seed SHA with pub_seed
            SEED_INIT: begin
                sha_block = {
                    addr_in[255:80],
                    sk_seed[127:0],
                    1'b1,
                    {143{1'b0}},
                    64'h330
                };
                if (sha_ready) begin
                    sha_start = 1'b1;
                end
            end

            // ------------------------------------------------
            SEED_HASH: begin
                // waiting for sha_digest_valid
                sha_start = 1'b0;
            end

            // ------------------------------------------------
            DONE: begin
                ready = 1'b1;
            end
            
            // Default values
            default: begin
                sha_start = 1'b0;
                sha_next  = 1'b0;
                sha_block = 512'b0;
                ready     = 1'b0;
            end
            
        endcase
    end

    // =====================================================
    // OUTPUT REGISTER (FINAL DIGEST)
    // =====================================================
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n)
            prf_out <= {N*8{1'b0}};
        else if (state == SEED_HASH && sha_digest_valid)
            prf_out <= sha_digest[255:128]; //16B
    end
    
    assign sha_init = 1'b0; //Don't use base SHA256
    
endmodule