`timescale 1ns / 1ps
//////////////////////////////////////////////////////////////////////////////////
// Company: 
// Engineer: 
// 
// Create Date: 11/17/2025 01:36:39 PM
// Design Name: 
// Module Name: addr
// Project Name: 
// Target Devices: 
// Tool Versions: 
// Description: 
// 
// Dependencies: 
// 
// Revision:
// Revision 0.01 - File Created
// Additional Comments:
// 
//////////////////////////////////////////////////////////////////////////////////
// addr.v - SPHINCS+ address (SHA-256 offsets for SHA2‑128s), assign-only

module addr_core (
    input  wire [7:0]   layer,
    input  wire [63:0]  tree,
    input  wire [31:0]  keypair,
    input  wire [2:0]   addr_type,    // 0..6 (SPX_ADDR_TYPE_*)
    input  wire [7:0]   chain,        // WOTS chain (type 0)
    input  wire [7:0]   hash,         // WOTS hash index (type 0)
    input  wire [7:0]   tree_height,  // hashtree/FORS (type 2,3)
    input  wire [31:0]  tree_index,   // hashtree/FORS index (type 2,3)
    output wire [255:0] addr_out      // flattened 32-byte address (b0..b31)
);

    // Byte wires (each byte assigned exactly once)
    wire [7:0] b0,  b1,  b2,  b3,  b4,  b5,  b6,  b7;
    wire [7:0] b8,  b9,  b10, b11, b12, b13, b14, b15;
    wire [7:0] b16, b17, b18, b19, b20, b21, b22, b23;
    wire [7:0] b24, b25, b26, b27, b28, b29, b30, b31;

    // Types that use keypair: 0(WOTS),1(WOTSPK),3(FORSTREE),4(FORSPK),5(WOTSPRF),6(FORSPRF)
    wire use_keypair;
    assign use_keypair = (addr_type == 3'd0) ||
                         (addr_type == 3'd1) ||
                         (addr_type == 3'd3) ||
                         (addr_type == 3'd4) ||
                         (addr_type == 3'd5) ||
                         (addr_type == 3'd6);

    // Types that use tree_index/tree_height: 2 (HASHTREE) and 3 (FORSTREE)
    wire use_tree_index;
    assign use_tree_index = (addr_type == 3'd2) || (addr_type == 3'd3) || (addr_type == 3'd6) ;

    // Types that use WOTS chain/hash: only type 0
    wire use_wots_chain;
    assign use_wots_chain = (addr_type == 3'd0) || (addr_type == 3'd5);

    // Always-assigned fields
    assign b0 = layer;

    // tree (bytes 1..8) big-endian
    assign b1 = tree[63:56];
    assign b2 = tree[55:48];
    assign b3 = tree[47:40];
    assign b4 = tree[39:32];
    assign b5 = tree[31:24];
    assign b6 = tree[23:16];
    assign b7 = tree[15:8];
    assign b8 = tree[7:0];

    // type (byte 9) — place addr_type in low bits of the byte
    assign b9 = {5'd0, addr_type}; // 8-bit byte with type in LSBs

    // keypair bytes 10..13 conditional
    assign b10 = use_keypair ? keypair[31:24] : 8'd0;
    assign b11 = use_keypair ? keypair[23:16] : 8'd0;
    assign b12 = use_keypair ? keypair[15:8]  : 8'd0;
    assign b13 = use_keypair ? keypair[7:0]   : 8'd0;

    // bytes 14..16 unused in SHA-256 layout -> zero
    assign b14 = 8'd0;
    assign b15 = 8'd0;
    assign b16 = 8'd0;

    // byte 17: chain (WOTS) OR tree_height (hashtree/FORS)
    assign b17 = use_wots_chain ? chain :
                 (use_tree_index ? tree_height : 8'd0);

    // bytes 18..21: tree_index (if used), otherwise zero
    assign b18 = use_tree_index ? tree_index[31:24] : 8'd0;
    assign b19 = use_tree_index ? tree_index[23:16] : 8'd0;
    assign b20 = use_tree_index ? tree_index[15:8]  : 8'd0;

    // byte 21: if WOTS -> hash, else if tree_index used -> LSB of tree_index, else zero
    assign b21 = use_wots_chain ? hash :
                 (use_tree_index ? tree_index[7:0] : 8'd0);

    // bytes 22..31 padding zeros
    assign b22 = 8'd0; assign b23 = 8'd0; assign b24 = 8'd0; assign b25 = 8'd0;
    assign b26 = 8'd0; assign b27 = 8'd0; assign b28 = 8'd0; assign b29 = 8'd0;
    assign b30 = 8'd0; assign b31 = 8'd0;

    // Flatten to 256-bit output (b0 = MSB byte 0)
    assign addr_out = { b0,  b1,  b2,  b3,  b4,  b5,  b6,  b7,
                        b8,  b9,  b10, b11, b12, b13, b14, b15,
                        b16, b17, b18, b19, b20, b21, b22, b23,
                        b24, b25, b26, b27, b28, b29, b30, b31 };
endmodule