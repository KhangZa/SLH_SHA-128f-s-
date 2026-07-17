`timescale 1ns / 1ps

module sphincs_axi_wrapper #(
    parameter integer C_S_AXI_DATA_WIDTH = 32,
    parameter integer C_S_AXI_ADDR_WIDTH = 8
)(
    // =========================================================
    // AXI4-Lite Global Signals
    // =========================================================
    input  logic S_AXI_ACLK,
    input  logic S_AXI_ARESETN,

    // AXI4-Lite Write Address Channel
    input  logic [C_S_AXI_ADDR_WIDTH-1 : 0] S_AXI_AWADDR,
    input  logic S_AXI_AWVALID,
    output logic S_AXI_AWREADY,

    // AXI4-Lite Write Data Channel
    input  logic [C_S_AXI_DATA_WIDTH-1 : 0] S_AXI_WDATA,
    input  logic [(C_S_AXI_DATA_WIDTH/8)-1 : 0] S_AXI_WSTRB,
    input  logic S_AXI_WVALID,
    output logic S_AXI_WREADY,

    // AXI4-Lite Write Response Channel
    output logic [1 : 0] S_AXI_BRESP,
    output logic S_AXI_BVALID,
    input  logic S_AXI_BREADY,

    // AXI4-Lite Read Address Channel
    input  logic [C_S_AXI_ADDR_WIDTH-1 : 0] S_AXI_ARADDR,
    input  logic S_AXI_ARVALID,
    output logic S_AXI_ARREADY,

    // AXI4-Lite Read Data Channel
    output logic [C_S_AXI_DATA_WIDTH-1 : 0] S_AXI_RDATA,
    output logic [1 : 0] S_AXI_RRESP,
    output logic S_AXI_RVALID,
    input  logic S_AXI_RREADY,

    // =========================================================
    // External Signature RAM Interface, 128-bit word
    // =========================================================
    output logic         sig_ram_we,
    output logic [10:0]  sig_ram_addr_w,
    output logic [10:0]  sig_ram_addr_r,
    output logic [127:0] sig_ram_data_w,
    input  logic [127:0] sig_ram_data_r
);

    // =========================================================
    // AXI4-Lite handshake
    // =========================================================
    logic aw_en;

    always_ff @(posedge S_AXI_ACLK) begin
        if (~S_AXI_ARESETN) begin
            S_AXI_AWREADY <= 1'b0;
            aw_en <= 1'b1;
        end else begin
            if (~S_AXI_AWREADY && S_AXI_AWVALID && S_AXI_WVALID && aw_en) begin
                S_AXI_AWREADY <= 1'b1;
                aw_en <= 1'b0;
            end else if (S_AXI_BREADY && S_AXI_BVALID) begin
                aw_en <= 1'b1;
                S_AXI_AWREADY <= 1'b0;
            end else begin
                S_AXI_AWREADY <= 1'b0;
            end
        end
    end

    always_ff @(posedge S_AXI_ACLK) begin
        if (~S_AXI_ARESETN) begin
            S_AXI_WREADY <= 1'b0;
        end else begin
            if (~S_AXI_WREADY && S_AXI_WVALID && S_AXI_AWVALID && aw_en)
                S_AXI_WREADY <= 1'b1;
            else
                S_AXI_WREADY <= 1'b0;
        end
    end

    always_ff @(posedge S_AXI_ACLK) begin
        if (~S_AXI_ARESETN) begin
            S_AXI_BVALID <= 1'b0;
        end else begin
            if (S_AXI_AWREADY && S_AXI_AWVALID && S_AXI_WREADY && S_AXI_WVALID && ~S_AXI_BVALID)
                S_AXI_BVALID <= 1'b1;
            else if (S_AXI_BREADY && S_AXI_BVALID)
                S_AXI_BVALID <= 1'b0;
        end
    end
    assign S_AXI_BRESP = 2'b00;

    always_ff @(posedge S_AXI_ACLK) begin
        if (~S_AXI_ARESETN) begin
            S_AXI_ARREADY <= 1'b0;
        end else begin
            if (~S_AXI_ARREADY && S_AXI_ARVALID)
                S_AXI_ARREADY <= 1'b1;
            else
                S_AXI_ARREADY <= 1'b0;
        end
    end

    logic slv_reg_rden;
    assign slv_reg_rden = S_AXI_ARREADY & S_AXI_ARVALID & ~S_AXI_RVALID;

    always_ff @(posedge S_AXI_ACLK) begin
        if (~S_AXI_ARESETN) begin
            S_AXI_RVALID <= 1'b0;
        end else begin
            if (slv_reg_rden)
                S_AXI_RVALID <= 1'b1;
            else if (S_AXI_RVALID && S_AXI_RREADY)
                S_AXI_RVALID <= 1'b0;
        end
    end
    assign S_AXI_RRESP = 2'b00;

    logic slv_reg_wren;
    assign slv_reg_wren = S_AXI_WREADY & S_AXI_WVALID & S_AXI_AWREADY & S_AXI_AWVALID;

    // =========================================================
    // User registers
    // =========================================================
    logic start_reg;
    logic [1:0] mode_reg;

    logic [127:0] pub_seed_reg;
    logic [127:0] sk_seed_reg;
    logic [127:0] sk_prf_reg;
    logic [127:0] opt_rand_reg;
    logic [127:0] pk_root_reg;
    logic [127:0] R_in_reg;

    logic [7:0]  msg_reg;
    logic        msg_valid_reg;
    logic        msg_last_reg;
    logic [31:0] msg_len_reg;

    // Core outputs
    logic core_done, core_busy, core_valid, core_msg_ready;
    logic [511:0] core_sk_out;
    logic [255:0] core_pk_out;
    logic [127:0] core_R_out;
    logic [31:0]  core_debug_status;

    // Latched status so CPU does not miss one-cycle done/valid pulse
    logic done_latch;
    logic valid_latch;

    // Core signature RAM port
    logic         core_sig_ram_we;
    logic [10:0]  core_sig_ram_addr_w;
    logic [10:0]  core_sig_ram_addr_r;
    logic [127:0] core_sig_ram_data_w;

    // CPU indirect access to signature RAM
    logic [10:0]  sig_cpu_addr;
    logic [127:0] sig_cpu_wdata;
    logic [127:0] sig_cpu_rdata_latched;
    logic         sig_cpu_we_pulse;
    logic         sig_cpu_rd_req;
    logic         sig_cpu_rd_pending;

    // =========================================================
    // Write registers from CPU
    // =========================================================
    always_ff @(posedge S_AXI_ACLK) begin
        if (~S_AXI_ARESETN) begin
            start_reg       <= 1'b0;
            mode_reg        <= 2'b00;
            pub_seed_reg    <= 128'b0;
            sk_seed_reg     <= 128'b0;
            sk_prf_reg      <= 128'b0;
            opt_rand_reg    <= 128'b0;
            pk_root_reg     <= 128'b0;
            R_in_reg        <= 128'b0;
            msg_len_reg     <= 32'b0;
            msg_reg         <= 8'b0;
            msg_last_reg    <= 1'b0;
            msg_valid_reg   <= 1'b0;

            sig_cpu_addr          <= 11'b0;
            sig_cpu_wdata         <= 128'b0;
            sig_cpu_we_pulse      <= 1'b0;
            sig_cpu_rd_req        <= 1'b0;
            sig_cpu_rd_pending    <= 1'b0;
            sig_cpu_rdata_latched <= 128'b0;

            done_latch  <= 1'b0;
            valid_latch <= 1'b0;
        end else begin
            // Hold start_reg until core is busy, otherwise clear it only if core is busy.
            if (core_busy) begin
                start_reg <= 1'b0;
            end
            
            // one-cycle pulse for msg_valid
            msg_valid_reg    <= 1'b0;
            sig_cpu_we_pulse <= 1'b0;
            sig_cpu_rd_req   <= 1'b0;

            // latch read data one cycle after read request
            sig_cpu_rd_pending <= sig_cpu_rd_req;
            if (sig_cpu_rd_pending)
                sig_cpu_rdata_latched <= sig_ram_data_r;

            // latch status until next start
            if (core_done)
                done_latch <= 1'b1;
            if (core_valid)
                valid_latch <= 1'b1;

            if (slv_reg_wren) begin
                case (S_AXI_AWADDR[7:2])
                    // 0x00 Control: bit0=start, bit[2:1]=mode
                    6'h00: begin
                        start_reg <= S_AXI_WDATA[0];
                        mode_reg  <= S_AXI_WDATA[2:1];
                        if (S_AXI_WDATA[0]) begin
                            done_latch  <= 1'b0;
                            valid_latch <= 1'b0;
                        end
                    end

                    // 0x08 - 0x14 pub_seed[127:0]
                    6'h02: pub_seed_reg[31:0]    <= S_AXI_WDATA;
                    6'h03: pub_seed_reg[63:32]   <= S_AXI_WDATA;
                    6'h04: pub_seed_reg[95:64]   <= S_AXI_WDATA;
                    6'h05: pub_seed_reg[127:96]  <= S_AXI_WDATA;

                    // 0x18 - 0x24 sk_seed[127:0]
                    6'h06: sk_seed_reg[31:0]     <= S_AXI_WDATA;
                    6'h07: sk_seed_reg[63:32]    <= S_AXI_WDATA;
                    6'h08: sk_seed_reg[95:64]    <= S_AXI_WDATA;
                    6'h09: sk_seed_reg[127:96]   <= S_AXI_WDATA;

                    // 0x28 message length
                    6'h0A: msg_len_reg <= S_AXI_WDATA;

                    // 0x2C - 0x38 sk_prf[127:0]
                    6'h0B: sk_prf_reg[31:0]      <= S_AXI_WDATA;
                    6'h0C: sk_prf_reg[63:32]     <= S_AXI_WDATA;
                    6'h0D: sk_prf_reg[95:64]     <= S_AXI_WDATA;
                    6'h0E: sk_prf_reg[127:96]    <= S_AXI_WDATA;

                    // 0x40 message stream port: bit[7:0]=msg, bit8=last
                    6'h10: begin
                        msg_reg       <= S_AXI_WDATA[7:0];
                        msg_last_reg  <= S_AXI_WDATA[8];
                        msg_valid_reg <= 1'b1;
                    end

                    // 0x44 - 0x50 opt_rand[127:0]
                    6'h11: opt_rand_reg[31:0]    <= S_AXI_WDATA;
                    6'h12: opt_rand_reg[63:32]   <= S_AXI_WDATA;
                    6'h13: opt_rand_reg[95:64]   <= S_AXI_WDATA;
                    6'h14: opt_rand_reg[127:96]  <= S_AXI_WDATA;

                    // 0x54 - 0x60 pk_root[127:0]
                    6'h15: pk_root_reg[31:0]     <= S_AXI_WDATA;
                    6'h16: pk_root_reg[63:32]    <= S_AXI_WDATA;
                    6'h17: pk_root_reg[95:64]    <= S_AXI_WDATA;
                    6'h18: pk_root_reg[127:96]   <= S_AXI_WDATA;

                    // 0x64 - 0x70 R_in[127:0]
                    6'h19: R_in_reg[31:0]        <= S_AXI_WDATA;
                    6'h1A: R_in_reg[63:32]       <= S_AXI_WDATA;
                    6'h1B: R_in_reg[95:64]       <= S_AXI_WDATA;
                    6'h1C: R_in_reg[127:96]      <= S_AXI_WDATA;

                    // 0xE4 Signature RAM address
                    6'h39: sig_cpu_addr <= S_AXI_WDATA[10:0];

                    // 0xE8 Signature RAM control: bit0=write, bit1=read_latch
                    6'h3A: begin
                        sig_cpu_we_pulse <= S_AXI_WDATA[0];
                        sig_cpu_rd_req   <= S_AXI_WDATA[1];
                    end

                    // 0xEC - 0xF8 Signature RAM write data, also read data window
                    6'h3B: sig_cpu_wdata[31:0]    <= S_AXI_WDATA;
                    6'h3C: sig_cpu_wdata[63:32]   <= S_AXI_WDATA;
                    6'h3D: sig_cpu_wdata[95:64]   <= S_AXI_WDATA;
                    6'h3E: sig_cpu_wdata[127:96]  <= S_AXI_WDATA;

                    default: begin
                    end
                endcase
            end
        end
    end

    // =========================================================
    // Read registers to CPU
    // =========================================================
    always_ff @(posedge S_AXI_ACLK) begin
        if (~S_AXI_ARESETN) begin
            S_AXI_RDATA <= 32'b0;
        end else begin
            if (slv_reg_rden) begin
                case (S_AXI_ARADDR[7:2])
                    // 0x00 Control readback
                    6'h00: S_AXI_RDATA <= {29'b0, mode_reg, 1'b0};

                    // 0x04 Status: bit0=done_latch, bit1=busy, bit2=valid_latch
                    6'h01: S_AXI_RDATA <= {29'b0, valid_latch, core_busy, done_latch};

                    // input register readback
                    6'h02: S_AXI_RDATA <= pub_seed_reg[31:0];
                    6'h03: S_AXI_RDATA <= pub_seed_reg[63:32];
                    6'h04: S_AXI_RDATA <= pub_seed_reg[95:64];
                    6'h05: S_AXI_RDATA <= pub_seed_reg[127:96];

                    6'h06: S_AXI_RDATA <= sk_seed_reg[31:0];
                    6'h07: S_AXI_RDATA <= sk_seed_reg[63:32];
                    6'h08: S_AXI_RDATA <= sk_seed_reg[95:64];
                    6'h09: S_AXI_RDATA <= sk_seed_reg[127:96];

                    6'h0A: S_AXI_RDATA <= msg_len_reg;

                    6'h0B: S_AXI_RDATA <= sk_prf_reg[31:0];
                    6'h0C: S_AXI_RDATA <= sk_prf_reg[63:32];
                    6'h0D: S_AXI_RDATA <= sk_prf_reg[95:64];
                    6'h0E: S_AXI_RDATA <= sk_prf_reg[127:96];

                    // 0x40 msg_ready
                    6'h10: S_AXI_RDATA <= {31'b0, core_msg_ready};

                    6'h11: S_AXI_RDATA <= opt_rand_reg[31:0];
                    6'h12: S_AXI_RDATA <= opt_rand_reg[63:32];
                    6'h13: S_AXI_RDATA <= opt_rand_reg[95:64];
                    6'h14: S_AXI_RDATA <= opt_rand_reg[127:96];

                    6'h15: S_AXI_RDATA <= pk_root_reg[31:0];
                    6'h16: S_AXI_RDATA <= pk_root_reg[63:32];
                    6'h17: S_AXI_RDATA <= pk_root_reg[95:64];
                    6'h18: S_AXI_RDATA <= pk_root_reg[127:96];

                    6'h19: S_AXI_RDATA <= R_in_reg[31:0];
                    6'h1A: S_AXI_RDATA <= R_in_reg[63:32];
                    6'h1B: S_AXI_RDATA <= R_in_reg[95:64];
                    6'h1C: S_AXI_RDATA <= R_in_reg[127:96];

                    // 0x74 - 0x80 R_out[127:0]
                    6'h1D: S_AXI_RDATA <= core_R_out[31:0];
                    6'h1E: S_AXI_RDATA <= core_R_out[63:32];
                    6'h1F: S_AXI_RDATA <= core_R_out[95:64];
                    6'h20: S_AXI_RDATA <= core_R_out[127:96];

                    // 0x84 - 0xA0 pk_out = PUB_SEED || PUB_ROOT
                    // CPU word order is low 32 bits first inside each 128-bit field.
                    6'h21: S_AXI_RDATA <= core_pk_out[159:128]; // PUB_SEED[31:0]
                    6'h22: S_AXI_RDATA <= core_pk_out[191:160]; // PUB_SEED[63:32]
                    6'h23: S_AXI_RDATA <= core_pk_out[223:192]; // PUB_SEED[95:64]
                    6'h24: S_AXI_RDATA <= core_pk_out[255:224]; // PUB_SEED[127:96]
                    6'h25: S_AXI_RDATA <= core_pk_out[31:0];    // PUB_ROOT[31:0]
                    6'h26: S_AXI_RDATA <= core_pk_out[63:32];
                    6'h27: S_AXI_RDATA <= core_pk_out[95:64];
                    6'h28: S_AXI_RDATA <= core_pk_out[127:96];

                    // 0xA4 - 0xE0 sk_out = SK_SEED || SK_PRF || PUB_SEED || PUB_ROOT
                    // CPU word order is low 32 bits first inside each 128-bit field.
                    6'h29: S_AXI_RDATA <= core_sk_out[415:384]; // SK_SEED[31:0]
                    6'h2A: S_AXI_RDATA <= core_sk_out[447:416];
                    6'h2B: S_AXI_RDATA <= core_sk_out[479:448];
                    6'h2C: S_AXI_RDATA <= core_sk_out[511:480];
                    6'h2D: S_AXI_RDATA <= core_sk_out[287:256]; // SK_PRF[31:0]
                    6'h2E: S_AXI_RDATA <= core_sk_out[319:288];
                    6'h2F: S_AXI_RDATA <= core_sk_out[351:320];
                    6'h30: S_AXI_RDATA <= core_sk_out[383:352];
                    6'h31: S_AXI_RDATA <= core_sk_out[159:128]; // PUB_SEED[31:0]
                    6'h32: S_AXI_RDATA <= core_sk_out[191:160];
                    6'h33: S_AXI_RDATA <= core_sk_out[223:192];
                    6'h34: S_AXI_RDATA <= core_sk_out[255:224];
                    6'h35: S_AXI_RDATA <= core_sk_out[31:0];    // PUB_ROOT[31:0]
                    6'h36: S_AXI_RDATA <= core_sk_out[63:32];
                    6'h37: S_AXI_RDATA <= core_sk_out[95:64];
                    6'h38: S_AXI_RDATA <= core_sk_out[127:96];

                    // 0xE4, 0xE8 Signature RAM indirect registers
                    6'h39: S_AXI_RDATA <= {21'b0, sig_cpu_addr};
                    6'h3A: S_AXI_RDATA <= {29'b0, sig_cpu_rd_pending, sig_cpu_we_pulse, 1'b0};

                    // 0xEC - 0xF8 Signature RAM latched read data
                    6'h3B: S_AXI_RDATA <= sig_cpu_rdata_latched[31:0];
                    6'h3C: S_AXI_RDATA <= sig_cpu_rdata_latched[63:32];
                    6'h3D: S_AXI_RDATA <= sig_cpu_rdata_latched[95:64];
                    6'h3E: S_AXI_RDATA <= sig_cpu_rdata_latched[127:96];

                    // 0xFC Debug status from controller_no_ram
                    6'h3F: S_AXI_RDATA <= core_debug_status;

                    default: S_AXI_RDATA <= 32'b0;
                endcase
            end
        end
    end

    // =========================================================
    // Signature RAM mux
    // CPU can access signature RAM only when core is not busy.
    // =========================================================
    // Use core_sig_ram_we directly to avoid any timing issue if core_busy drops early
    assign sig_ram_we     = core_sig_ram_we | sig_cpu_we_pulse;
    assign sig_ram_addr_w = core_sig_ram_we ? core_sig_ram_addr_w : sig_cpu_addr;
    assign sig_ram_data_w = core_sig_ram_we ? core_sig_ram_data_w : sig_cpu_wdata;
    
    // For read address, since there is no core_sig_ram_re, we still rely on core_busy
    assign sig_ram_addr_r = core_busy ? core_sig_ram_addr_r : sig_cpu_addr;

    // =========================================================
    // Core instance
    // =========================================================
    controller_no_ram #(
        .N(16)
    ) crypto_core_inst (
        .clk        (S_AXI_ACLK),
        .rst_n      (S_AXI_ARESETN),

        .start      (start_reg),
        .mode       (mode_reg),

        .sk_seed    (sk_seed_reg),
        .pub_seed   (pub_seed_reg),
        .sk_prf     (sk_prf_reg),
        .opt_rand   (opt_rand_reg),
        .pk_root    (pk_root_reg),

        .msg        (msg_reg),
        .msg_valid  (msg_valid_reg),
        .msg_last   (msg_last_reg),
        .msg_len    (msg_len_reg),
        .msg_ready  (core_msg_ready),

        .sk_out     (core_sk_out),
        .pk_out     (core_pk_out),
        .R_out      (core_R_out),
        .R_in       (R_in_reg),

        .valid      (core_valid),
        .done       (core_done),
        .busy       (core_busy),

        .sig_ram_we     (core_sig_ram_we),
        .sig_ram_addr_w (core_sig_ram_addr_w),
        .sig_ram_addr_r (core_sig_ram_addr_r),
        .sig_ram_data_w (core_sig_ram_data_w),
        .sig_ram_data_r (sig_ram_data_r),

        .debug_status  (core_debug_status)
    );

endmodule
