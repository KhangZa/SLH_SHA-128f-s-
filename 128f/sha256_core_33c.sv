`default_nettype wire
`timescale 1ns / 1ps
//ALMS 1022 FFS 1290
module sha256_core_33c (
    input  logic               clk,
    input  logic               reset_n,
    
    input  logic               init,        // Khởi tạo và băm với IV chuẩn
    input  logic               start,       // Khởi tạo và băm với Seed (state_in)
    input  logic               next,        // Tiếp tục băm block tiếp theo với trạng thái hiện tại
    input  logic [511:0]       block,    // Khối thông điệp 512-bit
    input  logic [255:0]       seed,    // Trạng thái Hash đầu vào (H0-H7 ban đầu)
    
    output logic               ready,       // Lõi sẵn sàng nhận khối mới
    output logic               digest_valid,// Cờ báo hiệu tính xong
    output logic [255:0]       digest       // Kết quả băm 256-bit
);

    // SHA-256 standard initialization vectors (H0..H7)
    // Khai báo dưới dạng hằng số phẳng (flat vector) thay vì mảng
    localparam logic [255:0] SHA256_IV = {
        32'h6a09e667, 32'hbb67ae85, 32'h3c6ef372, 32'ha54ff53a,
        32'h510e527f, 32'h9b05688c, 32'h1f83d9ab, 32'h5be0cd19
    };

    // ====================================================================
    // Giá trị hằng số vòng (K) qua cấu trúc mạch chọn (Case ROM)
    // ====================================================================
    logic [31:0] k_val_0, k_val_1;
    logic [4:0]   round_idx;      // Bộ đếm chu kỳ tính toán (0 đến 31)
    always_comb begin
        case (round_idx)
            5'd0 : begin k_val_0 = 32'h428a2f98; k_val_1 = 32'h71374491; end
            5'd1 : begin k_val_0 = 32'hb5c0fbcf; k_val_1 = 32'he9b5dba5; end
            5'd2 : begin k_val_0 = 32'h3956c25b; k_val_1 = 32'h59f111f1; end
            5'd3 : begin k_val_0 = 32'h923f82a4; k_val_1 = 32'hab1c5ed5; end
            5'd4 : begin k_val_0 = 32'hd807aa98; k_val_1 = 32'h12835b01; end
            5'd5 : begin k_val_0 = 32'h243185be; k_val_1 = 32'h550c7dc3; end
            5'd6 : begin k_val_0 = 32'h72be5d74; k_val_1 = 32'h80deb1fe; end
            5'd7 : begin k_val_0 = 32'h9bdc06a7; k_val_1 = 32'hc19bf174; end
            5'd8 : begin k_val_0 = 32'he49b69c1; k_val_1 = 32'hefbe4786; end
            5'd9 : begin k_val_0 = 32'h0fc19dc6; k_val_1 = 32'h240ca1cc; end
            5'd10: begin k_val_0 = 32'h2de92c6f; k_val_1 = 32'h4a7484aa; end
            5'd11: begin k_val_0 = 32'h5cb0a9dc; k_val_1 = 32'h76f988da; end
            5'd12: begin k_val_0 = 32'h983e5152; k_val_1 = 32'ha831c66d; end
            5'd13: begin k_val_0 = 32'hb00327c8; k_val_1 = 32'hbf597fc7; end
            5'd14: begin k_val_0 = 32'hc6e00bf3; k_val_1 = 32'hd5a79147; end
            5'd15: begin k_val_0 = 32'h06ca6351; k_val_1 = 32'h14292967; end
            5'd16: begin k_val_0 = 32'h27b70a85; k_val_1 = 32'h2e1b2138; end
            5'd17: begin k_val_0 = 32'h4d2c6dfc; k_val_1 = 32'h53380d13; end
            5'd18: begin k_val_0 = 32'h650a7354; k_val_1 = 32'h766a0abb; end
            5'd19: begin k_val_0 = 32'h81c2c92e; k_val_1 = 32'h92722c85; end
            5'd20: begin k_val_0 = 32'ha2bfe8a1; k_val_1 = 32'ha81a664b; end
            5'd21: begin k_val_0 = 32'hc24b8b70; k_val_1 = 32'hc76c51a3; end
            5'd22: begin k_val_0 = 32'hd192e819; k_val_1 = 32'hd6990624; end
            5'd23: begin k_val_0 = 32'hf40e3585; k_val_1 = 32'h106aa070; end
            5'd24: begin k_val_0 = 32'h19a4c116; k_val_1 = 32'h1e376c08; end
            5'd25: begin k_val_0 = 32'h2748774c; k_val_1 = 32'h34b0bcb5; end
            5'd26: begin k_val_0 = 32'h391c0cb3; k_val_1 = 32'h4ed8aa4a; end
            5'd27: begin k_val_0 = 32'h5b9cca4f; k_val_1 = 32'h682e6ff3; end
            5'd28: begin k_val_0 = 32'h748f82ee; k_val_1 = 32'h78a5636f; end
            5'd29: begin k_val_0 = 32'h84c87814; k_val_1 = 32'h8cc70208; end
            5'd30: begin k_val_0 = 32'h90befffa; k_val_1 = 32'ha4506ceb; end
            5'd31: begin k_val_0 = 32'hbef9a3f7; k_val_1 = 32'hc67178f2; end
            default: begin k_val_0 = 32'h0; k_val_1 = 32'h0; end
        endcase
    end

    // ====================================================================
    // Thanh ghi nội bộ
    // ====================================================================
    logic [255:0] H_reg;          // Lưu trữ trạng thái Hash gốc
    logic [255:0] state_reg;      // Lưu trạng thái đang tính toán (a -> h)
    logic [31:0]  w_reg [0:15];   // Sliding window lưu Message Schedule
    
    
    typedef enum logic [1:0] { IDLE, CALC, FINAL } state_t;
    state_t fsm_state;

    // ====================================================================
    // Mạch Tổ Hợp: Các toán tử cốt lõi trải phẳng (Double Round Unrolled)
    // ====================================================================
    logic [31:0] a0, b0, c0, d0, e0, f0, g0, h0;
    logic [31:0] a1, b1, c1, d1, e1, f1, g1, h1;
    logic [31:0] t1_0, t2_0;
    logic [31:0] t1_1, t2_1;
    
    logic [31:0] ch_val_0, maj_val_0, sig0_val_0, sig1_val_0;
    logic [31:0] ch_val_1, maj_val_1, sig0_val_1, sig1_val_1;
    
    logic [31:0] sig0_small_val_0, sig1_small_val_0;
    logic [31:0] sig0_small_val_1, sig1_small_val_1;
    
    logic [31:0] next_w0, next_w1;
    logic [255:0] state_out;

    always_comb begin
        // ----------------------------------------------------
        // ROUND 1 (Tính toán nửa đầu)
        // ----------------------------------------------------
        {a0, b0, c0, d0, e0, f0, g0, h0} = state_reg;
        
        ch_val_0   = (e0 & f0) ^ (~e0 & g0);
        maj_val_0  = (a0 & b0) ^ (a0 & c0) ^ (b0 & c0);
        sig0_val_0 = {a0[1:0], a0[31:2]} ^ {a0[12:0], a0[31:13]} ^ {a0[21:0], a0[31:22]}; 
        sig1_val_0 = {e0[5:0], e0[31:6]} ^ {e0[10:0], e0[31:11]} ^ {e0[24:0], e0[31:25]};
        
        t1_0 = h0 + sig1_val_0 + ch_val_0 + k_val_0 + w_reg[0];
        t2_0 = sig0_val_0 + maj_val_0;
        
        // Trạng thái trung gian sau Round 1
        a1 = t1_0 + t2_0;
        b1 = a0;
        c1 = b0;
        d1 = c0;
        e1 = d0 + t1_0;
        f1 = e0;
        g1 = f0;
        h1 = g0;

        // ----------------------------------------------------
        // ROUND 2 (Tính toán nửa sau nối tiếp ngay lập tức)
        // ----------------------------------------------------
        ch_val_1   = (e1 & f1) ^ (~e1 & g1);
        maj_val_1  = (a1 & b1) ^ (a1 & c1) ^ (b1 & c1);
        sig0_val_1 = {a1[1:0], a1[31:2]} ^ {a1[12:0], a1[31:13]} ^ {a1[21:0], a1[31:22]}; 
        sig1_val_1 = {e1[5:0], e1[31:6]} ^ {e1[10:0], e1[31:11]} ^ {e1[24:0], e1[31:25]};
        
        t1_1 = h1 + sig1_val_1 + ch_val_1 + k_val_1 + w_reg[1];
        t2_1 = sig0_val_1 + maj_val_1;
        
        // Trạng thái xuất ra sau 2 vòng
        state_out = {t1_1 + t2_1, a1, b1, c1, d1 + t1_1, e1, f1, g1};
        
        // ----------------------------------------------------
        // Mở rộng thông điệp (Sinh 2 Message Words cho chu kỳ tới)
        // ----------------------------------------------------
        sig0_small_val_0 = {w_reg[1][6:0], w_reg[1][31:7]} ^ {w_reg[1][17:0], w_reg[1][31:18]} ^ (w_reg[1] >> 3);
        sig1_small_val_0 = {w_reg[14][16:0], w_reg[14][31:17]} ^ {w_reg[14][18:0], w_reg[14][31:19]} ^ (w_reg[14] >> 10); 
        next_w0 = sig1_small_val_0 + w_reg[9] + sig0_small_val_0 + w_reg[0];

        sig0_small_val_1 = {w_reg[2][6:0], w_reg[2][31:7]} ^ {w_reg[2][17:0], w_reg[2][31:18]} ^ (w_reg[2] >> 3);
        sig1_small_val_1 = {w_reg[15][16:0], w_reg[15][31:17]} ^ {w_reg[15][18:0], w_reg[15][31:19]} ^ (w_reg[15] >> 10); 
        next_w1 = sig1_small_val_1 + w_reg[10] + sig0_small_val_1 + w_reg[1];
    end

    // ====================================================================
    // FSM Control và Datapath Registers
    // ====================================================================
    always_ff @(posedge clk or negedge reset_n) begin
        if (!reset_n) begin
            fsm_state <= IDLE;
            ready     <= 1'b1; // ready is logic, but output is wire. This is ok.
            digest_valid <= 1'b0;
            round_idx <= '0;
            digest    <= '0;
            H_reg     <= '0;
            state_reg <= '0;
        end else begin
            case (fsm_state)
                IDLE: begin
                    digest_valid <= 1'b0;
                    if (init || start || next) begin
                        ready     <= 1'b0;
                        
                        if (init) begin
                            H_reg     <= SHA256_IV;
                            state_reg <= SHA256_IV;
                        end else if (start) begin
                            H_reg     <= seed;
                            state_reg <= seed;
                        end else if (next) begin
                            state_reg <= H_reg;
                        end
                        
                        round_idx <= '0;
                        fsm_state <= CALC;
                        
                        // Load 16 words ban đầu (512-bit thông điệp)
                        w_reg[0]  <= block[511:480];
                        w_reg[1]  <= block[479:448];
                        w_reg[2]  <= block[447:416];
                        w_reg[3]  <= block[415:384];
                        w_reg[4]  <= block[383:352];
                        w_reg[5]  <= block[351:320];
                        w_reg[6]  <= block[319:288];
                        w_reg[7]  <= block[287:256];
                        w_reg[8]  <= block[255:224];
                        w_reg[9]  <= block[223:192];
                        w_reg[10] <= block[191:160];
                        w_reg[11] <= block[159:128];
                        w_reg[12] <= block[127:96];
                        w_reg[13] <= block[95:64];
                        w_reg[14] <= block[63:32];
                        w_reg[15] <= block[31:0];
                    end
                end

                CALC: begin
                    // Cập nhật trạng thái sau 2 vòng băm
                    state_reg <= state_out;
                    
                    // Dịch trái (Sliding Window) cho Message Schedule 2 vị trí
                    // Đã trải phẳng vòng lặp để tránh lỗi treo (hang) của XSim
                    w_reg[0]  <= w_reg[2];
                    w_reg[1]  <= w_reg[3];
                    w_reg[2]  <= w_reg[4];
                    w_reg[3]  <= w_reg[5];
                    w_reg[4]  <= w_reg[6];
                    w_reg[5]  <= w_reg[7];
                    w_reg[6]  <= w_reg[8];
                    w_reg[7]  <= w_reg[9];
                    w_reg[8]  <= w_reg[10];
                    w_reg[9]  <= w_reg[11];
                    w_reg[10] <= w_reg[12];
                    w_reg[11] <= w_reg[13];
                    w_reg[12] <= w_reg[14];
                    w_reg[13] <= w_reg[15];
                    w_reg[14] <= next_w0;
                    w_reg[15] <= next_w1;

                    round_idx <= round_idx + 1;
                    // Dừng khi chạy được 32 chu kỳ (64 vòng)
                    if (round_idx == 5'd31) begin
                        fsm_state <= FINAL;
                    end
                end

                FINAL: begin
                    // Cộng dồn vector kết quả (Trải phẳng thay vì dùng vòng lặp for và toán tử +:)
                    H_reg[255:224] <= H_reg[255:224] + state_reg[255:224];
                    H_reg[223:192] <= H_reg[223:192] + state_reg[223:192];
                    H_reg[191:160] <= H_reg[191:160] + state_reg[191:160];
                    H_reg[159:128] <= H_reg[159:128] + state_reg[159:128];
                    H_reg[127:96]  <= H_reg[127:96]  + state_reg[127:96];
                    H_reg[95:64]   <= H_reg[95:64]   + state_reg[95:64];
                    H_reg[63:32]   <= H_reg[63:32]   + state_reg[63:32];
                    H_reg[31:0]    <= H_reg[31:0]    + state_reg[31:0];

                    // Gán ra ngoài output digest
                    digest[255:224] <= H_reg[255:224] + state_reg[255:224];
                    digest[223:192] <= H_reg[223:192] + state_reg[223:192];
                    digest[191:160] <= H_reg[191:160] + state_reg[191:160];
                    digest[159:128] <= H_reg[159:128] + state_reg[159:128];
                    digest[127:96]  <= H_reg[127:96]  + state_reg[127:96];
                    digest[95:64]   <= H_reg[95:64]   + state_reg[95:64];
                    digest[63:32]   <= H_reg[63:32]   + state_reg[63:32];
                    digest[31:0]    <= H_reg[31:0]    + state_reg[31:0];

                    digest_valid <= 1'b1;
                    ready     <= 1'b1;
                    fsm_state <= IDLE;
                end
            endcase
        end
    end
endmodule