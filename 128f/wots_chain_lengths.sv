`timescale 1ns / 1ps
`default_nettype wire
module wots_chain_lengths #(
    parameter int N           = 16,
    parameter int WOTS_W      = 16,
    parameter int WOTS_LOGW   = 4,
    parameter int WOTS_LEN1   = 32,
    parameter int WOTS_LEN2   = 3,
    parameter int WOTS_LEN    = WOTS_LEN1 + WOTS_LEN2,
    parameter int CSUM_BITS   = WOTS_LEN2*WOTS_LOGW
)(
    input  logic                  clk,
    input  logic                  rst_n,
    input  logic                  start,
    output logic                  busy,
    output logic                  done,

    input  logic [8*N-1:0]        msg,
    output logic [7:0]            lengths [0:WOTS_LEN-1]
);

    // --------------------------------------------------------
    // FSM states
    // --------------------------------------------------------
    typedef enum logic [2:0] {
        S_IDLE,
        S_BASEW_MSG,
        S_CSUM_ACC,
        S_BASEW_CSUM,
        S_DONE
    } state_t;

    state_t state, state_n;

    // --------------------------------------------------------
    // Registers
    // --------------------------------------------------------
    logic [$clog2(WOTS_LEN1):0] idx;
    logic [$clog2(WOTS_LEN2):0] cidx;

    logic [8*N-1:0] msg_buf;

    logic [8:0]   csum;
    logic [15:0]  csum_shreg;

    integer i;

    // --------------------------------------------------------
    // FSM: state register
    // --------------------------------------------------------
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n)
            state <= S_IDLE;
        else
            state <= state_n;
    end

    // --------------------------------------------------------
    // FSM: datapath
    // --------------------------------------------------------
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            idx       <= '0;
            cidx      <= '0;
            msg_buf   <= '0;
            csum      <= '0;
            csum_shreg<= '0;
            for (i = 0; i < WOTS_LEN; i++)
                lengths[i] <= '0;
        end else begin
            case (state)

                S_IDLE: begin
                    if (start) begin
                        idx     <= 0;
                        cidx    <= 0;
                        msg_buf <= msg;
                        csum    <= 0;
                    end
                end

                // -------- base_w(msg) --------
                S_BASEW_MSG: begin
                    if (idx < WOTS_LEN1) begin
                        lengths[idx] <= msg_buf[8*N-1 -: WOTS_LOGW];
                        csum         <= csum +
                                        (WOTS_W - 1 -
                                         msg_buf[8*N-1 -: WOTS_LOGW]);
                        msg_buf <= msg_buf << WOTS_LOGW;
                        idx     <= idx + 1;
                    end
                end

                // -------- checksum align --------
                S_CSUM_ACC: begin
                    csum_shreg <= csum << ((8 - (CSUM_BITS % 8)) % 8);
                    cidx       <= 0;
                end

                // -------- base_w(checksum) --------
                S_BASEW_CSUM: begin
                    if (cidx < WOTS_LEN2) begin
                        lengths[WOTS_LEN1 + cidx] <=
                            csum_shreg[15 -: WOTS_LOGW];
                        csum_shreg <= csum_shreg << WOTS_LOGW;
                        cidx       <= cidx + 1;
                    end
                end

                default: ;
            endcase
        end
    end

    // --------------------------------------------------------
    // FSM: next-state & control
    // --------------------------------------------------------
    always_comb begin
        state_n = state;
        busy    = 1'b1;
        done    = 1'b0;

        case (state)
            S_IDLE: begin
                busy = 1'b0;
                if (start)
                    state_n = S_BASEW_MSG;
            end

            S_BASEW_MSG:
                if (idx == WOTS_LEN1)
                    state_n = S_CSUM_ACC;

            S_CSUM_ACC:
                state_n = S_BASEW_CSUM;

            S_BASEW_CSUM:
                if (cidx == WOTS_LEN2)
                    state_n = S_DONE;

            S_DONE: begin
                busy = 1'b0;
                done = 1'b1;
                if (!start)
                    state_n = S_IDLE;
            end

            default:
                state_n = S_IDLE;
        endcase
    end

endmodule
