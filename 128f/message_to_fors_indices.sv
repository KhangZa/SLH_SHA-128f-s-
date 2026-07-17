module message_to_fors_indices
#(
    parameter int FORS_TREES  = 33,
    parameter int FORS_HEIGHT = 6,
    parameter int INDEX_WIDTH = 32,
    parameter int DIGEST_BITS = FORS_TREES * FORS_HEIGHT,
    parameter int DIGEST_BYTES = (DIGEST_BITS+7)/8
)
(
    input  logic                          clk,
    input  logic                          rst_n,

    input  logic                          start,
    input  logic [DIGEST_BYTES*8-1:0]        digest,

    output logic [INDEX_WIDTH-1:0]        indices [0:FORS_TREES-1],
    output logic                          valid,
    output logic                          busy
);

//    localparam int DIGEST_BYTES = (DIGEST_BITS+7)/8;

    // --------------------------------------------------
    // Byte-reversed version (C-order)
    // --------------------------------------------------

    logic [DIGEST_BYTES*8-1:0] digest_le;

    genvar b;
    generate
        for (b = 0; b < DIGEST_BYTES; b++) begin : GEN_BYTE_REVERSE
            assign digest_le[b*8 +: 8] =
                digest[(DIGEST_BYTES-1-b)*8 +: 8];
        end
    endgenerate

    // --------------------------------------------------
    // Direct bit slicing (C-equivalent)
    // --------------------------------------------------

    genvar t;
    generate
        for (t = 0; t < FORS_TREES; t++) begin : GEN_INDEX

            always_comb begin
                indices[t] = '0;
                indices[t][FORS_HEIGHT-1:0] =
                    digest_le[t*FORS_HEIGHT +: FORS_HEIGHT];
            end

        end
    endgenerate

    // --------------------------------------------------
    // Control (1-cycle latency)
    // --------------------------------------------------

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            valid <= 1'b0;
            busy  <= 1'b0;
        end
        else begin
            valid <= start;
            busy  <= 1'b0;
        end
    end

endmodule