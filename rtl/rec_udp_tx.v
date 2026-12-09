// rec_udp_tx.v - Ozellik kayitlarini UDP paketlerine koyar
//
// feature_path'in urettigi 32 baytlik kayitlari bir FIFO'da biriktirir ve
//   * MAX_RECS kayit birikince, ya da
//   * ilk bekleyen kayittan beri TIMEOUT_US mikrosaniye gecince
// hepsini tek bir Ethernet/IPv4/UDP cercevesi olarak gonderir.
//
// Cerceve: [Ethernet 14][IPv4 20][UDP 8][kayit 1][kayit 2]...[kayit N]   (N <= MAX_RECS)
//   * MAC/IP/port adresleri sabit parametredir: ARP gibi bir geri yon iletisimi gerekmez.
//   * Varsayilan hedef broadcast'tir (ff:ff:ff:ff:ff:ff / 255.255.255.255), boylece dis
//     taraftaki izleme bilgisayarinda adres ayari yapmadan alinabilir.
//   * IPv4 baslik checksum'i donanimda hesaplanir; UDP checksum 0'dir (IPv4'te izinli, RFC 768).
//   * Yuk, record.py'deki 32 baytlik kayitlarin art arda dizilmis halidir (iter_records ile cozulur).
//
// Kayit FIFO'su dolarsa s_axis_tready dusuk olur; feature_extractor kaydi duser,
// sayar ve bir sonraki kayitta ST_DROP_BEFORE bitini set eder.

`resetall
`timescale 1ns / 1ps
`default_nettype none

module rec_udp_tx #(
    parameter [47:0] SRC_MAC    = 48'h02_00_00_00_D1_0D,
    parameter [47:0] DST_MAC    = 48'hFF_FF_FF_FF_FF_FF,
    parameter [31:0] SRC_IP     = {8'd192, 8'd168, 8'd100, 8'd10},
    parameter [31:0] DST_IP     = {8'd255, 8'd255, 8'd255, 8'd255},
    parameter [15:0] SRC_PORT   = 16'd50000,
    parameter [15:0] DST_PORT   = 16'd50000,
    parameter        MAX_RECS   = 40,       // 40 x 32 = 1280 bayt yuk (cerceve 1322 bayt)
    parameter        TIMEOUT_US = 1000,     // en fazla 1 ms bekle
    parameter        CLK_PER_US = 125,
    parameter        FIFO_DEPTH = 4096      // bayt (128 kayit)
) (
    input  wire        clk,
    input  wire        rst,

    // 32 baytlik kayitlar (tlast her kaydin son baytinda)
    input  wire [7:0]  s_axis_tdata,
    input  wire        s_axis_tvalid,
    output wire        s_axis_tready,
    input  wire        s_axis_tlast,

    // UDP cercevesi (FCS'siz; FCS'i axis_gmii_tx ekler)
    output wire [7:0]  m_axis_tdata,
    output wire        m_axis_tvalid,
    input  wire        m_axis_tready,
    output wire        m_axis_tlast,

    output reg  [31:0] pkt_count            // gonderilen UDP paketi sayisi
);

localparam HDR_LEN     = 42;
localparam TIMEOUT_CYC = TIMEOUT_US * CLK_PER_US;

// ------------------------------------------------------------------
// Kayit FIFO'su
// ------------------------------------------------------------------
wire [7:0] f_tdata;
wire       f_tvalid, f_tlast;
reg        f_tready;

axis_fifo #(
    .DEPTH(FIFO_DEPTH),
    .DATA_WIDTH(8),
    .KEEP_ENABLE(0),
    .LAST_ENABLE(1),
    .ID_ENABLE(0),
    .DEST_ENABLE(0),
    .USER_ENABLE(0),
    .FRAME_FIFO(0)
) rec_fifo (
    .clk(clk),
    .rst(rst),
    .s_axis_tdata(s_axis_tdata),
    .s_axis_tkeep(1'b1),
    .s_axis_tvalid(s_axis_tvalid),
    .s_axis_tready(s_axis_tready),
    .s_axis_tlast(s_axis_tlast),
    .s_axis_tid(8'd0),
    .s_axis_tdest(8'd0),
    .s_axis_tuser(1'b0),
    .m_axis_tdata(f_tdata),
    .m_axis_tkeep(),
    .m_axis_tvalid(f_tvalid),
    .m_axis_tready(f_tready),
    .m_axis_tlast(f_tlast),
    .m_axis_tid(),
    .m_axis_tdest(),
    .m_axis_tuser(),
    .pause_req(1'b0),
    .pause_ack(),
    .status_depth(),
    .status_depth_commit(),
    .status_overflow(),
    .status_bad_frame(),
    .status_good_frame()
);

// FIFO'ya tamamen yazilmis (paketlenmeyi bekleyen) kayit sayisi
reg  [15:0] stored;
wire        rec_in = s_axis_tvalid && s_axis_tready && s_axis_tlast;

// ------------------------------------------------------------------
// Baslik ve IPv4 checksum (paket baslatilirken hesaplanir)
// ------------------------------------------------------------------
reg  [15:0] ip_id;
localparam [15:0] MAX16 = MAX_RECS;
wire [15:0] n_next   = (stored >= MAX16) ? MAX16 : stored;
wire [15:0] udp_len  = 16'd8 + {n_next[10:0], 5'd0};        // 8 + 32*N
wire [15:0] ip_len   = 16'd20 + udp_len;

wire [31:0] csum_sum = 32'h4500 + ip_len + ip_id + 32'h4000 + 32'h4011
                     + SRC_IP[31:16] + SRC_IP[15:0] + DST_IP[31:16] + DST_IP[15:0];
wire [31:0] csum_f1  = {16'd0, csum_sum[15:0]} + {16'd0, csum_sum[31:16]};
wire [15:0] csum_f2  = csum_f1[15:0] + csum_f1[31:16];
wire [15:0] ip_csum  = ~csum_f2;

wire [HDR_LEN*8-1:0] hdr_next = {
    DST_MAC, SRC_MAC, 16'h0800,                          // Ethernet
    8'h45, 8'h00, ip_len, ip_id, 16'h4000,               // IPv4: surum/IHL, ToS, uzunluk, kimlik, DF
    8'h40, 8'h11, ip_csum, SRC_IP, DST_IP,               //       TTL=64, protokol=UDP, checksum, adresler
    SRC_PORT, DST_PORT, udp_len, 16'h0000                // UDP (checksum 0)
};

// ------------------------------------------------------------------
// Durum makinesi
// ------------------------------------------------------------------
localparam S_IDLE = 2'd0, S_HDR = 2'd1, S_PAY = 2'd2;
reg [1:0]  state;
reg [HDR_LEN*8-1:0] hdr;
reg [5:0]  hdr_idx;
reg [15:0] pay_left;                  // kalan yuk bayti
reg [31:0] timer;

wire launch = (state == S_IDLE) &&
              ((stored >= MAX16) || (stored != 0 && timer >= TIMEOUT_CYC - 1));

assign m_axis_tdata  = (state == S_HDR) ? hdr[HDR_LEN*8-1 -: 8] : f_tdata;
assign m_axis_tvalid = (state == S_HDR) || (state == S_PAY && f_tvalid);
assign m_axis_tlast  = (state == S_PAY) && (pay_left == 16'd1);

always @* f_tready = (state == S_PAY) && m_axis_tready;

wire hdr_xfer = (state == S_HDR) && m_axis_tready;
wire pay_xfer = (state == S_PAY) && m_axis_tready && f_tvalid;

always @(posedge clk) begin
    if (rst) begin
        state     <= S_IDLE;
        stored    <= 0;
        timer     <= 0;
        ip_id     <= 0;
        hdr_idx   <= 0;
        pay_left  <= 0;
        pkt_count <= 0;
    end else begin
        // bekleyen kayit sayisi: girenler +1, paketlenenler -N (ayni cevrimde ikisi birden olabilir)
        stored <= stored + (rec_in ? 16'd1 : 16'd0) - (launch ? n_next : 16'd0);

        case (state)
            S_IDLE: begin
                timer <= (stored == 0) ? 32'd0 : timer + 1;
                if (launch) begin
                    hdr      <= hdr_next;
                    hdr_idx  <= 0;
                    pay_left <= {n_next[10:0], 5'd0};
                    ip_id    <= ip_id + 1;
                    timer    <= 0;
                    state    <= S_HDR;
                end
            end
            S_HDR: if (hdr_xfer) begin
                hdr     <= {hdr[HDR_LEN*8-9:0], 8'h00};
                hdr_idx <= hdr_idx + 1;
                if (hdr_idx == HDR_LEN - 1) state <= S_PAY;
            end
            S_PAY: if (pay_xfer) begin
                pay_left <= pay_left - 1;
                if (pay_left == 16'd1) begin
                    state     <= S_IDLE;
                    pkt_count <= pkt_count + 1;
                end
            end
            default: state <= S_IDLE;
        endcase
    end
end

endmodule

`resetall
