// diode_top.v - FPGA Data Diode ust modulu (GMII seviyesi)
//
//   A portu (guvenli ag)  --->  [ diyot ]  --->  B portu (dis ag)
//                                   |
//                                   +--> feature_path --> ozellik kayitlari (rec_*)
//
// TEK YONLULUK YAPISAL OLARAK SAGLANIR (davranissal bir "filtre" degil):
//   * A portunun verici (TX) cikislari sabit 0'a baglidir: A'ya hic veri gonderilemez.
//   * B portunun alici (RX) girisleri hicbir mantiga baglanmaz: B'den gelen veri
//     tasarima girmez, sentezde bu pinlerin arkasinda hic devre olusmaz.
//   * Bu yuzden B->A yonunde bir veri yolu yoktur; yazilim/konfigurasyon hatasi
//     ile de acilamaz.
//
// Veri yolu (tek saat alani, 125 MHz, 1G GMII):
//   A GMII -> axis_gmii_rx (FCS kontrol + soyma)
//          -> [fwd FIFO: kotu FCS'li ve tasan cerceveleri duser] -> axis_gmii_tx (FCS + padding ekler) -> B GMII
//          -> [feat FIFO]                                        -> feature_path -> rec_*
//
// axis_gmii_rx'in tready girisi yoktur (hat durdurulamaz). Iki FIFO da
// DROP_WHEN_FULL modunda oldugu icin s_axis_tready hep 1'dir; akis dogrudan
// ikiye bolunebilir ve bir dal tikanirsa digeri etkilenmez.

`resetall
`timescale 1ns / 1ps
`default_nettype none

module diode_top #(
    parameter CLK_PER_US = 125,       // 1G GMII saati 125 MHz
    parameter WINDOW_US  = 10000,     // ozellik penceresi (feature_extractor ile ayni)
    parameter FWD_FIFO_DEPTH  = 4096, // >= en buyuk cerceve (1518) x 2
    parameter FEAT_FIFO_DEPTH = 4096
) (
    input  wire        clk,
    input  wire        rst,

    // ---- A portu: guvenli ag (SADECE alici kullanilir) ----
    input  wire [7:0]  a_gmii_rxd,
    input  wire        a_gmii_rx_dv,
    input  wire        a_gmii_rx_er,
    output wire [7:0]  a_gmii_txd,       // sabit 0
    output wire        a_gmii_tx_en,     // sabit 0
    output wire        a_gmii_tx_er,     // sabit 0

    // ---- B portu: dis ag (SADECE verici kullanilir) ----
    input  wire [7:0]  b_gmii_rxd,       // BAGLANMAZ
    input  wire        b_gmii_rx_dv,     // BAGLANMAZ
    input  wire        b_gmii_rx_er,     // BAGLANMAZ
    output wire [7:0]  b_gmii_txd,
    output wire        b_gmii_tx_en,
    output wire        b_gmii_tx_er,

    // ---- Ozellik kayitlari (sonraki adimda UDP ile PC'ye gidecek) ----
    output wire [7:0]  rec_tdata,
    output wire        rec_tvalid,
    input  wire        rec_tready,
    output wire        rec_tlast,

    // ---- Durum sayaclari ----
    output reg  [31:0] cnt_rx_frames,     // A'dan alinan tum cerceveler
    output reg  [31:0] cnt_rx_bad,        // FCS/GMII hatali cerceveler
    output reg  [31:0] cnt_fwd_frames,    // iletim kuyruguna kabul edilen saglam cerceveler
    output reg  [31:0] cnt_fwd_drop,      // fwd FIFO doldugu icin dusurulen
    output reg  [31:0] cnt_feat_drop,     // feat FIFO doldugu icin dusurulen
    output wire [31:0] cnt_rec_drop       // feature_extractor icinde dusurulen kayit
);

// ------------------------------------------------------------------
// Tek yonluluk: A TX sabit sifir, B RX kullanilmiyor
// ------------------------------------------------------------------
assign a_gmii_txd   = 8'd0;
assign a_gmii_tx_en = 1'b0;
assign a_gmii_tx_er = 1'b0;

wire _unused_b_rx = &{1'b0, b_gmii_rxd, b_gmii_rx_dv, b_gmii_rx_er};  // lint: bilerek kullanilmiyor

// ------------------------------------------------------------------
// A alici: GMII -> AXI-Stream (FCS kontrol edilir ve soyulur)
// ------------------------------------------------------------------
wire [7:0] rx_tdata;
wire       rx_tvalid, rx_tlast, rx_tuser;
wire       rx_start, rx_bad_frame, rx_bad_fcs;

axis_gmii_rx #(
    .DATA_WIDTH(8)
) a_rx (
    .clk(clk),
    .rst(rst),
    .gmii_rxd(a_gmii_rxd),
    .gmii_rx_dv(a_gmii_rx_dv),
    .gmii_rx_er(a_gmii_rx_er),
    .m_axis_tdata(rx_tdata),
    .m_axis_tvalid(rx_tvalid),
    .m_axis_tlast(rx_tlast),
    .m_axis_tuser(rx_tuser),
    .ptp_ts(96'd0),
    .clk_enable(1'b1),
    .mii_select(1'b0),
    .cfg_rx_enable(1'b1),
    .start_packet(rx_start),
    .error_bad_frame(rx_bad_frame),
    .error_bad_fcs(rx_bad_fcs)
);

// ------------------------------------------------------------------
// Dal 1: iletim FIFO'su -> B verici
// ------------------------------------------------------------------
wire [7:0] fwd_tdata;
wire       fwd_tvalid, fwd_tready, fwd_tlast, fwd_tuser;
wire       fwd_overflow, fwd_bad, fwd_good;

axis_fifo #(
    .DEPTH(FWD_FIFO_DEPTH),
    .DATA_WIDTH(8),
    .KEEP_ENABLE(0),
    .LAST_ENABLE(1),
    .ID_ENABLE(0),
    .DEST_ENABLE(0),
    .USER_ENABLE(1),
    .USER_WIDTH(1),
    .FRAME_FIFO(1),            // cerceve tamamen gelmeden B'ye baslamaz (kesintisiz TX)
    .DROP_OVERSIZE_FRAME(1),
    .DROP_BAD_FRAME(1),        // FCS'i bozuk cerceve dis aga gecmez
    .DROP_WHEN_FULL(1)         // s_axis_tready hep 1
) fwd_fifo (
    .clk(clk),
    .rst(rst),
    .s_axis_tdata(rx_tdata),
    .s_axis_tkeep(1'b1),
    .s_axis_tvalid(rx_tvalid),
    .s_axis_tready(),
    .s_axis_tlast(rx_tlast),
    .s_axis_tid(8'd0),
    .s_axis_tdest(8'd0),
    .s_axis_tuser(rx_tuser),
    .m_axis_tdata(fwd_tdata),
    .m_axis_tkeep(),
    .m_axis_tvalid(fwd_tvalid),
    .m_axis_tready(fwd_tready),
    .m_axis_tlast(fwd_tlast),
    .m_axis_tid(),
    .m_axis_tdest(),
    .m_axis_tuser(fwd_tuser),
    .pause_req(1'b0),
    .pause_ack(),
    .status_depth(),
    .status_depth_commit(),
    .status_overflow(fwd_overflow),
    .status_bad_frame(fwd_bad),
    .status_good_frame(fwd_good)
);

axis_gmii_tx #(
    .DATA_WIDTH(8),
    .ENABLE_PADDING(1),
    .MIN_FRAME_LENGTH(64)
) b_tx (
    .clk(clk),
    .rst(rst),
    .s_axis_tdata(fwd_tdata),
    .s_axis_tvalid(fwd_tvalid),
    .s_axis_tready(fwd_tready),
    .s_axis_tlast(fwd_tlast),
    .s_axis_tuser(fwd_tuser),
    .gmii_txd(b_gmii_txd),
    .gmii_tx_en(b_gmii_tx_en),
    .gmii_tx_er(b_gmii_tx_er),
    .ptp_ts(96'd0),
    .m_axis_ptp_ts(),
    .m_axis_ptp_ts_tag(),
    .m_axis_ptp_ts_valid(),
    .clk_enable(1'b1),
    .mii_select(1'b0),
    .cfg_ifg(8'd12),
    .cfg_tx_enable(1'b1),
    .start_packet(),
    .error_underflow()
);

// ------------------------------------------------------------------
// Dal 2: ozellik FIFO'su -> feature_path
// (kotu cerceveler de gecer: feature_path frame_err ile isaretler)
// ------------------------------------------------------------------
wire [7:0] ft_tdata;
wire       ft_tvalid, ft_tready, ft_tlast, ft_tuser;
wire       feat_overflow;

axis_fifo #(
    .DEPTH(FEAT_FIFO_DEPTH),
    .DATA_WIDTH(8),
    .KEEP_ENABLE(0),
    .LAST_ENABLE(1),
    .ID_ENABLE(0),
    .DEST_ENABLE(0),
    .USER_ENABLE(1),
    .USER_WIDTH(1),
    .FRAME_FIFO(1),
    .DROP_OVERSIZE_FRAME(1),
    .DROP_BAD_FRAME(0),
    .DROP_WHEN_FULL(1)
) feat_fifo (
    .clk(clk),
    .rst(rst),
    .s_axis_tdata(rx_tdata),
    .s_axis_tkeep(1'b1),
    .s_axis_tvalid(rx_tvalid),
    .s_axis_tready(),
    .s_axis_tlast(rx_tlast),
    .s_axis_tid(8'd0),
    .s_axis_tdest(8'd0),
    .s_axis_tuser(rx_tuser),
    .m_axis_tdata(ft_tdata),
    .m_axis_tkeep(),
    .m_axis_tvalid(ft_tvalid),
    .m_axis_tready(ft_tready),
    .m_axis_tlast(ft_tlast),
    .m_axis_tid(),
    .m_axis_tdest(),
    .m_axis_tuser(ft_tuser),
    .pause_req(1'b0),
    .pause_ack(),
    .status_depth(),
    .status_depth_commit(),
    .status_overflow(feat_overflow),
    .status_bad_frame(),
    .status_good_frame()
);

feature_path #(
    .CLK_PER_US(CLK_PER_US),
    .WINDOW_US(WINDOW_US)
) feat (
    .clk(clk),
    .rst(rst),
    .s_axis_tdata(ft_tdata),
    .s_axis_tvalid(ft_tvalid),
    .s_axis_tready(ft_tready),
    .s_axis_tlast(ft_tlast),
    .s_axis_tuser(ft_tuser),
    .m_axis_tdata(rec_tdata),
    .m_axis_tvalid(rec_tvalid),
    .m_axis_tready(rec_tready),
    .m_axis_tlast(rec_tlast),
    .drop_count(cnt_rec_drop)
);

// ------------------------------------------------------------------
// Sayaclar
// ------------------------------------------------------------------
always @(posedge clk) begin
    if (rst) begin
        cnt_rx_frames  <= 0;
        cnt_rx_bad     <= 0;
        cnt_fwd_frames <= 0;
        cnt_fwd_drop   <= 0;
        cnt_feat_drop  <= 0;
    end else begin
        if (rx_start)                    cnt_rx_frames  <= cnt_rx_frames + 1;
        if (rx_bad_frame)                cnt_rx_bad     <= cnt_rx_bad + 1;
        if (fwd_good)                    cnt_fwd_frames <= cnt_fwd_frames + 1;
        if (fwd_overflow)                cnt_fwd_drop   <= cnt_fwd_drop + 1;
        if (feat_overflow)               cnt_feat_drop  <= cnt_feat_drop + 1;
    end
end

endmodule

`resetall
