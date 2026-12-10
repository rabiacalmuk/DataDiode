// fpga_diode.v - MK701 (Kintex-7 XC7K325T) kartinin ust modulu
//
//   SFP0 (A, guvenli ag)  --1000BASE-X-->  PCS/PMA 0 --GMII--> diode_top --GMII--> PCS/PMA 1 --1000BASE-X--> SFP1 (B, dis ag)
//
// * Iki SFP portu da Xilinx 1G/2.5G Ethernet PCS/PMA cekirdegi (1000BASE-X, GTX alici-verici) ile surulur.
//   Cekirdek 0 paylasilan saat mantigini icerir; cekirdek 1 ayni referans saati ve userclk2'yi kullanir.
//   Bu nedenle iki portun GMII arayuzu AYNI 125 MHz saat alanindadir (userclk2) ve diode_top dogrudan baglanir.
// * PCS katmani baglanti kurulumu (autonegotiation) icin her iki yonde kontrol sembolleri gonderir;
//   VERI cerceveleri ise yalnizca A -> B yonunde akar (diode_top'ta A'nin GMII TX'i sabit 0,
//   B'nin GMII RX'i hicbir mantiga bagli degil).
// * LED'ler: sfp_led_0 = A portu baglantisi kuruldu, sfp_led_1 = B portu baglantisi kuruldu.
// * phy_reset_n / phy2_reset_n pinleri kartta SFP TX_DISABLE hattina gider: reset sirasinda 1 (verici kapali).

`resetall
`timescale 1ns / 1ps
`default_nettype none

module fpga_diode (
    // 200 MHz kart saati, reset butonu (aktif yuksek)
    input  wire clk_200mhz_p,
    input  wire clk_200mhz_n,
    input  wire reset,

    // SFP0 -> A portu (guvenli ag)
    input  wire phy_sgmii_rx_p,
    input  wire phy_sgmii_rx_n,
    output wire phy_sgmii_tx_p,
    output wire phy_sgmii_tx_n,
    input  wire phy_sgmii_clk_p,      // 125 MHz GTX referans saati (iki port icin ortak)
    input  wire phy_sgmii_clk_n,
    output wire phy_reset_n,          // SFP0 TX_DISABLE
    output wire sfp_led_0,

    // SFP1 -> B portu (dis ag)
    input  wire phy2_sgmii_rx_p,
    input  wire phy2_sgmii_rx_n,
    output wire phy2_sgmii_tx_p,
    output wire phy2_sgmii_tx_n,
    output wire phy2_reset_n,         // SFP1 TX_DISABLE
    output wire sfp_led_1
);

// ------------------------------------------------------------------
// 200 MHz -> 125 MHz (PCS/PMA cekirdeklerinin bagimsiz saati)
// ------------------------------------------------------------------
wire clk_200mhz_ibufg, clk_mmcm_out, clk_int, mmcm_clkfb, mmcm_locked, rst_int;

IBUFGDS clk_200mhz_ibufgds_inst (.I(clk_200mhz_p), .IB(clk_200mhz_n), .O(clk_200mhz_ibufg));

// M = 5, D = 1 -> VCO 1000 MHz; /8 -> 125 MHz
MMCME2_BASE #(
    .BANDWIDTH("OPTIMIZED"),
    .CLKOUT0_DIVIDE_F(8),
    .CLKOUT0_DUTY_CYCLE(0.5),
    .CLKOUT0_PHASE(0),
    .CLKFBOUT_MULT_F(5),
    .CLKFBOUT_PHASE(0),
    .DIVCLK_DIVIDE(1),
    .REF_JITTER1(0.010),
    .CLKIN1_PERIOD(5.0),
    .STARTUP_WAIT("FALSE")
) clk_mmcm_inst (
    .CLKIN1(clk_200mhz_ibufg),
    .CLKFBIN(mmcm_clkfb),
    .RST(reset),
    .PWRDWN(1'b0),
    .CLKOUT0(clk_mmcm_out),
    .CLKOUT0B(), .CLKOUT1(), .CLKOUT1B(), .CLKOUT2(), .CLKOUT2B(),
    .CLKOUT3(), .CLKOUT3B(), .CLKOUT4(), .CLKOUT5(), .CLKOUT6(),
    .CLKFBOUT(mmcm_clkfb),
    .CLKFBOUTB(),
    .LOCKED(mmcm_locked)
);

BUFG clk_bufg_inst (.I(clk_mmcm_out), .O(clk_int));

sync_reset #(.N(4)) sync_reset_inst (.clk(clk_int), .rst(~mmcm_locked), .out(rst_int));

// ------------------------------------------------------------------
// PCS/PMA cekirdekleri (1000BASE-X)
// ------------------------------------------------------------------
wire [4:0]  pcspma_config_vector = 5'b10000;          // [4] autoneg acik, izole/kapali/loopback/tek yon kapali
wire [15:0] pcspma_an_config_vector = {
    1'b1, 1'b1, 2'b00, 2'b10, 1'b0, 2'b11, 1'b0, 1'b1, 4'b0000, 1'b0   // tam cift yon, 1000BASE-X
};

wire        gmii_clk;                                 // userclk2: iki portun ortak 125 MHz GMII saati
wire        gtrefclk, gtrefclk_bufg, userclk, rxuserclk, rxuserclk2, pma_reset;
wire        mmcm2_locked, mmcm2_reset;
wire        qplloutclk, qplloutrefclk;
wire        a_resetdone, b_resetdone;
wire [15:0] a_status, b_status;

wire [7:0]  a_gmii_rxd, a_gmii_txd, b_gmii_rxd, b_gmii_txd;
wire        a_gmii_rx_dv, a_gmii_rx_er, a_gmii_tx_en, a_gmii_tx_er;
wire        b_gmii_rx_dv, b_gmii_rx_er, b_gmii_tx_en, b_gmii_tx_er;

gig_ethernet_pcs_pma_0 pcspma_a (
    .gtrefclk_p            (phy_sgmii_clk_p),
    .gtrefclk_n            (phy_sgmii_clk_n),
    .gtrefclk_out          (gtrefclk),
    .gtrefclk_bufg_out     (gtrefclk_bufg),
    .txp                   (phy_sgmii_tx_p),
    .txn                   (phy_sgmii_tx_n),
    .rxp                   (phy_sgmii_rx_p),
    .rxn                   (phy_sgmii_rx_n),
    .resetdone             (a_resetdone),
    .userclk_out           (userclk),
    .userclk2_out          (gmii_clk),
    .rxuserclk_out         (rxuserclk),
    .rxuserclk2_out        (rxuserclk2),
    .independent_clock_bufg(clk_int),
    .pma_reset_out         (pma_reset),
    .mmcm_locked_out       (mmcm2_locked),
    .gt0_qplloutclk_out    (qplloutclk),
    .gt0_qplloutrefclk_out (qplloutrefclk),
    .gmii_txd              (a_gmii_txd),
    .gmii_tx_en            (a_gmii_tx_en),
    .gmii_tx_er            (a_gmii_tx_er),
    .gmii_rxd              (a_gmii_rxd),
    .gmii_rx_dv            (a_gmii_rx_dv),
    .gmii_rx_er            (a_gmii_rx_er),
    .gmii_isolate          (),
    .configuration_vector  (pcspma_config_vector),
    .an_interrupt          (),
    .an_adv_config_vector  (pcspma_an_config_vector),
    .an_restart_config     (1'b0),
    .status_vector         (a_status),
    .reset                 (rst_int),
    .signal_detect         (1'b1)
);

gig_ethernet_pcs_pma_1 pcspma_b (
    .gtrefclk_bufg         (gtrefclk_bufg),
    .gtrefclk              (gtrefclk),
    .txn                   (phy2_sgmii_tx_n),
    .txp                   (phy2_sgmii_tx_p),
    .rxn                   (phy2_sgmii_rx_n),
    .rxp                   (phy2_sgmii_rx_p),
    .independent_clock_bufg(clk_int),
    .txoutclk              (),
    .rxoutclk              (),
    .resetdone             (b_resetdone),
    .cplllock              (),
    .mmcm_reset            (mmcm2_reset),
    .userclk               (userclk),
    .userclk2              (gmii_clk),
    .pma_reset             (pma_reset),
    .mmcm_locked           (mmcm2_locked),
    .rxuserclk             (rxuserclk),
    .rxuserclk2            (rxuserclk2),
    .gmii_txd              (b_gmii_txd),
    .gmii_tx_en            (b_gmii_tx_en),
    .gmii_tx_er            (b_gmii_tx_er),
    .gmii_rxd              (b_gmii_rxd),
    .gmii_rx_dv            (b_gmii_rx_dv),
    .gmii_rx_er            (b_gmii_rx_er),
    .gmii_isolate          (),
    .configuration_vector  (pcspma_config_vector),
    .an_interrupt          (),
    .an_adv_config_vector  (pcspma_an_config_vector),
    .an_restart_config     (1'b0),
    .status_vector         (b_status),
    .reset                 (rst_int),
    .signal_detect         (1'b1),
    .gt0_qplloutclk_in     (qplloutclk),
    .gt0_qplloutrefclk_in  (qplloutrefclk)
);

// ------------------------------------------------------------------
// Diyot (GMII saat alaninda)
// ------------------------------------------------------------------
wire diode_rst;
sync_reset #(.N(4)) sync_reset_diode (
    .clk(gmii_clk),
    .rst(rst_int || !a_resetdone || !b_resetdone),
    .out(diode_rst)
);

diode_top diode (
    .clk(gmii_clk),
    .rst(diode_rst),
    .a_gmii_rxd(a_gmii_rxd),  .a_gmii_rx_dv(a_gmii_rx_dv), .a_gmii_rx_er(a_gmii_rx_er),
    .a_gmii_txd(a_gmii_txd),  .a_gmii_tx_en(a_gmii_tx_en), .a_gmii_tx_er(a_gmii_tx_er),
    .b_gmii_rxd(b_gmii_rxd),  .b_gmii_rx_dv(b_gmii_rx_dv), .b_gmii_rx_er(b_gmii_rx_er),
    .b_gmii_txd(b_gmii_txd),  .b_gmii_tx_en(b_gmii_tx_en), .b_gmii_tx_er(b_gmii_tx_er),
    .cnt_rx_frames(), .cnt_rx_bad(), .cnt_fwd_frames(), .cnt_fwd_drop(),
    .cnt_feat_drop(), .cnt_rec_drop(), .cnt_rec_pkts()
);

// ------------------------------------------------------------------
// LED'ler ve SFP TX_DISABLE
// ------------------------------------------------------------------
assign sfp_led_0    = a_status[0];      // A: baglanti kuruldu
assign sfp_led_1    = b_status[0];      // B: baglanti kuruldu
assign phy_reset_n  = rst_int;          // TX_DISABLE: reset sirasinda verici kapali
assign phy2_reset_n = rst_int;

endmodule

`resetall
