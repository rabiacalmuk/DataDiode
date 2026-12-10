# MK701 (XC7K325T-2FFG676) - Data Diode pin ve zamanlama kisitlari
# Pin atamalari kartla calisan bir Vivado projesindeki kisit dosyasindan alinmistir;
# sadece bu tasarimda kullanilan pinler birakilmistir.

# ---------------- Yapilandirma ----------------
set_property CFGBVS VCCO [current_design]
set_property CONFIG_VOLTAGE 2.5 [current_design]
set_property BITSTREAM.GENERAL.COMPRESS true [current_design]
set_property BITSTREAM.CONFIG.SPI_BUSWIDTH 4 [current_design]

# ---------------- 200 MHz kart saati ----------------
set_property PACKAGE_PIN AA10 [get_ports clk_200mhz_p]
set_property PACKAGE_PIN AB10 [get_ports clk_200mhz_n]
set_property IOSTANDARD DIFF_SSTL15 [get_ports clk_200mhz_p]
set_property IOSTANDARD DIFF_SSTL15 [get_ports clk_200mhz_n]
create_clock -period 5.000 -name clk_200mhz [get_ports clk_200mhz_p]

# ---------------- Reset butonu (aktif yuksek) ----------------
set_property PACKAGE_PIN B15 [get_ports reset]
set_property IOSTANDARD LVCMOS25 [get_ports reset]
set_property PULLDOWN true [get_ports reset]
set_false_path -from [get_ports reset]

# ---------------- SFP0 -> A portu (guvenli ag) ----------------
# GTX referans saati (125 MHz) - iki port icin ortak; saat tanimini PCS/PMA cekirdegi yapar
set_property PACKAGE_PIN K6 [get_ports phy_sgmii_clk_p]
set_property PACKAGE_PIN K5 [get_ports phy_sgmii_clk_n]
set_property PACKAGE_PIN B6 [get_ports phy_sgmii_rx_p]
set_property PACKAGE_PIN B5 [get_ports phy_sgmii_rx_n]
set_property PACKAGE_PIN A4 [get_ports phy_sgmii_tx_p]
set_property PACKAGE_PIN A3 [get_ports phy_sgmii_tx_n]

set_property PACKAGE_PIN D13 [get_ports phy_reset_n]
set_property IOSTANDARD LVCMOS25 [get_ports phy_reset_n]
set_property PACKAGE_PIN F14 [get_ports sfp_led_0]
set_property IOSTANDARD LVCMOS25 [get_ports sfp_led_0]

# ---------------- SFP1 -> B portu (dis ag) ----------------
set_property PACKAGE_PIN C4 [get_ports phy2_sgmii_rx_p]
set_property PACKAGE_PIN C3 [get_ports phy2_sgmii_rx_n]
set_property PACKAGE_PIN B2 [get_ports phy2_sgmii_tx_p]
set_property PACKAGE_PIN B1 [get_ports phy2_sgmii_tx_n]

set_property PACKAGE_PIN A10 [get_ports phy2_reset_n]
set_property IOSTANDARD LVCMOS25 [get_ports phy2_reset_n]
set_property PACKAGE_PIN J14 [get_ports sfp_led_1]
set_property IOSTANDARD LVCMOS25 [get_ports sfp_led_1]

# LED ve TX_DISABLE cikislari yavas sinyallerdir
set_false_path -to [get_ports {sfp_led_0 sfp_led_1 phy_reset_n phy2_reset_n}]
