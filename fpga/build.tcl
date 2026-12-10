# build.tcl - Data Diode Vivado projesini sifirdan olusturur ve bitstream uretir.
#
# Kullanim (Vivado Tcl Console):
#     cd C:/DataDiode/fpga
#     source build.tcl
#
# Cikti : fpga/build/data_diode.runs/impl_1/fpga_diode.bit
# Rapor : fpga/build/reports/ (kaynak kullanimi, zamanlama)
# Proje : fpga/build/data_diode.xpr  (Vivado'da acip inceleyebilirsin)
#
# Kart gerekmez: sentez, yerlestirme ve bitstream uretimi bilgisayarda yapilir.

set fpga_dir [file normalize [file dirname [info script]]]
set root     [file normalize $fpga_dir/..]
set ve       $root/ext/verilog-ethernet
set build    $fpga_dir/build
set part     xc7k325tffg676-2

puts "=== Data Diode: proje olusturuluyor ($part) ==="
create_project data_diode $build -part $part -force
set_property target_language Verilog [current_project]

# ---------------- Kaynaklar ----------------
add_files -norecurse [list \
    $fpga_dir/rtl/fpga_diode.v \
    $root/rtl/diode_top.v \
    $root/rtl/rec_udp_tx.v \
    $root/rtl/feature_path.v \
    $root/rtl/feature_extractor.v \
    $root/rtl/pkt_parser.v \
    $ve/rtl/axis_gmii_rx.v \
    $ve/rtl/axis_gmii_tx.v \
    $ve/rtl/lfsr.v \
    $ve/lib/axis/rtl/axis_fifo.v \
    $ve/lib/axis/rtl/axis_arb_mux.v \
    $ve/lib/axis/rtl/arbiter.v \
    $ve/lib/axis/rtl/priority_encoder.v \
    $ve/lib/axis/rtl/sync_reset.v \
]
set_property top fpga_diode [current_fileset]

# ---------------- Kisitlar ----------------
add_files -fileset constrs_1 -norecurse $fpga_dir/constr/mk701_diode.xdc
# verilog-ethernet'in reset senkronlayici kisiti (Tcl, yonetilmeyen kisit)
add_files -fileset constrs_1 -norecurse $ve/lib/axis/syn/vivado/sync_reset.tcl
catch {set_property USED_IN {implementation} [get_files sync_reset.tcl]}
catch {set_property PROCESSING_ORDER LATE [get_files sync_reset.tcl]}

# ---------------- PCS/PMA cekirdekleri (1000BASE-X, GTX) ----------------
# 0: paylasilan saat mantigini icerir (referans saat, userclk/userclk2, QPLL)
# 1: 0'in saatlerini kullanir
foreach {name support} {
    gig_ethernet_pcs_pma_0 Include_Shared_Logic_in_Core
    gig_ethernet_pcs_pma_1 Include_Shared_Logic_in_Example_Design
} {
    create_ip -name gig_ethernet_pcs_pma -vendor xilinx.com -library ip -module_name $name
    set_property -dict [list \
        CONFIG.Standard             {1000BASEX} \
        CONFIG.Physical_Interface   {Transceiver} \
        CONFIG.Management_Interface {false} \
        CONFIG.Auto_Negotiation     {true} \
        CONFIG.SupportLevel         $support \
        CONFIG.RefClkRate           {125} \
        CONFIG.DrpClkRate           {50.0} \
    ] [get_ips $name]
}
generate_target all [get_ips]
foreach ip [get_ips] { create_ip_run $ip }

# ---------------- Sentez ----------------
puts "=== Sentez ==="
launch_runs synth_1 -jobs 8
wait_on_run synth_1
if {[get_property PROGRESS [get_runs synth_1]] != "100%"} {
    error "Sentez basarisiz: fpga/build/data_diode.runs/synth_1/runme.log dosyasina bak"
}

# ---------------- Yerlestirme + bitstream ----------------
puts "=== Yerlestirme, yonlendirme, bitstream ==="
launch_runs impl_1 -to_step write_bitstream -jobs 8
wait_on_run impl_1
if {[get_property PROGRESS [get_runs impl_1]] != "100%"} {
    error "Yerlestirme/bitstream basarisiz: fpga/build/data_diode.runs/impl_1/runme.log dosyasina bak"
}

# ---------------- Raporlar ----------------
open_run impl_1
file mkdir $build/reports
report_utilization    -file $build/reports/utilization.txt
report_utilization    -hierarchical -file $build/reports/utilization_hier.txt
report_timing_summary -file $build/reports/timing_summary.txt
set wns [get_property SLACK [get_timing_paths -max_paths 1 -nworst 1 -setup]]

puts ""
puts "=== TAMAM ==="
puts "Bitstream : $build/data_diode.runs/impl_1/fpga_diode.bit"
puts "Raporlar  : $build/reports/"
puts "En kotu zamanlama payi (WNS): $wns ns  (0 veya pozitif olmali)"
