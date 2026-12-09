# diode_top cocotb testi
#   make            -> tum testler
#   make WAVES=1    -> dalga formu da yaz (sim_build/diode_top.fst, GTKWave ile ac)

TOPLEVEL_LANG = verilog
SIM          ?= icarus

RTL_DIR ?= ../../rtl
VE_DIR  ?= ../../ext/verilog-ethernet

# rtl/ altindaki tum modullerimiz (diode_top, rec_udp_tx, feature_path, feature_extractor, pkt_parser)
VERILOG_SOURCES += $(wildcard $(RTL_DIR)/*.v)
# verilog-ethernet'ten kullanilanlar
VERILOG_SOURCES += $(VE_DIR)/rtl/axis_gmii_rx.v
VERILOG_SOURCES += $(VE_DIR)/rtl/axis_gmii_tx.v
VERILOG_SOURCES += $(VE_DIR)/rtl/lfsr.v
VERILOG_SOURCES += $(VE_DIR)/lib/axis/rtl/axis_fifo.v
VERILOG_SOURCES += $(VE_DIR)/lib/axis/rtl/axis_arb_mux.v
VERILOG_SOURCES += $(VE_DIR)/lib/axis/rtl/arbiter.v
VERILOG_SOURCES += $(VE_DIR)/lib/axis/rtl/priority_encoder.v

COCOTB_TOPLEVEL     = diode_top
COCOTB_TEST_MODULES = test_diode_top

# Kayit paketi zaman asimi testte kisa: 1 ms yerine 20 us (simulasyon suresi icin)
COMPILE_ARGS += -Pdiode_top.REC_TIMEOUT_US=20

include $(shell cocotb-config --makefiles)/Makefile.sim

clean::
	rm -rf sim_build results.xml __pycache__
