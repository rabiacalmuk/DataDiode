TOPLEVEL_LANG = verilog
SIM ?= icarus
WAVES ?= 1

COCOTB_HDL_TIMEUNIT = 1ns
COCOTB_HDL_TIMEPRECISION = 1ps

RTL = ../../rtl
COCOTB_TOPLEVEL = feature_path
COCOTB_TEST_MODULES = test_feature_path

VERILOG_SOURCES += $(RTL)/pkt_parser.v
VERILOG_SOURCES += $(RTL)/feature_extractor.v
VERILOG_SOURCES += $(RTL)/feature_path.v

# testte kucuk pencere (2 us) -> pencere gecisleri kisa simulasyonda gorulur
COMPILE_ARGS += -P$(COCOTB_TOPLEVEL).WINDOW_US=2

include $(shell cocotb-config --makefiles)/Makefile.sim
