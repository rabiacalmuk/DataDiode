SIM ?= icarus
TOPLEVEL_LANG = verilog

VERILOG_SOURCES = $(abspath ../../rtl/pkt_parser.v)
COCOTB_TOPLEVEL = pkt_parser
COCOTB_TEST_MODULES = test_pkt_parser

WAVES ?= 1

include $(shell cocotb-config --makefiles)/Makefile.sim
