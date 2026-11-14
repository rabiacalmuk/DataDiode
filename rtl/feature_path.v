`timescale 1ns/1ps
// feature_path.v
// Analiz yolu: MAC'ten gelen cerceve akisi -> pkt_parser -> feature_extractor -> 32B kayitlar.
// pkt_parser tready=1 oldugu icin ana (iletim) yoluna paralel "dinleyici" olarak baglanabilir.

module feature_path #(
    parameter CLK_PER_US = 125,
    parameter WINDOW_US  = 10000
) (
    input  wire        clk,
    input  wire        rst,

    input  wire [7:0]  s_axis_tdata,
    input  wire        s_axis_tvalid,
    output wire        s_axis_tready,
    input  wire        s_axis_tlast,
    input  wire        s_axis_tuser,

    output wire [7:0]  m_axis_tdata,
    output wire        m_axis_tvalid,
    input  wire        m_axis_tready,
    output wire        m_axis_tlast,

    output wire [31:0] drop_count
);

    wire        feat_valid, frame_err;
    wire [47:0] dst_mac, src_mac;
    wire [15:0] ethertype, ip_total_len, src_port, dst_port, frame_len;
    wire [7:0]  ip_proto, tcp_flags;
    wire [31:0] src_ip, dst_ip;

    pkt_parser u_parser (
        .clk(clk), .rst(rst),
        .s_axis_tdata(s_axis_tdata), .s_axis_tvalid(s_axis_tvalid),
        .s_axis_tready(s_axis_tready), .s_axis_tlast(s_axis_tlast),
        .s_axis_tuser(s_axis_tuser),
        .feat_valid(feat_valid), .dst_mac(dst_mac), .src_mac(src_mac),
        .ethertype(ethertype), .ip_proto(ip_proto), .src_ip(src_ip), .dst_ip(dst_ip),
        .ip_total_len(ip_total_len), .src_port(src_port), .dst_port(dst_port),
        .tcp_flags(tcp_flags), .frame_len(frame_len), .frame_err(frame_err)
    );

    feature_extractor #(.CLK_PER_US(CLK_PER_US), .WINDOW_US(WINDOW_US)) u_feat (
        .clk(clk), .rst(rst),
        .feat_valid(feat_valid), .ethertype(ethertype), .ip_proto(ip_proto),
        .src_ip(src_ip), .dst_ip(dst_ip), .src_port(src_port), .dst_port(dst_port),
        .tcp_flags(tcp_flags), .frame_len(frame_len), .frame_err(frame_err),
        .m_axis_tdata(m_axis_tdata), .m_axis_tvalid(m_axis_tvalid),
        .m_axis_tready(m_axis_tready), .m_axis_tlast(m_axis_tlast),
        .drop_count(drop_count)
    );

endmodule
