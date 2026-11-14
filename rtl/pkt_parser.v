`timescale 1ns/1ps
// pkt_parser.v
// 8-bit AXI-Stream uzerinden gelen ham Ethernet cercevesini (MAC cikisi, preamble yok)
// okur ve cerceve bittiginde (tlast) tek cevrimlik feat_valid ile ozellikleri verir.
// Varsayim: VLAN etiketi yok. IPv4 IHL (baslik uzunlugu) destekleniyor.

module pkt_parser (
    input  wire        clk,
    input  wire        rst,

    input  wire [7:0]  s_axis_tdata,
    input  wire        s_axis_tvalid,
    output wire        s_axis_tready,
    input  wire        s_axis_tlast,
    input  wire        s_axis_tuser,

    output reg         feat_valid,
    output reg [47:0]  dst_mac,
    output reg [47:0]  src_mac,
    output reg [15:0]  ethertype,
    output reg [7:0]   ip_proto,
    output reg [31:0]  src_ip,
    output reg [31:0]  dst_ip,
    output reg [15:0]  ip_total_len,
    output reg [15:0]  src_port,
    output reg [15:0]  dst_port,
    output reg [7:0]   tcp_flags,
    output reg [15:0]  frame_len,
    output reg         frame_err
);

    assign s_axis_tready = 1'b1;

    wire beat = s_axis_tvalid && s_axis_tready;

    reg [15:0] cnt;
    reg [3:0]  ihl;

    reg [47:0] r_dst_mac, r_src_mac;
    reg [15:0] r_ethertype, r_ip_len, r_sport, r_dport;
    reg [7:0]  r_proto, r_flags;
    reg [31:0] r_src_ip, r_dst_ip;

    wire [15:0] l4 = 16'd14 + {10'd0, ihl, 2'b00};

    wire is_ipv4 = (r_ethertype == 16'h0800);
    wire is_tcp  = is_ipv4 && (r_proto == 8'd6);
    wire is_udp  = is_ipv4 && (r_proto == 8'd17);

    always @(posedge clk) begin
        feat_valid <= 1'b0;

        if (rst) begin
            cnt <= 16'd0;
            ihl <= 4'd5;
        end else if (beat) begin
            if (cnt < 6)        r_dst_mac   <= {r_dst_mac[39:0], s_axis_tdata};
            else if (cnt < 12)  r_src_mac   <= {r_src_mac[39:0], s_axis_tdata};
            else if (cnt < 14)  r_ethertype <= {r_ethertype[7:0], s_axis_tdata};

            if (cnt == 14)                 ihl      <= s_axis_tdata[3:0];
            if (cnt == 16 || cnt == 17)    r_ip_len <= {r_ip_len[7:0], s_axis_tdata};
            if (cnt == 23)                 r_proto  <= s_axis_tdata;
            if (cnt >= 26 && cnt < 30)     r_src_ip <= {r_src_ip[23:0], s_axis_tdata};
            if (cnt >= 30 && cnt < 34)     r_dst_ip <= {r_dst_ip[23:0], s_axis_tdata};

            if (cnt >= 34) begin
                if (cnt == l4     || cnt == l4 + 1) r_sport <= {r_sport[7:0], s_axis_tdata};
                if (cnt == l4 + 2 || cnt == l4 + 3) r_dport <= {r_dport[7:0], s_axis_tdata};
                if (cnt == l4 + 13)                 r_flags <= s_axis_tdata;
            end

            if (s_axis_tlast) begin
                cnt        <= 16'd0;
                feat_valid <= 1'b1;
                frame_len  <= cnt + 16'd1;
                frame_err  <= s_axis_tuser;

                dst_mac    <= r_dst_mac;
                src_mac    <= r_src_mac;
                ethertype  <= r_ethertype;

                ip_proto     <= is_ipv4 ? r_proto  : 8'd0;
                src_ip       <= is_ipv4 ? r_src_ip : 32'd0;
                dst_ip       <= is_ipv4 ? r_dst_ip : 32'd0;
                ip_total_len <= is_ipv4 ? r_ip_len : 16'd0;

                src_port  <= (is_tcp || is_udp) ? r_sport : 16'd0;
                dst_port  <= (is_tcp || is_udp) ? r_dport : 16'd0;
                tcp_flags <= is_tcp ? r_flags : 8'd0;
            end else begin
                cnt <= cnt + 16'd1;
            end
        end
    end

endmodule
