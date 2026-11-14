`timescale 1ns/1ps
// feature_extractor.v
// pkt_parser'in tek cevrimlik feat_valid cikisini alir; zaman damgasi, sira no ve
// pencere sayaclarini ekleyip 32 baytlik bir "ozellik kaydi"ni 8-bit AXI-Stream
// olarak disari verir (bayt 0 ilk, tlast bayt 31'de).
//
// Kayit formati (big-endian) -> sw/diode/record.py ile BIREBIR ayni olmali:
//   [0]      magic = 0xD1
//   [1]      status: b0 ipv4, b1 tcp, b2 udp, b3 frame_err, b4 runt(<60B), b5 oncesinde kayit dustu
//   [2:3]    seq      (her cerceve icin +1, dusen kayitlar dahil -> bosluk = kayip)
//   [4:7]    ts_us    (reset'ten beri mikrosaniye)
//   [8:11]   src_ip   [12:15] dst_ip
//   [16:17]  src_port [18:19] dst_port
//   [20]     ip_proto [21] tcp_flags
//   [22:23]  frame_len [24:25] ethertype
//   [26:27]  win_pkts  (bu penceredeki cerceve sayisi, bu dahil, 0xFFFF'te doyar)
//   [28:31]  win_bytes (bu penceredeki toplam bayt, bu dahil)
// Pencere: sabit (tumbling) WINDOW_US mikrosaniye; pencere no = ts_us / WINDOW_US.

module feature_extractor #(
    parameter CLK_PER_US = 125,     // 1G GMII saati 125 MHz
    parameter WINDOW_US  = 10000    // 10 ms
) (
    input  wire        clk,
    input  wire        rst,

    // pkt_parser'dan
    input  wire        feat_valid,
    input  wire [15:0] ethertype,
    input  wire [7:0]  ip_proto,
    input  wire [31:0] src_ip,
    input  wire [31:0] dst_ip,
    input  wire [15:0] src_port,
    input  wire [15:0] dst_port,
    input  wire [7:0]  tcp_flags,
    input  wire [15:0] frame_len,
    input  wire        frame_err,

    // kayit cikisi
    output wire [7:0]  m_axis_tdata,
    output wire        m_axis_tvalid,
    input  wire        m_axis_tready,
    output wire        m_axis_tlast,

    output reg  [31:0] drop_count
);

    // ---------------- mikrosaniye zamanlayici + pencere ----------------
    reg [15:0] div;
    reg [31:0] ts_us;
    reg [31:0] win_us;              // her zaman ts_us % WINDOW_US
    wire us_tick = (div == CLK_PER_US - 1);
    wire wrap    = us_tick && (win_us == WINDOW_US - 1);

    always @(posedge clk) begin
        if (rst) begin
            div <= 0; ts_us <= 0; win_us <= 0;
        end else if (us_tick) begin
            div    <= 0;
            ts_us  <= ts_us + 1;
            win_us <= wrap ? 32'd0 : win_us + 1;
        end else begin
            div <= div + 1;
        end
    end

    // ---------------- pencere sayaclari ----------------
    reg  [15:0] win_pkts;
    reg  [31:0] win_bytes;
    wire [15:0] rec_pkts  = (win_pkts == 16'hFFFF) ? 16'hFFFF : win_pkts + 16'd1;
    wire [31:0] rec_bytes = win_bytes + {16'd0, frame_len};

    always @(posedge clk) begin
        if (rst || wrap) begin
            // ayni cevrimde gelen cerceve eski pencereye sayildi (ts_us da eski deger)
            win_pkts <= 0; win_bytes <= 0;
        end else if (feat_valid) begin
            win_pkts <= rec_pkts; win_bytes <= rec_bytes;
        end
    end

    // ---------------- kayit olusturma ----------------
    wire is_ipv4 = (ethertype == 16'h0800);
    wire is_tcp  = is_ipv4 && (ip_proto == 8'd6);
    wire is_udp  = is_ipv4 && (ip_proto == 8'd17);
    wire runt    = (frame_len < 16'd60);

    reg  [15:0] seq;
    reg         drop_flag;
    wire [7:0]  status = {2'b00, drop_flag, runt, frame_err, is_udp, is_tcp, is_ipv4};

    wire [255:0] new_rec = {8'hD1, status, seq, ts_us,
                            src_ip, dst_ip, src_port, dst_port,
                            ip_proto, tcp_flags, frame_len, ethertype,
                            rec_pkts, rec_bytes};

    // ---------------- seri cikis (32 bayt) ----------------
    reg [255:0] rec;
    reg         busy;
    reg [4:0]   idx;

    wire xfer      = busy && m_axis_tready;
    wire last_xfer = xfer && (idx == 5'd31);
    wire can_load  = !busy || last_xfer;

    assign m_axis_tdata  = rec[255:248];
    assign m_axis_tvalid = busy;
    assign m_axis_tlast  = (idx == 5'd31);

    always @(posedge clk) begin
        if (rst) begin
            busy <= 0; idx <= 0; seq <= 0; drop_flag <= 0; drop_count <= 0;
        end else begin
            if (xfer) begin
                rec <= {rec[247:0], 8'h00};
                idx <= idx + 5'd1;
                if (idx == 5'd31) busy <= 0;
            end
            if (feat_valid) begin
                seq <= seq + 16'd1;
                if (can_load) begin          // sonraki atama oncekini ezer -> yukleme kazanir
                    rec <= new_rec; idx <= 0; busy <= 1; drop_flag <= 0;
                end else begin               // cikis mesgul: kaydi dusur, say
                    drop_count <= drop_count + 1;
                    drop_flag  <= 1;
                end
            end
        end
    end

endmodule
