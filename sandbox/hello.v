module hello;
  reg clk = 0;
  always #5 clk = ~clk;
  initial begin
    $dumpfile("hello.vcd");
    $dumpvars(0, hello);
    #50 $display("Simulasyon calisiyor!");
    $finish;
  end
endmodule
