// ESP32-S3 FIDO2 key case. Solid black. No logo. No text.
// Print top and bottom shells in black PETG or ABS.
pcb_l=64; pcb_w=24; pcb_t=1.6;
case_l=68; case_w=28; case_h=11; wall=1.6;
sensor_l=30; sensor_w=18; sensor_open_l=28; sensor_open_w=16;
led_d=3; led_x=18; led_y=0; // LED offset from case center, matches PCB D1
usba_open_w=13; usba_open_h=6;
usbc_open_w=10; usbc_open_h=4;
module shell_top(){
  difference(){
    cube([case_l,case_w,case_h/2],center=true);
    translate([0,0,-wall/2]) cube([case_l-2*wall,case_w-2*wall,case_h/2],center=true);
    // fingerprint slot
    cube([sensor_open_l,sensor_open_w,case_h],center=true);
    // LED hole
    translate([led_x,led_y,0]) cylinder(h=case_h,d=led_d,center=true,$fn=48);
    // USB-A opening left end
    translate([-case_l/2,0,-1]) cube([wall*3,usba_open_w,usba_open_h],center=true);
    // USB-C opening right end
    translate([case_l/2,0,-1]) cube([wall*3,usbc_open_w,usbc_open_h],center=true);
    // button slot side
    translate([0,case_w/2,-1]) cube([8,wall*3,4],center=true);
  }
}
module shell_bottom(){
  difference(){
    cube([case_l,case_w,case_h/2],center=true);
    translate([0,0,wall/2]) cube([case_l-2*wall,case_w-2*wall,case_h/2],center=true);
    translate([-case_l/2,0,1]) cube([wall*3,usba_open_w,usba_open_h],center=true);
    translate([case_l/2,0,1]) cube([wall*3,usbc_open_w,usbc_open_h],center=true);
  }
  // PCB support posts
  for(x=[-28,28],y=[-9,9]) translate([x,y,case_h/4]) cylinder(h=case_h/2,d=4,center=true,$fn=32);
}
// Render one at a time for export:
// shell_top();
shell_bottom();
