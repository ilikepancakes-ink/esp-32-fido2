# Dedicated hardware design

Status: design package, not fab ready. Read the readiness section at
the bottom before ordering anything.

This folder holds a dedicated PCB and case design for the ESP32-S3
FIDO2 key. USB-A plug on one end. USB-C socket on the other end. Status
LED on top. Fingerprint sensor slots into the top. Solid black case.
No logo. No text on the case.

Fingerprint support is hardware only. The firmware does not use the
sensor yet. Do not change the main code for it until that work is
planned on its own.

## Files

- `kicad/esp32-fido2.kicad_pro` project file
- `kicad/esp32-fido2.kicad_sch` schematic, generated as text
- `kicad/esp32-fido2.kicad_pcb` board outline and component placement,
  generated as text, not routed
- `bom.csv` parts list with real part numbers
- `case/case.scad` parametric OpenSCAD source for the case
- `case/case-top.stl` top shell, print in solid black
- `case/case-bottom.stl` bottom shell, print in solid black
- `preview/pcb-top.png` placement diagram, top view
- `preview/case-preview.png` case preview render

## Size

- PCB: 64 x 24 mm, 1.6 mm thick, 4 layers recommended
- Case: 68 x 28 x 11 mm
- USB-A plug sticks out 12 mm past the case on the left end
- USB-C socket sits flush in the right end of the case
- Fingerprint window on top: 30 x 18 mm sensor, 28 x 16 mm opening
- LED hole on top: 3 mm diameter, over the LED on the PCB
- Total length with USB-A plug: about 80 mm

## Main chip choice

Use the module, not the bare chip: ESP32-S3-WROOM-1-N16R8.

- 18.0 x 25.5 x 3.1 mm module, 16 MB flash, 8 MB PSRAM
- Same flash and PSRAM size as the current dev board, so the existing
  partition table and firmware carry over unchanged
- PSRAM stays unused, same as now. The firmware does not enable it.
- Bare chip would need a crystal, flash chip, RF matching, and antenna
  design. None of that helps a security key. It only adds ways to get
  the board wrong.
- The radios stay compiled out of the firmware. The module antenna is
  still there. Keep copper and the fingerprint sensor away from the
  antenna end of the module. The placement puts the antenna toward the
  USB-C end, past the edge of the ground pour, per Espressif guidance.
- GPIO35, GPIO36, and GPIO37 connect to the in-package PSRAM on this
  variant. Do not use them for anything.

## Two USB connectors, one USB device

Both connectors reach the same native USB pins on the ESP32-S3
(GPIO19 D-, GPIO20 D+). Only one host can use the key at a time. The
design handles that with a mux and power OR-ing. It does not tie the
two D+/D- pairs together.

Data path:

- U2 is a TI TS3USB221RSER, a USB 2.0 high-speed 2:1 mux.
- Common side goes to GPIO19 and GPIO20.
- Port 1 goes to the USB-A plug. Port 2 goes to the USB-C socket.
- Each connector gets its own USBLC6-2SC6 ESD part on D+/D- and VBUS,
  placed at the connector.
- Route both pairs as 90 ohm differential, short, matched, no stubs.
  The key runs full speed in practice, but route it properly anyway.

Port select logic, no firmware involved:

- VBUS from each connector feeds a divider into a small logic block
  powered from the 3.3 V rail.
- If USB-A VBUS is present, the mux selects USB-A. USB-A wins ties.
- If only USB-C VBUS is present, the mux selects USB-C.
- If both are plugged in, the second host sees no device. That is the
  correct outcome. Two hosts cannot share one USB device.
- The select signal must settle before the ESP32-S3 enumerates. The
  logic is combinational from VBUS, so it settles in microseconds,
  long before firmware starts the USB stack.

Power path:

- VBUS_A and VBUS_C each feed a Schottky diode (SS34 or similar) into
  a common 5 V rail. The diodes stop one host from back-feeding the
  other host through the key.
- A 500 mA polyfuse sits in each VBUS leg before the diode.
- U3 is an AP2112K-3.3 LDO, 600 mA, making 3.3 V from the common
  5 V rail. Bulk and decoupling caps per the datasheet, plus 100 nF
  at every IC power pin.
- The key draws well under 500 mA. It never asks the host for more
  than the default USB power budget.

USB-C specifics:

- Socket is USB 2.0 only. No SuperSpeed pins, no PD.
- CC1 and CC2 each get a 5.1 kohm resistor to ground. That marks the
  key as a power sink, so hosts and chargers supply 5 V.
- D+ pins A6 and B6 join. D- pins A7 and B7 join. That is the
  standard USB 2.0 USB-C device wiring and works in both plug
  orientations.
- SBU pins stay unconnected. Shield goes to ground through a 1 Mohm
  resistor in parallel with 4.7 nF, or straight to ground if you
  prefer. The BOM lists both parts; fit one option.

USB-A specifics:

- Plug is a board-mount USB-A male connector on the left edge. The
  PCB tongue style plug is an option, but a real metal-shell plug
  survives pockets and keyrings better. The BOM picks a metal shell
  part.
- The plug shell connects to ground.

## Buttons, LED, test points

- SW1 is the user presence button on GPIO0, same as BOOT on the dev
  board. Side-mount tactile switch on the long edge, reachable
  through a slot in the case side. Firmware still requires a fresh
  press edge. Hold-to-approve does not work, on purpose.
- SW2 is reset on EN, recessed, for recovery. Also used with SW1 to
  enter download mode for flashing: hold SW1, tap SW2, release SW1.
- D1 is the status LED, green 0603, on GPIO21 through 1 kohm. It sits
  under the 3 mm hole in the top shell. Firmware does not drive it
  yet. The pin is reserved and the resistor is fitted, so a later
  firmware change can use it without a board spin.
- Test pads on the bottom: 3V3, GND, EN, GPIO0, UART0 TX, UART0 RX.
  Enough to flash and debug with pogo pins if USB is dead.

## Fingerprint sensor slot

Sensor pick: FPC1020A capacitive module, the common 30 x 18 x 3 mm
UART module. It stores templates on the module and does matching on
the module. Capacity is about 150 prints. Interface is TTL UART at
3.3 V, default 19200 or 57600 baud depending on the seller firmware.

Mechanical:

- The sensor drops into a recess in the top shell. The case opening
  is 28 x 16 mm so the case lip holds the sensor edges. The sensing
  surface sits flush with the top of the case.
- On the PCB there is a keep-out under the sensor. No tall parts
  under it. The module back rests on a foam pad or the PCB silkscreen
  area, not on components.
- A 6-pin JST SH connector (J3) at the sensor edge carries the cable:
  GND, UART RX, UART TX, 3V3 gated, touch detect, touch power.
  Verify the cable pinout against the exact module you buy. Sellers
  ship these modules with different cable orders. The test pads next
  to J3 let you rewire with bodge wires if your module differs.

Electrical:

- UART goes to GPIO17 (TX) and GPIO18 (RX) on the ESP32-S3. Reserved
  in this design. Firmware does not touch them yet.
- Touch detect output goes to GPIO16. Reserved.
- Sensor power is gated. Q1 is a P-channel MOSFET (AO3401A) between
  3.3 V and the sensor supply pin, gate driven by GPIO15 with a
  100 kohm pull-up so the sensor is off by default and off during
  boot. Firmware can cut sensor power completely. A powered-off
  sensor cannot be talked to, spoofed over UART, or used as a side
  channel.
- Series 100 ohm resistors on UART lines. Cheap insurance against a
  miswired module.

Security notes for when firmware support lands:

- The sensor is a convenience user verification method. It must not
  weaken the PIN model. PIN stays required for enrollment, credential
  management, and config changes. Fingerprint can unlock use of
  existing credentials only if that is an explicit, documented choice.
- Templates live on the sensor module, not on the ESP32-S3. That
  means the module is part of the trust boundary. A swapped module
  could lie about matches over UART. Power gating helps, but it does
  not authenticate the module. Treat fingerprint match as weaker than
  PIN plus touch, because it is.
- Match results over plain UART are unauthenticated. Anyone with
  board-level access can fake a match response. Physical possession
  plus board access is already a strong position against this key
  until eFuse lockdown, but do not pretend otherwise in docs.
- Enrollment of fingerprints must require PIN and touch, same as any
  other credential operation.

## Case

- Two shells, top and bottom, snap fit with four corner posts and
  matching sockets. No screws needed. Pry apart with a spudger.
- Solid black. No logo. No text. No markings of any kind.
- Top shell has exactly two openings: the fingerprint slot and the
  3 mm LED hole. The side has the button slot and the two connector
  openings at the ends.
- Print in PETG or ABS for pocket use. PLA softens in a hot car.
  0.2 mm layers, 3 walls, 20 percent infill is plenty.
- `case/case.scad` is parametric. Board size, wall thickness, sensor
  size, and LED position are variables at the top. Change them there
  and re-export if the PCB changes.
- The STL files match the PCB dimensions in this design. If the PCB
  outline moves, regenerate the case before printing.

## Readiness, stated plainly

This is not a fab-ready board. Nobody should order PCBs from these
files as they stand.

What is done:

- Architecture and part selection, with real part numbers in the BOM
- Schematic-level design captured in a KiCad schematic file
- Board outline, connector positions, and component placement in a
  KiCad PCB file
- Case model with matching dimensions, STL exports, preview renders

What is not done:

- The PCB is not routed. No copper tracks, no ground pours, no via
  stitching in the generated file.
- No design rule check has run. KiCad is not installed in the
  environment where these files were generated, so nothing here has
  passed ERC or DRC.
- Footprints are placed by coordinates from datasheets. They have not
  been checked against the KiCad library footprints pin by pin.
- The USB mux select logic is described and placed, but the exact
  logic gates need a final check against the TS3USB221 truth table
  and VBUS divider thresholds on the bench.

Next steps to finish, in order:

1. Install KiCad 8 or newer. Open the project. Run ERC on the
   schematic. Fix every error, then read every warning.
2. Assign and verify footprints against datasheets, especially the
   WROOM-1 module, USB-A plug, USB-C socket, and JST SH connector.
3. Route the board: USB pairs first at 90 ohm differential, then
   power, then the rest. Four layers: signal, ground, power, signal.
4. Run DRC until clean. Check antenna keep-out and sensor keep-out.
5. Order a small run, hand assemble one, and bench test: enumeration
   on USB-A, enumeration on USB-C both orientations, both plugged in,
   LED, button, flashing through download mode, sensor power gate.
6. Only then call it a board.

## Sources

- ESP32-S3-WROOM-1-N16R8: 18.0 x 25.5 x 3.1 mm, 16 MB flash, 8 MB
  PSRAM. Espressif module datasheet.
- FPC1020A module: 30 x 18 mm, UART, on-module templates, about 150
  prints. Seller and M5Stack Unit Finger documentation for the same
  sensor family.
- TS3USB221: USB 2.0 high-speed 2:1 mux, 2.3 to 3.6 V supply.
  TI datasheet SCDS220.
