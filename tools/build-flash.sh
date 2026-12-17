#!/bin/bash
# build + flash without physical intervention, run on bleh (dev host since 2026-12-17; formerly MacBook).
# Dev CTAPHID vendor command 0x40 reboots into ROM download
# (CONFIG_FIDO_DEV_VENDOR_REBOOT builds only; fallback: CDC 'B' on
# old composite builds). esptool --after watchdog-reset boots the app
# even if GPIO0 is sampled low (plain hard-reset re-enters download).
# NOTE hidraw writes must be 65 bytes: leading 0x00 report-ID byte,
# else reports with CID starting 0x00 arrive truncated at 63 bytes.
set -e
cd ~/esp32-fido-key && . ~/esp/esp-idf/export.sh >/dev/null 2>&1
idf.py build 2>&1 | grep -E "error:|binary size|Project build complete"
if lsusb | grep -q "303a:4001"; then
~/.local/share/esp32-tools/venv/bin/python - <<'PY'
import os, glob, struct, time
# find FIDO hidraw by uevent
target=None
for ue in glob.glob("/sys/class/hidraw/hidraw*/device/uevent"):
    if "303A:00004001" in open(ue).read().upper():
        target="/dev/"+ue.split("/")[-3]; break
print("hidraw target:",target)
if target:
    fd=os.open(target, os.O_RDWR)
    pkt=struct.pack(">IBH",0xFFFFFFFF,0xC0,0)  # vendor reboot 0x40|0x80
    os.write(fd, b"\x00"+pkt.ljust(64,b"\x00")); time.sleep(0.5); os.close(fd)
    print("sent vendor reboot")
PY
fi
for i in $(seq 1 20); do
  if lsusb | grep -qE "303a:(1001|0009)"; then break; fi
  sleep 1
done
lsusb | grep 303a
sleep 1
PORT=$(ls /dev/ttyACM* | head -1)
echo "flashing via $PORT"
cd build && esptool --chip esp32s3 -p "$PORT" --after watchdog-reset write-flash @flash_args 2>&1 | tail -4
sleep 3
lsusb | grep 303a; ls -l /dev/hidraw* 2>&1 | tail -3
