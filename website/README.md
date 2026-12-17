# website

Source for https://esp32-fido.ilikepancakes.ink

One static HTML file. No scripts, no tracking, no external assets.
Served from the VPS at /opt/esp32-fido-site/ behind nginx.
To update the live site, copy index.html there and reload nginx only
if the server block changed.
