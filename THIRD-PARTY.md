# Third-party components

- **vis-network** 9.1.9 (MIT) — vendored under `app/static/vendor`
- **xterm.js** 5.5.0 with addon-fit 0.10.0 (MIT) — vendored under `app/static/vendor`
- **qrcode-generator** 1.4.4 (MIT, Kazuhiko Arase; shows the QR code when a second factor is set up) — vendored under `app/static/vendor`, licence text in `licenses/`
- **guacamole-common-js** 1.5.0 (Apache License 2.0, the browser client of Apache Guacamole) — vendored under `app/static/vendor`, licence text in `licenses/`; the optional **guacd** helper is a separate container image from the Apache Guacamole project (Apache License 2.0), not part of Netlens
- **Python deps:** FastAPI, uvicorn, asyncssh, zeroconf
- **nmap** is required and installed in the image
