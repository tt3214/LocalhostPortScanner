# Changelog

## 1.0.0 - 2026-12-21
- First release: probe ports on this PC (localhost, 127.0.0.1, ::1, optionally this PC's own network addresses) and see which program answers.
- Presets for common developer ports, 1-1024 and 1-65535, or your own list and ranges.
- Shows the owning program, a service guess, and for open ports the HTTP status, page title and Server header, or the first bytes a non-web program sends.
- Watch mode rescans every 5 seconds and marks ports that opened or closed.
- Open in browser, copy URL or row, end process (with protected list), export CSV.
- Refuses every other host.
