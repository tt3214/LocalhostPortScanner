# Localhost Port Scanner: testing record

Only results that were actually observed are recorded here.

## Environment
| | |
|---|---|
| OS | Windows 11 Home 26H2 (build 26300) |
| Date | 2026-12-22 |
| Rights | Standard (not elevated) process |

## Automated tests
`cd tests; dotnet run -c Release -- --live`: 28 passed, 0 failed (18 unit, 10 live).
- Unit tests: port lists and ranges (and rejection of 0, 65536, backwards ranges, letters, signs, other-script digits), presets (sizes, the required dev ports),
  the host allow-list (accepts localhost, 127.0.0.1, ::1; refuses 8.8.8.8, example.com, 192.168.x not owned, 127.0.0.2, `127.1`, `2130706433`, IPv4-mapped, link-local, look-alike names;
  own LAN address only with the opt-in; the scan engine itself also throws for a foreign target),
  title extraction (entities, whitespace, control characters, length cap), HTTP response parsing (status, Server, a title only taken from the body),
  banner sanitising (non-printable bytes, binary data, 256-byte cap), CSV quoting and formula guard, the concurrency limiter (peak never above the limit, cancel, empty input),
  TCP table parsing (listening rows only, port byte order, false row count), owner matching (exact, any-address, dual-stack), protected programs, sample data.
- Live tests, using only the test's own listeners on 127.0.0.1 and ::1:
  - Open ports found, a closed port and an IPv4-only listener on ::1 not found.
  - Owner program is this test process (PID, name, path). Observed.
  - A silent port, a port that speaks first (banner read) and an HTTP port (status, Server header, decoded title) are identified. The HTTP port received exactly one request, `GET / HTTP/1.0`. Observed.
  - A listener on ::1 is found with its title. Observed.
  - An `HttpListener` page is detected with its title. Its owner is reported as PID 4 (System), because the Windows HTTP driver owns the socket. Observed.
  - A repeat scan with earlier results sent no new request.
  - A real 801-port range scan stayed within a limit of 40 at once; a stopped listener was no longer open.
  - Cancelling a full 1-65535 scan stopped it in about 170 ms.

## Manual checks
- [x] Release exe: window stays responsive (47 polls over 6 s, 0 "not responding"), CPU about 31 ms over 5 s after the first scan of the common ports, 0 ms idle with sample data (2026-12-22).
- [x] Sample data renders in light and dark mode without clipping (2026-12-22).
- [x] Microsoft Defender found no threats in the release exe.

## Not yet tested
- [ ] The buttons in the real window (Scan, Cancel, Watch, Open in browser, Copy, Export CSV, End process and its confirmation): only the logic behind them is covered by tests, and no input was automated.
- [ ] Watch mode over several cycles in the real window (the opened/closed comparison is in the window code and was not unit tested).
- [ ] A full 1-65535 scan to the end in the real window (cancel was tested; the full duration was not timed).
- [ ] Scanning this PC's own network addresses (the opt-in) on a real network.
- [ ] HTTPS-only servers (shown without a title by design), MySQL/SMTP greetings, Docker, databases: only simulated listeners were used.
- [ ] The administrator flow for ending another user's program.
- [ ] Windows 10. High DPI (150 % and above).
