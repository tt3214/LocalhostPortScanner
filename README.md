# Localhost Port Scanner

Find out what is listening on your PC: which ports are open, which program owns each one, and what answers on it.
Part of Windows Utility Hub. One small `.exe`, no installer. Companion to Port Finder (which looks up one port); this tool actively probes many.

## Features
| Action | Notes |
|---|---|
| Target | `localhost` (both 127.0.0.1 and ::1), `127.0.0.1` or `::1`. Optionally this PC's own network addresses. Nothing else: other hosts are refused. |
| Ports | Common dev ports (3000, 5173, 5432, 6379, 8080, 9229, 27017 and more), 1-1024, 1-65535, or a custom list such as `3000, 8000-8100`. |
| Scan | Async TCP connect, 200 at a time, 300 ms timeout, with progress and Cancel. |
| Identify | Program (from the Windows TCP table), a service guess from the port number, and what answers: HTTP status plus page title or Server header, or the banner a non-web program sends. |
| Watch | Rescans every 5 s after the last scan ends; the Change column shows New and Closed. |
| Actions | Open in browser, Copy URL, Copy row, End process (asks first, protected list), Export CSV. |

## What it sends
- A scan is a plain TCP connect, closed again at once.
- For an open port the tool first listens for 250 ms (SSH, SMTP, MySQL and others speak first). If nothing arrives and the address is 127.0.0.1 or ::1, it sends exactly one request: `GET / HTTP/1.0` with `Host: localhost`, and reads at most 8 KB for 0.5 s. For this PC's own network addresses it only listens.
- Nothing else is ever sent. Watch mode does not repeat the request for ports it already identified.
- Anything a program sends back is shown only after control characters are removed; the banner is capped at 256 bytes.
- No internet access. Nothing is stored except a CSV file you choose to export.

## Security
- The host allow-list is enforced twice: when you press Scan, and again inside the scan engine, so no other path can reach another machine. Host names are never looked up. Only the canonical spelling of an address is accepted (`127.1` and `2130706433` are refused).
- CSV cells that start with `=`, `+`, `-` or `@` get a leading apostrophe so spreadsheets do not run them.
- Ending a process re-checks the program name and a protected list (Windows core programs, svchost, this app).

## Build and test
```powershell
cd source; dotnet build -c Release            # bin\Release\net48\LocalhostPortScanner.exe
cd ..\tests; dotnet run -c Release            # unit tests
dotnet run -c Release -- --live               # live tests, using only the test's own listeners on localhost
```

## Screenshots
`WUH_SAMPLE=1` shows made-up results so screenshots never reveal real programs. Without it, the app always scans.

## Download and verify
- Download `LocalhostPortScanner.exe` and `SHA256.txt` from the [latest release](https://github.com/tt3214/LocalhostPortScanner/releases/latest).
- Check the file before running it: `(Get-FileHash .\LocalhostPortScanner.exe -Algorithm SHA256).Hash` must equal the value in `SHA256.txt`.
- Or build it yourself from this source with the .NET SDK: `dotnet build source -c Release`, and run the tests with `dotnet run -c Release --project tests`.
- The exe is not code-signed yet, so Windows SmartScreen may warn on first run.

## Repository layout
- `source/`: the app. `tests/`: dependency-free test runner. `docs/`: testing notes. `assets/`: icon and screenshots.
- `shared/`: the window, theme and button code that every NeatExe tool compiles into its exe (an identical copy is in each tool's repository).

## More free Windows tools
Part of **[NeatExe](https://neatexe.com)**, a collection of free, portable Windows tools. See the [full list of tools](https://github.com/tt3214/windows-utility-hub), each open source with checksummed releases.

Tool page with download and checksum: https://neatexe.com/tools/localhost-port-scanner

## Licence
[MIT](LICENSE).
