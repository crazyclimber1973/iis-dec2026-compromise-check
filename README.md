# IIS December 2026 compromise check

A read-only PowerShell triage script for Windows IIS servers (including Exchange and SharePoint). It looks for signs of exploitation through two actively exploited flaws from December 2026, and checks that both fixes are installed:

| CVE | What it is | Fix |
|---|---|---|
| **CVE-2026-142748** ("NemesIIS") | Unauthenticated code injection in .NET Framework / ASP.NET on IIS | December 8, 2026 .NET Framework cumulative update |
| **CVE-2026-105519** | IIS path-equivalence flaw that bypasses ASP.NET Forms authentication rules | December 10, 2026 out-of-band Windows update (e.g. KB5143584 for Server 2022) |

The two fixes are separate. Servers need both, plus a restart.

## What it checks

0. **Patch status:** the out-of-band IIS update by OS build, the .NET Framework update (KB numbers built in for Server 2022), and any pending restart.
1. **NemesIIS exploit requests in the IIS logs.** The status code tells you whether the attack worked: 200 = code ran, 500 = reached but failed, 404/400/30x = nothing ran.
2. **CVE-2026-105519 leads:** unauthenticated 200 responses on path tricks (`::$data`, `%5c`, `~1` short names, `//`, trailing dots). No public IOCs exist for this flaw yet, so these are leads, not proof.
3. **Web shells:** new or changed `.aspx/.ashx/.asmx/.asp/.config` files in every IIS web root, the `w<8 hex>.aspx` name pattern, and command-execution code in recently changed files.
4. **Attacker staging in temp folders:** `gp.exe` (GodPotato), `s.b64`, NemesIIS output marker files, and new executables or scripts.
5. **Microsoft Defender detections** since the look-back date.
6. **Shell or recon processes started by `w3wp.exe`.** Needs Security event 4688 with command-line auditing, or Sysmon.
7. **Persistence:** new scheduled tasks, new services, and members of local Administrators.

Web roots and log folders are found automatically from `applicationHost.config`, so it works whatever the site layout or log path. IIS log fields are read from each file's `#Fields` header.

## Usage

From an **elevated** PowerShell window on the server:

```powershell
powershell -ExecutionPolicy Bypass -File .\Check-IISCompromise.ps1
```

Options:

```powershell
.\Check-IISCompromise.ps1 -Since 2026-12-01            # change the look-back window (default 2026-11-25)
.\Check-IISCompromise.ps1 -OutputPath D:\IR            # report folder (default C:\Temp)
.\Check-IISCompromise.ps1 -LogPath E:\IISLogs -WebRoot E:\Sites   # extra folders to scan
```

Several servers at once:

```powershell
Invoke-Command -ComputerName WEB01,WEB02,MAIL01 -FilePath .\Check-IISCompromise.ps1
```

The report is printed and saved as `IIS-Compromise-Check-<COMPUTER>-<timestamp>.txt`.

**Exit codes:** `0` no red flags, `1` red flags found, `2` not run as administrator. Useful for RMM tools.

## Reading the results

- The **SUMMARY** at the end lists every red flag.
- Sections 2–4 also list items that are not flagged. Windows, Exchange and app updates touch web files and temp folders too, so compare dates with your own patch and deployment history.
- **If something is flagged,** treat the server as possibly compromised. Preserve the IIS logs, web folders, event logs and the report *before* rebooting or deleting anything. Then isolate the server, rotate ASP.NET machine keys and app secrets, and consider rebuilding from a known-good image.

## Limits

- A clean result is not proof the server is safe. Some NemesIIS payloads write nothing to disk and pass commands in request headers, which IIS does not log.
- Section 6 only works if process auditing or Sysmon was already on.
- IIS logs record URLs after decoding, so some encoded tricks only show up in reverse proxy or WAF logs.
- KB numbers are current as of December 10, 2026. Later cumulative updates replace them, so a missing KB on a fully updated server is expected. The OS build check (Server 2022) handles this.

## References

- Microsoft MSRC: Customer guidance for the out-of-band IIS security update CVE-2026-105519
- Microsoft: December 10, 2026 — KB5143584 (OS Build 20348.6019) Out-of-band
- Microsoft: December 2026 cumulative update for .NET Framework (KB5139776 for Server 2022)
- Field Effect, Recon InfoSec, Qualys and ThreatDefence write-ups on NemesIIS and CVE-2026-105519 hunting

## License

MIT. No warranty. Use at your own risk.
