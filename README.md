# IIS hunt kit for IISBleed and NemesIIS

Last updated: December 10, 2026

## Overview

Run the included PowerShell script on every IIS server, starting with internet-facing ones, to find out whether it was attacked through IISBleed or NemesIIS. Both flaws were fixed on December 8, 2026, and NemesIIS was exploited in the wild within hours of disclosure.

| Name | CVE | Component | Impact |
| --- | --- | --- | --- |
| IISBleed (iis2bleed) | CVE-2026-145705 | HTTP.sys, over HTTP/2 or HTTP/3 | An unauthenticated multi-range request reads past a cached file and can return web.config. With an explicit machineKey, a forged ViewState then runs code as the app pool identity. |
| NemesIIS | CVE-2026-142748 | ASP.NET runtime compilation on .NET Framework 3.5 and 4.6.2 to 4.8.1 | One crafted URL path injects code into the source ASP.NET compiles, giving unauthenticated code execution. A default IIS install with ASP.NET is enough. |

The script is free to use and share. It contains nothing specific to any organization.

## Patch first

Install both December 8, 2026 updates and restart: the Windows cumulative update fixes IISBleed, and the .NET Framework update fixes NemesIIS. Installing only one leaves the server open to the other.

| Windows Server | IISBleed fix (Windows CU) | NemesIIS fix |
| --- | --- | --- |
| 2025 | KB5134635 (hotpatch KB5134633) | KB5137282 (.NET 3.5 and 4.8.1) |
| 2022 | KB5133464 | KB5137284 (.NET 3.5 and 4.8.1) or KB5137287 (.NET 3.5 and 4.8) |
| 2019 | KB5134640 | KB5137289 (.NET 3.5 and 4.8) or KB5137290 (.NET 3.5 and 4.6.2 to 4.7.2) |
| 2016 | Not in the published fix lists; check MSRC for CVE-2026-145705 | KB5137295 (.NET 4.8) or the Windows CU KB5134786 (.NET 3.5 and 4.6.2 to 4.7.2) |

After patching:

- Rotate any explicit `<machineKey>` and connection-string passwords on servers that were exposed. The update does not invalidate keys that already leaked.
- Stop W3SVC on servers that don't need to serve web content.

If you can't patch IISBleed right away, the only workaround that blocks it is turning off HTTP/2 and HTTP/3 in HTTP.sys, then rebooting. Anything that needs HTTP/2, such as gRPC, stops working. Note the current values first.

```
set K=HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters
reg add %K% /v EnableHttp2Tls /t REG_DWORD /d 0 /f
reg add %K% /v EnableHttp2Cleartext /t REG_DWORD /d 0 /f
reg add %K% /v EnableHttp3 /t REG_DWORD /d 0 /f
```

There is no comparable workaround for NemesIIS; a WAF rule only reduces the risk until the .NET update is in.

## Running the script

The script, `Hunt-IISBleed-NemesIIS.ps1`, is read-only: it changes no settings, files, services or IIS config. Its only write is a report folder, `C:\IRHunt\<SERVER>_<time>\`.

**Requirements**

- Windows Server 2016, 2019, 2022 or 2025 with IIS installed
- Windows PowerShell 5.1, run as administrator
- No internet access or extra modules needed

**Run it**

1. Copy the script to the server.
2. Open PowerShell with **Run as administrator** and change to that folder.
3. Run `powershell -ExecutionPolicy Bypass -File .\Hunt-IISBleed-NemesIIS.ps1`.
4. To look back further than the default of November 25, 2026, add `-Since 2026-11-01` (any date).
5. Open `report.html` in the output folder.

If the server may be compromised, copy the IIS logs and `C:\Windows\Temp` off it before running anything. Reading files can update their last-access times.

**What it checks**

| Area | What it looks for |
| --- | --- |
| Patches | The December Windows update (IISBleed) and .NET Framework update (NemesIIS) by KB for the detected Windows version, the System.Web.dll version against the fixed build, a pending restart |
| Exposure | HTTP/2 and HTTP/3 settings, web.config files with an explicit machineKey or an 8.3 short name (`WEB~1.CON`) |
| IIS logs: IISBleed | Short-name 404s followed by 206 Partial Content responses to the same client |
| IIS logs: NemesIIS | WinSxS `aspnet_webadmin` paths, `/.../` traversal, curly-quote and U+2028 breakout characters, injected VB such as `Shared Sub New`, long padding paths, `o_xxxxxx.txt` fetches |
| Crashes | Bugcheck 0x3B, the crash failed IISBleed attempts cause |
| Processes started by IIS | `w3wp.exe` starting `vbc.exe`, `cmd`, `powershell`, `whoami` and other recon tools (Security 4688, Sysmon 1, live processes) |
| Files | Known drop names in `C:\Windows\Temp`, breakout code in Temporary ASP.NET Files, recently changed web files and likely webshells |
| Network and DNS | Connections to known attacker IPs, `w3wp.exe` connecting out to public addresses, suspicious names in the DNS cache |
| Persistence | New services, accounts, group memberships and scheduled tasks; native IIS modules outside the standard folders |

**Output**

- `report.html`: verdict, color-coded findings and evidence tables
- `findings.csv`: every check with its severity
- Supporting CSVs: log hits, processes IIS started, changed web files, hotfixes and others

## Reading the results

The report opens with one of four verdicts; each calls for a different response.

| Verdict | Meaning | What to do |
| --- | --- | --- |
| Compromise indicators found | IIS started shells or recon tools, or attacker files, webshells, processes or connections were found | Isolate the server before rebooting. Preserve the IIS logs and `C:\Windows\Temp`. Rotate machineKeys and every credential on the server. Rebuild from a known-good backup if anything beyond basic discovery happened. |
| Exploit attempts seen | Exploit requests or crashes, with no sign that code ran | Confirm both updates were installed and the server restarted before the attempts. Rotate any explicit machineKey. Block the source IPs and review that evidence by hand. |
| Exposed, not fully patched | No attack activity, but an update is missing or a reboot is pending | Patch and restart now. |
| No indicators found | Nothing matched in the data available | Check the Visibility rows. With process auditing and Sysmon both off, past process activity could not be checked. |

Triage a NemesIIS log hit by two facts: its status code and its timestamp. IIS logs are in UTC.

- **200 on an unpatched server:** assume the injected command ran. Look for `w3wp.exe` starting `vbc.exe` and then a shell at that time, and pull every other request from that IP.
- **404 or 500, or a server already patched and restarted:** a failed attempt. Block the IP and keep watching.

`vbc.exe` started by `w3wp.exe` is normal on servers that host VB.NET pages. Match its times against the log hits before drawing conclusions.

## Indicators for manual or SIEM hunting

Use these to hunt across many servers at once in a SIEM. They are the same indicators the script checks, as published by the researchers and responders listed under Sources.

| Type | Indicator | Applies to |
| --- | --- | --- |
| IIS log | 404 on an 8.3 short name such as `WEB~1.CON`, then 206 responses to the same client | IISBleed |
| HTTP request | Over HTTP/2 or HTTP/3, a Range header with two ranges, the first starting at the end of the file: `Range: bytes=<size>-,<N>-` | IISBleed |
| Proxy log | A multipart 206 whose extra part ends before it starts: `Content-Range: bytes N-(N-2)/size` | IISBleed |
| Event log | Repeated bugcheck 0x3B crashes in http.sys | IISBleed (failed attempts) |
| IIS log | Path starting `/:` + a curly closing quote + `,1)`, then injected VB (`Shared Sub New`, `HttpContext.Current.Response`, `#Const P=1`) | NemesIIS |
| IIS log | Seven or eight `/.../` segments into `/Windows/WinSxS/...aspnet_webadmin.../default.aspx`; cookieless tokens like `/(X(A))/`; padding-only paths of 250 to 298 characters | NemesIIS |
| IIS log | Requests for `o_[a-z0-9]{6}.txt`; payload requests with no User-Agent | NemesIIS |
| Process | `w3wp.exe` starting `vbc.exe` twice per exploit request | NemesIIS |
| Process | `w3wp.exe` starting `cmd.exe`, `powershell.exe`, `whoami`, `hostname`, `ipconfig`, `tasklist`, `netstat`, `net`, `certutil` | Either (post-exploitation) |
| Command line | `cmd.exe /c <command> > C:\Windows\TEMP\o_xxxxxx.txt`; `set /a 12345678-1` math canaries; `NEMESIIS-RCE:` markers | NemesIIS |
| File | `C:\Windows\Temp\o_*.txt`, `KB<digits>.tmp`, `gp.exe` (GodPotato), `svchost.exe` (mining relay), `nm-helper.exe`, `install.ps1` | NemesIIS (post-exploitation) |
| File | New or changed `.aspx`, `.ashx` or `.config` files in the webroot | Either (webshells) |
| Network | `129.226.91.205:8081`, `38.102.85.181`, `45.39.198.18`, `c05.45-39-198-18.sslip.io`, `kaquanhao.oss-cn-hongkong.aliyuncs.com`, MoneroOcean mining pool | NemesIIS (post-exploitation) |

## SIEM hunting queries

Each SIEM below gets three hunts: the IISBleed log sequence, NemesIIS exploit requests, and `w3wp.exe` starting a compiler, shell or recon tool. Field names depend on how your IIS and Windows logs are collected, so adjust them and test before relying on a clean result. For any other SIEM, convert the Sigma rules at the end with `sigma-cli`.

Process hunts need Sysmon event 1 or Security event 4688 (with command lines) collected from the IIS servers.

### Splunk

IISBleed: short-name 404s followed by 206 responses from the same client.

```
index=iis sourcetype="ms:iis:auto" earliest=-30d
| eval probe=if(sc_status=404 AND match(cs_uri_stem,"~[0-9]"),_time,null()), partial=if(sc_status=206,_time,null())
| stats min(probe) as first_probe max(partial) as last_206 count(probe) as probes count(partial) as partials values(cs_uri_stem) as uris by c_ip host
| where probes>0 AND partials>0 AND last_206>first_probe
```

NemesIIS requests:

```
index=iis earliest=-30d (cs_uri_stem="*WinSxS*" OR cs_uri_stem="*aspnet_webadmin*" OR cs_uri_stem="*/.../*" OR cs_uri_stem="*Shared+Sub*" OR cs_uri_stem="*/o_*.txt")
| table _time host c_ip sc_status cs_user_agent cs_uri_stem
```

Processes started by IIS (Sysmon or 4688):

```
index=* earliest=-30d ((source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1) OR (source="XmlWinEventLog:Security" EventCode=4688))
| eval parent=coalesce(ParentImage, ParentProcessName), child=coalesce(Image, NewProcessName)
| where match(parent, "(?i)w3wp[.]exe$") AND match(child, "(?i)(vbc|cmd|powershell|pwsh|whoami|hostname|ipconfig|tasklist|netstat|certutil)[.]exe$")
| table _time host parent child CommandLine
```

### Microsoft Sentinel and Defender XDR (KQL)

IISBleed, from IIS logs in the `W3CIISLog` table:

```
let probes = W3CIISLog
| where TimeGenerated > ago(30d) and scStatus == "404" and csUriStem matches regex @"~[0-9]"
| summarize firstProbe = min(TimeGenerated), probes = count() by cIP, Computer;
W3CIISLog
| where TimeGenerated > ago(30d) and scStatus == "206"
| summarize last206 = max(TimeGenerated), partials = count() by cIP, Computer
| join kind=inner probes on cIP, Computer
| where last206 > firstProbe
```

NemesIIS requests:

```
W3CIISLog
| where TimeGenerated > ago(30d)
| where csUriStem has_any ("WinSxS", "aspnet_webadmin", "Shared+Sub", "HttpContext") or csUriStem contains "/.../" or csUriStem matches regex @"/o_[a-z0-9]{6}\.txt"
| project TimeGenerated, Computer, cIP, scStatus, csUserAgent, csUriStem
```

Processes started by IIS, in Defender XDR advanced hunting:

```
DeviceProcessEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName =~ "w3wp.exe"
| where FileName in~ ("vbc.exe", "cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "hostname.exe", "ipconfig.exe", "tasklist.exe", "netstat.exe", "net.exe", "certutil.exe")
| project Timestamp, DeviceName, FileName, ProcessCommandLine, InitiatingProcessCommandLine
```

The same hunt from Security events in Sentinel:

```
SecurityEvent
| where TimeGenerated > ago(30d) and EventID == 4688
| where ParentProcessName endswith @"\w3wp.exe"
| where tolower(NewProcessName) matches regex @"\\(vbc|cmd|powershell|pwsh|whoami|hostname|ipconfig|tasklist|netstat|net|certutil)\.exe$"
| project TimeGenerated, Computer, NewProcessName, CommandLine
```

### Elastic Security

IISBleed, as an EQL sequence over the IIS integration's ECS fields:

```
sequence by source.ip, host.name with maxspan=30m
  [any where http.response.status_code == 404 and url.path : ("*~1*", "*~2*", "*~3*")]
  [any where http.response.status_code == 206]
```

NemesIIS requests (ES|QL):

```
FROM logs-iis.access-*
| WHERE @timestamp > NOW() - 30 days
| WHERE url.path LIKE "*WinSxS*" OR url.path LIKE "*aspnet_webadmin*" OR url.path LIKE "*/.../*" OR url.path LIKE "*Shared+Sub*" OR url.path LIKE "*/o_*.txt"
| KEEP @timestamp, host.name, source.ip, http.response.status_code, user_agent.original, url.path
```

Processes started by IIS (EQL):

```
process where event.type == "start" and process.parent.name : "w3wp.exe" and
  process.name : ("vbc.exe", "cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "hostname.exe", "ipconfig.exe", "tasklist.exe", "netstat.exe", "net.exe", "certutil.exe")
```

### IBM QRadar (AQL)

IISBleed short-name probes and NemesIIS requests, searched in the raw IIS payload:

```
SELECT DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm:ss') AS event_time, LOGSOURCENAME(logsourceid) AS log_source, sourceip, UTF8(payload) AS raw
FROM events
WHERE LOGSOURCETYPENAME(devicetype) ILIKE '%IIS%'
  AND (UTF8(payload) ILIKE '%WEB~_.CON%' OR UTF8(payload) ILIKE '%WinSxS%' OR UTF8(payload) ILIKE '%aspnet_webadmin%'
       OR UTF8(payload) ILIKE '%/.../%' OR UTF8(payload) ILIKE '%Shared+Sub%')
LAST 30 DAYS
```

Processes started by IIS (Sysmon or 4688 payloads). Follow up any short-name hit by checking that source IP for 206 responses.

```
SELECT DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm:ss') AS event_time, LOGSOURCENAME(logsourceid) AS log_source, UTF8(payload) AS raw
FROM events
WHERE UTF8(payload) ILIKE '%w3wp.exe%'
  AND (UTF8(payload) ILIKE '%vbc.exe%' OR UTF8(payload) ILIKE '%cmd.exe%' OR UTF8(payload) ILIKE '%powershell.exe%'
       OR UTF8(payload) ILIKE '%whoami.exe%' OR UTF8(payload) ILIKE '%certutil.exe%')
LAST 30 DAYS
```

### Google Security Operations (UDM search)

IISBleed short-name probes. Check each source IP for 206 responses afterwards.

```
metadata.event_type = "NETWORK_HTTP" AND target.url = /WEB~[0-9]\.CON/ nocase
```

NemesIIS requests:

```
metadata.event_type = "NETWORK_HTTP" AND target.url = /WinSxS|aspnet_webadmin|\/\.\.\.\/|Shared\+Sub|\/o_[a-z0-9]{6}\.txt/ nocase
```

Processes started by IIS:

```
metadata.event_type = "PROCESS_LAUNCH" AND principal.process.file.full_path = /\\w3wp\.exe$/ nocase AND target.process.file.full_path = /\\(vbc|cmd|powershell|pwsh|whoami|hostname|ipconfig|tasklist|netstat|certutil)\.exe$/ nocase
```

### Sigma (any other SIEM)

Convert these with `sigma-cli` to the query language of your SIEM, for example CrowdStrike Falcon LogScale or Sumo Logic.

```
title: IISBleed short-name web.config request (CVE-2026-145705)
status: experimental
logsource:
  category: webserver
detection:
  selection:
    cs-uri-stem|re: '(?i)web~[0-9]\.con'
  condition: selection
level: medium
---
title: NemesIIS exploit request (CVE-2026-142748)
status: experimental
logsource:
  category: webserver
detection:
  selection:
    cs-uri-stem|contains:
      - 'WinSxS'
      - 'aspnet_webadmin'
      - '/.../'
      - 'Shared+Sub'
      - 'HttpContext.Current.Response'
  condition: selection
level: high
---
title: IIS worker process starts compiler, shell or recon tool
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    ParentImage|endswith: '\w3wp.exe'
    Image|endswith:
      - '\vbc.exe'
      - '\cmd.exe'
      - '\powershell.exe'
      - '\pwsh.exe'
      - '\whoami.exe'
      - '\hostname.exe'
      - '\ipconfig.exe'
      - '\tasklist.exe'
      - '\netstat.exe'
      - '\net.exe'
      - '\certutil.exe'
  condition: selection
level: high
```

The `vbc.exe` match is normal on servers that host VB.NET pages. Exclude those servers or match times against the NemesIIS request hunt.

## Limits

A clean result means no indicators were found in the data on the server, not that the server is clean.

- Process history needs Security event 4688 (Process Creation auditing, with command lines) or Sysmon. Without either, the script sees only processes running now. Turn one on for future coverage.
- IIS logs that have rolled over or been deleted can't be searched. Adjust `-Since` to match your log retention.
- ASP.NET deletes some of its compile files, so an empty Temporary ASP.NET Files folder proves nothing.
- The .NET Framework fix is confirmed from the System.Web.dll version, which changes only after the update and a restart. On Windows versions outside 2016 to 2025, check the fixed builds on MSRC.
- The network and file indicators come from early public reports and will go stale. Check the sources for updates.
- The script is provided as is, without warranty. Test it on a non-production server first and follow your own incident response process.

## Sources

- [Microsoft Security Update Guide: CVE-2026-145705](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705)
- [Microsoft Security Update Guide: CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- [Equixly: iis2bleed (CVE-2026-145705), how an http.sys crash became RCE on IIS](https://equixly.com/blog/2026/12/08/iis2bleed-cve-2026-145705-how-an-http-sys-crash-became-rce-on-iis/)
- [Searchlight Cyber: NemesIIS, the path to RCE in Microsoft IIS](https://www.slcyber.io/research/nemesiis-writeup)
- [Huntress: exploitation of NemesIIS targets IIS servers running ASP.NET](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet)
- [Tenable: NemesIIS FAQ](https://www.tenable.com/blog/cve-2026-142748-nemesiis-faq-remote-code-execution-in-microsoft-iis-asp-net-framework)
- [Threadlinqs: IIS2Bleed detection rules](https://intel.threadlinqs.com/threat/TL-2026-7757)
- [SecurityWeek: NemesIIS exploited within hours of disclosure](https://www.securityweek.com/microsoft-nemesiis-vulnerability-exploited-within-hours-of-disclosure/)
