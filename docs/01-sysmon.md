# Sysmon DFIR & SOC Field Guide

Practical reference for Windows event monitoring, threat hunting, and digital forensics. Contains Sysmon Event IDs, high-signal fields, ready-to-use filtering commands, correlation techniques, and investigation workflows for **PowerShell**, **Microsoft Sentinel (KQL)**, and **Splunk (SPL)**.

---

## 1. Sysmon Event IDs — Quick Reference

| Event ID | Event Name | Investigation Purpose |
| :--- | :--- | :--- |
| **1** | Process Create | Process execution, suspicious parent-child relationships, LOLBins |
| **2** | File Creation Time Changed | Timestomping and timestamp manipulation |
| **3** | Network Connection | Outbound connections, C2 communication, suspicious network activity |
| **4** | Sysmon Service State Changed | Sysmon service start, stop, and state changes |
| **5** | Process Terminated | Process termination and execution timeline |
| **6** | Driver Loaded | Suspicious or unsigned kernel drivers, BYOVD |
| **7** | Image Loaded | DLL loading, DLL hijacking, suspicious modules |
| **8** | CreateRemoteThread | Potential process injection |
| **9** | RawAccessRead | Direct disk access and possible data acquisition |
| **10** | ProcessAccess | LSASS access, credential dumping, process manipulation |
| **11** | FileCreate | Dropped payloads, scripts, executables, and staging files |
| **12** | Registry Object Create/Delete | Registry persistence and modifications |
| **13** | Registry Value Set | Registry value modifications, Run keys |
| **14** | Registry Key/Value Rename | Registry renaming activity |
| **15** | FileCreateStreamHash | Alternate Data Streams (ADS) |
| **16** | Sysmon Configuration Change | Monitoring configuration modifications |
| **17** | Pipe Created | Named pipe creation |
| **18** | Pipe Connected | Named pipe communication |
| **19** | WmiEventFilter Activity | WMI persistence |
| **20** | WmiEventConsumer Activity | WMI event consumer creation |
| **21** | WmiEventConsumerToFilter Activity | WMI persistence binding |
| **22** | DNS Query | Domain resolution, DGA, C2 discovery |
| **23** | FileDelete (Archived) | File deletion with archived file content |
| **24** | ClipboardChange | Clipboard monitoring |
| **25** | Process Tampering | Process image manipulation and hollowing indicators |
| **26** | FileDeleteDetected | File deletion detection |
| **27** | FileBlockExecutable | Executable file blocking |
| **28** | FileBlockShredding | File shredding detection |
| **29** | FileExecutableDetected | Executable file detection |
| **255** | Sysmon Error | Internal Sysmon errors |

> **Important:** Not every event is enabled by default. Event generation depends on the installed Sysmon configuration, and some events require specific configuration rules.

### High-Priority Events for SOC Triage
Start with:
- **Event ID 1** — Process Create
- **Event ID 3** — Network Connection
- **Event ID 7** — Image Loaded
- **Event ID 8** — CreateRemoteThread
- **Event ID 10** — ProcessAccess
- **Event ID 11** — FileCreate
- **Event ID 12–14** — Registry activity
- **Event ID 22** — DNS Query
- **Event ID 25** — Process Tampering

---

## 2. Important Fields for Investigation

| Field | Purpose |
| :--- | :--- |
| `UtcTime` | Event timestamp |
| `Computer` | Hostname |
| `Image` | Executable path |
| `CommandLine` | Process execution arguments |
| `ParentImage` | Parent executable |
| `ParentCommandLine` | Parent process arguments |
| `ProcessId` | Process identifier |
| `ProcessGuid` | Unique process identifier |
| `ParentProcessGuid` | Parent process identifier |
| `User` | Account executing the process |
| `Hashes` | File hashes |
| `SourceIp` | Source IP address |
| `DestinationIp` | Destination IP address |
| `DestinationPort` | Destination port |
| `QueryName` | DNS domain queried |
| `QueryResults` | DNS resolution results |
| `TargetFilename` | File accessed or created |
| `TargetObject` | Registry object |
| `GrantedAccess` | Process access permissions |
| `ImageLoaded` | Loaded DLL or module |
| `Signed` | Signature status |
| `Signature` | Signer information |

> **Correlation tip:** Prefer `ProcessGuid` over `ProcessId` when correlating process activity. PIDs can be reused after a process terminates, while `ProcessGuid` uniquely identifies a Sysmon process instance.

For process relationships, use:
- `ProcessGuid`
- `ParentProcessGuid`
- `ProcessId`
- `UtcTime`

---

## 3. PowerShell — Local Sysmon Filtering

Sysmon log location: `Microsoft-Windows-Sysmon/Operational`

### 3.1 Check Whether Sysmon Is Installed
```powershell
Get-Service Sysmon*

Check the Sysmon configuration:PowerShellsysmon64.exe -c
List available Sysmon events:PowerShellGet-WinEvent -ListLog "*Sysmon*"
3.2 Filter Process Create — Event ID 1PowerShellGet-WinEvent -FilterHashtable @{
	LogName = 'Microsoft-Windows-Sysmon/Operational'
	Id = 1
} -MaxEvents 100 |
Select-Object TimeCreated, Id, MachineName, Message
3.3 Find Suspicious PowerShell ExecutionPowerShellGet-WinEvent -FilterHashtable @{
	LogName = 'Microsoft-Windows-Sysmon/Operational'
	Id = 1
} | Where-Object {
	$_.Message -match 'powershell|pwsh|cmd.exe|wscript|cscript'
} | Select-Object TimeCreated, Message
3.4 Find Encoded PowerShell CommandsPowerShellGet-WinEvent -FilterHashtable @{
	LogName = 'Microsoft-Windows-Sysmon/Operational'
	Id = 1
} | Where-Object {
	$_.Message -match '-enc|-encodedcommand'
} | Select-Object TimeCreated, Message
3.5 Filter Network Connections — Event ID 3PowerShellGet-WinEvent -FilterHashtable @{
	LogName = 'Microsoft-Windows-Sysmon/Operational'
	Id = 3
} -MaxEvents 100 |
Select-Object TimeCreated, Message
3.6 Filter DNS Queries — Event ID 22PowerShellGet-WinEvent -FilterHashtable @{
	LogName = 'Microsoft-Windows-Sysmon/Operational'
	Id = 22
} -MaxEvents 100 |
Select-Object TimeCreated, Message
Search for a specific domain:PowerShellGet-WinEvent -FilterHashtable @{
	LogName = 'Microsoft-Windows-Sysmon/Operational'
	Id = 22
} | Where-Object {
	$_.Message -match 'suspicious-domain.com'
}
3.7 Find File Creation — Event ID 11PowerShellGet-WinEvent -FilterHashtable @{
	LogName = 'Microsoft-Windows-Sysmon/Operational'
	Id = 11
} | Where-Object {
	$_.Message -match '\.exe|\.dll|\.ps1'
} | Select-Object TimeCreated, Message
3.8 Investigate Registry ModificationsPowerShellGet-WinEvent -FilterHashtable @{
	LogName = 'Microsoft-Windows-Sysmon/Operational'
	Id = 12,13,14
} | Select-Object TimeCreated, Id, Message
3.9 Find Process Access to LSASSPowerShellGet-WinEvent -FilterHashtable @{
	LogName = 'Microsoft-Windows-Sysmon/Operational'
	Id = 10
} | Where-Object {
	$_.Message -match 'lsass.exe'
} | Select-Object TimeCreated, Message
3.10 Filter by Time RangePowerShell$Start = (Get-Date).AddHours(-24)

Get-WinEvent -FilterHashtable @{
	LogName = 'Microsoft-Windows-Sysmon/Operational'
	StartTime = $Start
} | Select-Object TimeCreated, Id, Message
3.11 Export Events to CSVPowerShellGet-WinEvent -FilterHashtable @{
	LogName = 'Microsoft-Windows-Sysmon/Operational'
	Id = 1,3,11,22
} | Select-Object TimeCreated, Id, MachineName, Message |
Export-Csv -Path '.\Sysmon_Events.csv' -NoTypeInformation
4. Microsoft Sentinel — KQL QueriesTable: WindowsEventDepending on the ingestion method, the table and field names may differ. These examples assume Sysmon events are ingested into the WindowsEvent table with an EventID column.4.1 Find All Sysmon Process Creation EventsФрагмент кодаWindowsEvent
| where Provider == "Microsoft-Windows-Sysmon"
| where EventID == 1
| project TimeGenerated, Computer, EventID, EventData
| order by TimeGenerated desc
4.2 Detect Suspicious Parent-Child ProcessesФрагмент кодаWindowsEvent
| where Provider == "Microsoft-Windows-Sysmon"
| where EventID == 1
| extend Data = tostring(EventData)
| where Data has_any (
	"powershell.exe",
	"cmd.exe",
	"wscript.exe",
	"cscript.exe",
	"mshta.exe"
)
| project TimeGenerated, Computer, Data
| order by TimeGenerated desc
4.3 Search for Encoded PowerShellФрагмент кодаWindowsEvent
| where Provider == "Microsoft-Windows-Sysmon"
| where EventID == 1
| extend Data = tostring(EventData)
| where Data has_any ("-enc", "-encodedcommand")
| project TimeGenerated, Computer, Data
4.4 Investigate Network ConnectionsФрагмент кодаWindowsEvent
| where Provider == "Microsoft-Windows-Sysmon"
| where EventID == 3
| extend Data = tostring(EventData)
| project TimeGenerated, Computer, Data
| order by TimeGenerated desc
4.5 Investigate DNS QueriesФрагмент кодаWindowsEvent
| where Provider == "Microsoft-Windows-Sysmon"
| where EventID == 22
| extend Data = tostring(EventData)
| project TimeGenerated, Computer, Data
| order by TimeGenerated desc
4.6 Search for File CreationФрагмент кодаWindowsEvent
| where Provider == "Microsoft-Windows-Sysmon"
| where EventID == 11
| extend Data = tostring(EventData)
| where Data has_any (".exe", ".dll", ".ps1", ".bat")
| project TimeGenerated, Computer, Data
4.7 Search for LSASS AccessФрагмент кодаWindowsEvent
| where Provider == "Microsoft-Windows-Sysmon"
| where EventID == 10
| extend Data = tostring(EventData)
| where Data contains "lsass.exe"
| project TimeGenerated, Computer, Data
4.8 Count Events by Event IDФрагмент кодаWindowsEvent
| where Provider == "Microsoft-Windows-Sysmon"
| summarize EventCount = count() by EventID
| order by EventCount desc
KQL note: These queries provide a quick starting point. For production hunting, extract individual XML EventData fields into named columns and filter those fields instead of searching the entire XML string. Verify the actual schema in your Sentinel workspace.5. Splunk — SPL QueriesAssumed source: sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"Field extraction depends on the Splunk input and Sysmon add-on configuration. The following examples use common field names.5.1 Process CreationSplunk SPLindex=windows sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
EventCode=1
| table _time Computer Image CommandLine ParentImage ParentCommandLine User ProcessGuid
| sort - _time
5.2 Suspicious PowerShell ExecutionSplunk SPLindex=windows EventCode=1
(Image="*powershell.exe" OR Image="*pwsh.exe")
| table _time Computer Image CommandLine ParentImage User
5.3 Encoded CommandsSplunk SPLindex=windows EventCode=1
| where match(CommandLine, "(?i)-enc|-encodedcommand")
| table _time Computer Image CommandLine ParentImage
5.4 Network ConnectionsSplunk SPLindex=windows EventCode=3
| table _time Computer Image User SourceIp DestinationIp DestinationPort Initiated
| sort - _time
5.5 DNS QueriesSplunk SPLindex=windows EventCode=22
| table _time Computer Image QueryName QueryStatus QueryResults
| sort - _time
5.6 File CreationSplunk SPLindex=windows EventCode=11
| table _time Computer Image TargetFilename
| sort - _time
5.7 LSASS AccessSplunk SPLindex=windows EventCode=10 TargetImage="*\\lsass.exe"
| table _time Computer SourceImage TargetImage GrantedAccess CallTrace
5.8 Registry PersistenceSplunk SPLindex=windows EventCode IN (12,13,14)
| search TargetObject="*\\Run*" OR TargetObject="*\\RunOnce*"
| table _time Computer Image EventType TargetObject Details
5.9 Event Volume by IDSplunk SPLindex=windows
| stats count by EventCode
| sort - count
5.10 Find Process Activity by ProcessGuidSplunk SPLindex=windows ProcessGuid="{PROCESS-GUID}"
| table _time EventCode Computer Image CommandLine DestinationIp DestinationPort TargetFilename
| sort _time
Replace {PROCESS-GUID} with the actual ProcessGuid.6. Event Correlation — Reconstructing an Attack ChainOne event rarely provides the complete picture. Correlate multiple event types to reconstruct attacker activity.Example: Suspicious Executable ExecutionStepEvent IDWhat to Investigate11Initial process execution211Executable or payload creation31New process spawned by the original process43Outbound network connection522DNS resolution610Access to sensitive processes75Process termination823 / 26File deletionImportant Correlation FieldsProcessGuid — identify the same process across events.ParentProcessGuid — identify the process that launched it.ProcessId — additional process reference.UtcTime — reconstruct the timeline.Image — identify the executable.DestinationIp / QueryName — investigate network activity.TargetFilename — identify dropped or deleted files.DFIR rule: Do not rely on ProcessId alone. PID reuse can produce misleading correlations.7. IOC Hunting — Quick Search ReferenceIOC TypeSysmon EventFieldsFile hash1, 6, 7, 11HashesProcess name1, 5ImageParent process1ParentImageIP address3DestinationIpDomain22QueryNameFile path11, 23, 26TargetFilenameRegistry key12, 13, 14TargetObjectSuspicious DLL7ImageLoadedLSASS access10TargetImageProcess injection indicator8, 25SourceImage, TargetImageInvestigation PrioritiesSearch for known malicious hashes.Identify suspicious executable paths.Search for unusual DNS domains.Identify unexpected outbound connections.Correlate process creation with network activity.Investigate persistence mechanisms.Reconstruct the complete execution timeline.8. Noise Reduction — Filtering Best PracticesThe objective is to reduce irrelevant telemetry without hiding suspicious activity.Recommended PracticesFilter known legitimate software only after validating its behavior.Use allowlists for trusted applications and known infrastructure.Avoid excluding entire process names without considering their parent processes.Prioritize unusual execution paths such as %TEMP%, %APPDATA%, and C:\Users\Public.Investigate unusual parent-child relationships.Pay attention to processes making unexpected external connections.Compare activity against normal host behavior.Preserve original logs for forensic investigation.Important distinction: Filtering is not the same as excluding events from collection. For SOC triage, it is generally better to collect relevant telemetry and filter it during analysis rather than suppress potentially useful evidence at the Sysmon configuration level.9. Practical DFIR Investigation WorkflowUse this sequence when investigating suspicious Windows activity.Phase 1 — Initial TriageIdentify the affected host.Establish the investigation timeframe.Identify suspicious users and processes.Search Event ID 1.Phase 2 — Process InvestigationInspect Image and CommandLine.Identify ParentImage and ParentCommandLine.Track ProcessGuid and ParentProcessGuid.Identify suspicious child processes.Phase 3 — File InvestigationSearch Event ID 11.Identify newly created executables and scripts.Calculate file hashes.Check file paths and timestamps.Phase 4 — Network InvestigationSearch Event ID 3 and Event ID 22.Identify external DestinationIp, DestinationPort, and QueryName values.Check which Image and ProcessGuid initiated the connection or query.Pivot on suspicious domains or IPs across hosts.Phase 5 — Persistence & TimelineCheck Event IDs 12–14 (Registry), services, scheduled tasks, and WMI events (19–21).Correlate UtcTime across process, file, and network events into a single timeline.Document findings, IOCs, and containment/remediation actions.
