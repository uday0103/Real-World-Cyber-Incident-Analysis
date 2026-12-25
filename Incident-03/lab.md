# Incident 03 — Orlen Cyberattack: Practical SOC Lab

> **Lab type:** Defensive ransomware investigation  
> **Platform:** Microsoft Sentinel / Microsoft Defender XDR, or a local sample dataset  
> **Data:** Synthetic or authorised lab telemetry only  
> **Status:** Planned — save your own query results before marking tasks complete

## Lab objective

Practise how a SOC analyst can review endpoint events, find unusual file activity, investigate process execution and build a short incident timeline.

This lab is based on public reporting about the December 2026 ORLEN incident. It does not use ORLEN's internal logs and does not recreate the actual attack.

## Safety rules

- Use synthetic data or a lab tenant that you are authorised to access.
- Do not connect to or scan production energy or OT systems.
- Do not run ransomware or destructive code.
- Do not disable endpoint protection or delete backups.
- Treat high event counts as leads for investigation, not proof of malicious activity.

## Step 1 — Check endpoint telemetry

In Microsoft Sentinel, confirm that your workspace receives Microsoft Defender for Endpoint data. Check whether these tables are available:

- DeviceFileEvents
- DeviceProcessEvents
- DeviceNetworkEvents

If the tables are not available, record which connector or sample data is missing. An empty result does not prove that no suspicious activity occurred.

## Step 2 — Review high-volume file activity

Run this query to find devices and processes that generate many file events:

```kusto
DeviceFileEvents
| where Timestamp > ago(1d)
| summarize
    FileEvents = count(),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp)
    by DeviceName, InitiatingProcessAccountName,
       InitiatingProcessFileName
| where FileEvents > 100
| order by FileEvents desc
```

**Questions**

1. Which device generated the most file events?
2. Which account and process were involved?
3. Which file paths or extensions appear in the detailed events?
4. Could a normal application or backup process explain the activity?

Save the query output or a screenshot.

## Step 3 — Review process execution

Run this query to review activity involving common command-line and scripting tools:

```kusto
DeviceProcessEvents
| where Timestamp > ago(1d)
| where FileName has_any ("powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe")
| project Timestamp, DeviceName, AccountName,
          FileName, ProcessCommandLine,
          InitiatingProcessFileName
| order by Timestamp desc
```

**Questions**

1. Which process started the command-line tool?
2. Does the command line match an approved admin task?
3. Did this process activity happen near the unusual file events?
4. What other evidence would you need before escalating?

Using PowerShell or Command Prompt is not automatically malicious.

## Step 4 — Review network activity

Replace the example device name with a device from your lab results:

```kusto
DeviceNetworkEvents
| where Timestamp > ago(1d)
| where DeviceName == "LAB-DEVICE-01"
| project Timestamp, DeviceName, InitiatingProcessAccountName,
          InitiatingProcessFileName, RemoteIP, RemotePort,
          RemoteUrl, ActionType
| order by Timestamp desc
```

**Questions**

1. Are there connections that do not match the device's normal role?
2. Which process started each connection?
3. Do the timestamps match the file and process events?
4. What additional information would help you assess the destination?

Do not label a destination as malicious without supporting evidence.

## Step 5 — Build an event timeline

Use relevant events from the previous steps:

| Time (UTC) | Device | User | Event | Evidence / analyst note |
|---|---|---|---|---|
| [time] | [device] | [user] | [event] | [what you observed] |
| [time] | [device] | [user] | [event] | [what you observed] |
| [time] | [device] | [user] | [event] | [what you observed] |

Keep the timeline factual. Separate what the logs show from your interpretation.

## Step 6 — Write an initial assessment

Answer these questions in your lab notes:

1. What activity looks unusual?
2. What normal activity could explain it?
3. What evidence supports or weakens the ransomware theory?
4. Which systems or business services might be affected?
5. What would you investigate next?
6. Which team should approve containment actions?

Do not conclude that ransomware is present based only on file-event volume.

## Step 7 — Draft a safe response plan

- Confirm the affected device and its business owner.
- Preserve relevant endpoint, identity and network evidence.
- Escalate confirmed malicious activity through the incident-response process.
- Isolate affected IT assets only with the right approval.
- Check whether IT-to-OT connections are involved. Do not change production OT systems without specialist approval.
- Check backup protection and recovery readiness.
- Monitor systems after recovery.

## Lab progress checklist

- [ ] Confirm endpoint tables are available.
- [ ] Run the file activity query.
- [ ] Save the output or screenshot.
- [ ] Run the process activity query.
- [ ] Save the output or screenshot.
- [ ] Review network events.
- [ ] Build an event timeline.
- [ ] Write an initial assessment.
- [ ] Draft a response plan.

## Lab conclusion

Complete this section only after you have run the queries and reviewed the results.

**What I observed:** [Add your actual findings.]

**What remains unclear:** [List the evidence you still need.]

**My assessment:** [State whether your lab evidence supports further investigation. Do not claim ransomware unless the evidence supports it.]

**Evidence saved:** [List query outputs, screenshots or sample files.]

## References

- [Microsoft Sentinel documentation](https://learn.microsoft.com/azure/sentinel/)
- [Microsoft Defender XDR advanced hunting](https://learn.microsoft.com/defender-xdr/advanced-hunting-overview)
- [ORLEN incident reporting — Reuters](https://www.reuters.com/business/energy/polands-orlen-confirms-cyberattack-halts-gas-trading-exchange-2026-12-17/)
- [Polskie Radio — recovery update](https://www.polskieradio.pl/395/7786/Artykul/3765310,polands-orlen-restores-operations-at-all-fuel-depots-after-cyberattack)

## Reproducible Exercise — Synthetic Endpoint Timeline

The Defender XDR queries above require connected endpoint telemetry. Use this self-contained dataset to practise the investigation sequence without ORLEN data or a live endpoint.

```kusto
let Events = datatable(TimeGenerated:datetime, DeviceName:string, Account:string, EventType:string, Detail:string)
[
 datetime(2026-12-25T10:00:00Z), "LAB-ENDPOINT-03", "analyst-lab", "Process", "powershell.exe started by explorer.exe",
 datetime(2026-12-25T10:02:00Z), "LAB-ENDPOINT-03", "analyst-lab", "File", "Multiple files modified by backup-agent.exe",
 datetime(2026-12-25T10:04:00Z), "LAB-ENDPOINT-03", "analyst-lab", "Network", "backup-agent.exe connected to approved backup host",
 datetime(2026-12-25T10:08:00Z), "LAB-ENDPOINT-03", "analyst-lab", "Process", "UnknownTool.exe started from Downloads",
 datetime(2026-12-25T10:09:00Z), "LAB-ENDPOINT-03", "analyst-lab", "Network", "UnknownTool.exe connected to 203.0.113.88"
];
Events
| order by TimeGenerated asc
```

**Expected synthetic result:** Five events appear in timestamp order. The backup-agent activity has an explicit benign explanation in the sample; the unknown tool and external connection require validation. The sample does not establish ransomware, data theft or compromise of an energy/OT system.

**Evidence to save:** Timeline screenshot and a short assessment separating observed events from hypotheses.
