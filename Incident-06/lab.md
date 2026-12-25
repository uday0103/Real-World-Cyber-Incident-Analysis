# Incident 06 — SOC Investigation Lab

**Incident ID:** TL-2026-007  
**Scenario:** DevOps endpoint compromise leading to unauthorised privileged operations  
**Lab status:** Planned — complete the exercises and record actual results before marking them as completed.

## 1. Objective

Practise how a SOC Analyst can investigate a compromised developer endpoint and trace possible misuse of privileged access.

The exercise focuses on:
- Suspicious developer-tool execution and file changes.
- Unexpected outbound connections.
- Identity and privileged-access anomalies.
- Container deployment audit events.
- Correlation with sensitive transaction activity.

This is a defensive simulation. It does not use Binance systems, real credentials, malware or cryptocurrency wallets.

## 2. Scenario

Use this simulated scenario for the lab:

A developer downloads a software package from an unverified source. Soon after installation, an unusual shell process runs, a developer-tool file is replaced and the endpoint connects to an unfamiliar external host. Later, the same developer's credentials are used from a second workstation. A container deployment is recorded under a privileged identity.

These are simulated events for investigation practice. They are not additional claims about Binance.

## 3. Lab Requirements

- Microsoft Sentinel workspace with Microsoft Defender XDR data connected, or a safe sample dataset.
- Access to tables such as `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceNetworkEvents`, `SigninLogs` and `AuditLogs`.
- Optional: Splunk with equivalent endpoint, identity and audit sample events.

If a table is unavailable, record that limitation. Do not create fictional query results.

## 4. Exercise A — Check Available Data

Run:

```kusto
union withsource=TableName
    (DeviceProcessEvents | take 1),
    (DeviceFileEvents | take 1),
    (DeviceNetworkEvents | take 1),
    (SigninLogs | take 1),
    (AuditLogs | take 1)
| summarize Records=count() by TableName
```

If the union fails because a table is missing or has a different schema, check each table separately.

**Record:**
- Tables available:
- Tables missing:
- Time range of available data:
- Any schema differences:

## 5. Exercise B — Investigate Process Execution

```kusto
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("zsh", "bash", "sh", "python", "curl", "wget")
| project Timestamp, DeviceName, AccountName,
          FileName, ProcessCommandLine,
          InitiatingProcessFileName
| order by Timestamp desc
```

**Questions:**
1. Which shell or scripting processes appear?
2. Which parent process launched them?
3. Does the command line show an unexpected download or setup action?
4. Is the activity normal for that device and user?

Do not label a process malicious only because it uses a shell. Validate its parent process, command line, user, device and surrounding events.

## 6. Exercise C — Review File Changes

```kusto
DeviceFileEvents
| where Timestamp > ago(7d)
| where ActionType in~ ("FileCreated", "FileModified",
                         "FileRenamed", "FileDeleted")
| project Timestamp, DeviceName, InitiatingProcessAccountName,
          ActionType, FileName, FolderPath,
          InitiatingProcessFileName
| order by Timestamp desc
```

Look for unexpected changes to developer tools, binaries, scripts or configuration files.

**Record:**
- Relevant file activity:
- Process responsible:
- User and device:
- Why the event is suspicious or benign:

## 7. Exercise D — Review Network Connections

```kusto
DeviceNetworkEvents
| where Timestamp > ago(7d)
| where ActionType == "ConnectionSuccess"
| project Timestamp, DeviceName, InitiatingProcessAccountName,
          InitiatingProcessFileName, RemoteIP,
          RemoteUrl, RemotePort
| order by Timestamp desc
```

Check whether a newly installed or unusual process made outbound connections. If you have threat-intelligence enrichment, use it as supporting context, not as proof by itself.

**Record:**
- Process:
- Destination:
- Timestamp:
- Reputation / enrichment result:
- Assessment and supporting evidence:

## 8. Exercise E — Review Sign-ins

```kusto
SigninLogs
| where TimeGenerated > ago(7d)
| where ResultType == "0"
| project TimeGenerated, UserPrincipalName, AppDisplayName,
          IPAddress, Location, DeviceDetail
| order by TimeGenerated desc
```

Check for:
- The same identity signing in from multiple devices.
- Unusual locations or IP addresses.
- Sign-ins that occur shortly after suspicious endpoint activity.
- Access to applications that the user does not normally use.

A different IP address or location is not sufficient by itself to confirm account compromise.

## 9. Exercise F — Review Privileged and Deployment Changes

```kusto
AuditLogs
| where TimeGenerated > ago(7d)
| project TimeGenerated, InitiatedBy, ActivityDisplayName,
          TargetResources, Result
| order by TimeGenerated desc
```

If deployment-platform audit logs are available, review:
- Who initiated the deployment.
- Which identity or token was used.
- Which workload or container was deployed.
- Whether the deployment was approved.
- Whether the deployment matches a change record.

Record missing telemetry clearly. Microsoft 365 audit logs do not automatically contain every container-platform or wallet-signing event.

## 10. Exercise G — Build an Investigation Timeline

Create a timeline using actual events from your lab:

| Time (UTC) | Source | User / Device | Event | Assessment |
|---|---|---|---|---|
| | Endpoint | | Developer tool execution | |
| | Endpoint | | File modification | |
| | Network | | Outbound connection | |
| | Identity | | Sign-in activity | |
| | Audit / Deployment | | Privileged action | |

Correlate events using device name, user identity, timestamps, process IDs and deployment identifiers where available.

## 11. Exercise H — Write a SOC Assessment

Answer these questions using only evidence collected in your lab:

1. Is there evidence of suspicious endpoint activity?
2. Is there evidence of credential misuse?
3. Is there evidence of an unapproved privileged deployment?
4. Can you connect the endpoint activity to the privileged action?
5. What telemetry is missing?
6. What additional evidence would you request?

Use one of these conclusions:
- **Confirmed in lab:** supported by collected events.
- **Suspicious, needs validation:** indicators exist but are not conclusive.
- **Not observed:** no supporting event was found in the available data.
- **Unable to assess:** required logs or fields are unavailable.

## 12. Recommended Defensive Response

For a real incident, follow the organisation's approved incident-response process. Depending on the evidence and authorisation:
- Isolate the affected endpoint.
- Disable or revoke exposed credentials and tokens.
- Review all identities and systems that trusted the endpoint.
- Suspend or restrict suspicious deployment permissions.
- Preserve endpoint, identity, deployment and network evidence.
- Review sensitive transaction authorisations independently.
- Coordinate with the wallet or financial operations team before taking actions that could affect service availability.

Do not perform these actions against production systems as part of this learning lab.

## 13. Completion Checklist

- [ ] Confirmed which telemetry tables are available.
- [ ] Reviewed process execution.
- [ ] Reviewed file changes.
- [ ] Reviewed outbound connections.
- [ ] Reviewed identity sign-ins.
- [ ] Reviewed privileged and deployment audit events.
- [ ] Built a timeline from actual lab events.
- [ ] Documented missing telemetry.
- [ ] Wrote an evidence-based SOC assessment.

## 14. Results

**Lab execution date:**  
**Environment:**  
**Queries executed:**  
**Key observations:**  
**Evidence screenshots / exports:**  
**Conclusion:**  
**Next improvement:**

Do not mark this lab complete until you have run the queries and recorded your own results. No Binance internal data is available in this exercise.

## References

- [Incident 06 findings report — Binance DevOps endpoint compromise](https://github.com/uday0103/Real-World-Cyber-Incident-Analysis/blob/main/Incident-06/findings.md)
- [Microsoft Defender XDR advanced hunting](https://learn.microsoft.com/defender-xdr/advanced-hunting-overview)
- [Microsoft Sentinel documentation](https://learn.microsoft.com/azure/sentinel/)
- [MITRE ATT&CK](https://attack.mitre.org/)

## Reproducible Exercise — Synthetic Endpoint, Identity and Deployment Events

The Defender and Entra queries above require connected data sources. Run this self-contained query to practise correlation using fictional events only.

```kusto
let Events = datatable(TimeGenerated:datetime, Source:string, Device:string, Identity:string, EventType:string, Detail:string)
[
 datetime(2026-12-25T13:00:00Z), "Endpoint", "DEV-LAB-01", "developer-lab", "Process", "python.exe launched from project workspace",
 datetime(2026-12-25T13:02:00Z), "Endpoint", "DEV-LAB-01", "developer-lab", "File", "developer config file modified",
 datetime(2026-12-25T13:04:00Z), "Network", "DEV-LAB-01", "developer-lab", "Connection", "python.exe connected to 203.0.113.120",
 datetime(2026-12-25T13:10:00Z), "Identity", "WORKSTATION-02", "developer-lab", "SignIn", "Successful sign-in from second workstation",
 datetime(2026-12-25T13:14:00Z), "DeploymentAudit", "CI-LAB-01", "build-admin-lab", "Deployment", "Container deployment initiated"
];
Events
| order by TimeGenerated asc
```

**Expected synthetic result:** Five events appear in chronological order across endpoint, network, identity and deployment sources. The timeline suggests follow-up questions but does not prove the developer endpoint caused the deployment. Correlation requires matching identifiers, approvals and supporting logs.

**Evidence to save:** Timeline screenshot and a note identifying which link in the scenario remains unproven.
