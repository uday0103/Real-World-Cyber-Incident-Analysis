# Incident 02 — SOC Investigation Lab

**Incident:** Ivanti ITSM Cloud Security Incident  
**Incident ID:** TL-2026-003  
**Lab focus:** Microsoft Sentinel, cloud application sign-ins and application changes  
**Current status:** Queries written. Results have not yet been shared or checked.

> **Important:** We prepared these queries during the exercise. We have not recorded any results from a live Sentinel workspace. Do not say that the queries were run or that they detected an attack. Use a test tenant or made-up sample logs only. Never use real exposed credentials.

## Lab goal

Learn how a SOC analyst can check whether an application identity is being used in an unusual way. We will review:
- Application sign-ins.
- Changes to application secrets and certificates.
- Mailbox access.
- The order of events in a timeline.

## 1. Check whether sign-in logs are available

Run this query in Microsoft Sentinel:

```kusto
AADServicePrincipalSignInLogs
| take 10
```

**What to check:** Does the table exist? Does it show events?

If there are no results, do not assume there was no attack. Check whether the right data connector is enabled, whether logs are being sent, and how long the workspace keeps them.

**Result:** Not recorded. No query output has been shared yet.

## 2. Look for repeated application sign-ins

```kusto
AADServicePrincipalSignInLogs
| where TimeGenerated >= ago(7d)
| summarize
    TotalAttempts = count(),
    SuccessfulLogins = countif(ResultType == "0"),
    FailedLogins = countif(ResultType != "0"),
    SourceIPs = make_set(IPAddress),
    Applications = make_set(AppDisplayName)
    by ServicePrincipalName
| where TotalAttempts >= 3
| order by FailedLogins desc
```

**What this query does:** Groups sign-ins by service principal and counts successful and failed attempts.

**What to look for:**
- IP addresses that are not expected.
- Many failed sign-ins.
- Applications or resources that the service normally does not use.
- A change from the application's usual sign-in pattern.

**Important:** Three attempts is only a starting point for review. An unknown IP address or failed sign-in does not prove that an account was compromised.

**Result:** Not recorded. No query output has been shared yet.

## 3. Look for changes to applications

```kusto
AuditLogs
| where TimeGenerated >= ago(7d)
| where OperationName has_any (
    "Add service principal credentials",
    "Update application",
    "Add owner to application"
)
| project
    TimeGenerated,
    OperationName,
    InitiatedBy,
    TargetResources,
    Result,
    CorrelationId
| order by TimeGenerated desc
```

**What this query does:** Shows selected changes made to applications.

**What to look for:**
- A new client secret or certificate.
- A new application owner.
- Changes to application permissions.
- Who made the change and whether it was approved.

**Important:** The operation names can be different in different tenants. Check the actual audit events and adjust the query if needed.

**Result:** Not recorded. No query output has been shared yet.

## 4. Look for mailbox access

```kusto
CloudAppEvents
| where TimeGenerated >= ago(7d)
| where Application == "Microsoft Exchange Online"
| where ActionType has_any (
    "MailItemsAccessed",
    "SearchQueryInitiatedExchange"
)
| project
    TimeGenerated,
    AccountId,
    ActionType,
    IPAddress,
    ObjectName,
    UserAgent
| order by TimeGenerated desc
```

**What this query does:** Looks for mailbox search and message access events.

**What to look for:**
- Which user or application accessed the mailbox.
- Searches or access that are not part of normal work.
- Unexpected IP addresses or user agents.
- Whether the time matches suspicious application sign-ins.

**Important:** Check that the CloudAppEvents data is connected and that these fields are available. Mailbox access alone does not prove that data was stolen.

**Result:** Not recorded. No query output has been shared yet.

## 5. Put sign-ins and application changes in time order

```kusto
let StartTime = ago(7d);
let Signins =
    AADServicePrincipalSignInLogs
    | where TimeGenerated >= StartTime
    | project TimeGenerated,
              EventType = "Service Principal Sign-in",
              Actor = ServicePrincipalName,
              IPAddress,
              Details = ResultDescription;
let AppChanges =
    AuditLogs
    | where TimeGenerated >= StartTime
    | where OperationName has_any (
        "Add service principal credentials",
        "Update application",
        "Add owner to application"
    )
    | project TimeGenerated,
              EventType = "Application Change",
              Actor = tostring(InitiatedBy),
              IPAddress = "",
              Details = OperationName;
union Signins, AppChanges
| order by TimeGenerated asc
```

**What this query does:** Combines sign-in events and selected application changes, then sorts them by time.

**Important:** This is only part of a timeline. It does not include mailbox events. Use application IDs, service-principal IDs, timestamps and other available details to compare events. Events happening close together do not automatically mean one caused the other.

### Record your findings

| Field | What to write |
|---|---|
| Time | When the event happened, including time zone |
| Event | Sign-in, application change or mailbox access |
| Actor | User or application identity |
| Source IP | IP address, if available |
| Evidence | Event details or correlation ID |
| Assessment | Expected, suspicious or not clear |
| Next step | What you would check next |

**Result:** Not recorded. No query output has been shared yet.

## 6. Lab progress

- [x] Set the lab goal.
- [x] Prepared a query to check sign-in logs.
- [x] Prepared a query to review repeated application sign-ins.
- [x] Prepared a query to review application changes.
- [x] Prepared a query to review mailbox access.
- [x] Prepared a query to build a partial event timeline.
- [ ] Run the queries using approved test data.
- [ ] Save query results and screenshots.
- [ ] Check the table and field names in the workspace.
- [ ] Record false alerts and missing log data.
- [ ] Write the final investigation findings.

## 7. What a SOC analyst should do if the activity is confirmed

1. Save the sign-in, audit and mailbox logs.
2. Find the affected applications and their permissions.
3. Work with the application owner to change or revoke exposed credentials.
4. Check for new secrets, certificates, owners and permissions.
5. Review mailbox and other cloud activity.
6. Keep watching for more unusual activity after the credentials are changed.

These are suggested response steps. No production system was changed as part of this lab.

## 8. Lab conclusion

We have prepared a set of Microsoft Sentinel queries for an Ivanti-style cloud credential incident. They cover application sign-ins, application changes, mailbox access and a partial event timeline.

**We cannot yet say whether the queries found suspicious activity.** We need to run them on approved test data and record the results first.

## References

- Microsoft Security Research — Ivanti integration credential campaign:  
  https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/
- Ivanti — IT Service Management Security Incident:  
  https://hub.ivanti.com/s/article/Ivanti-IT-Service-Management-Security-Incident?language=en_US
- Microsoft Learn — Microsoft Entra sign-in logs:  
  https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-ins
- Microsoft Learn — Audit logs:  
  https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-audit-logs

## Reproducible Exercise — Synthetic Entra Sign-in and Audit Events

The earlier workspace queries depend on tenant tables and connector schemas. Run this self-contained query first to practise correlation logic without connecting a real tenant. The events are fictional.

```kusto
let Signins = datatable(TimeGenerated:datetime, AppName:string, ServicePrincipal:string, IPAddress:string, Result:string)
[
 datetime(2026-12-25T09:00:00Z), "ITSM-Connector", "spn-itsm-01", "203.0.113.50", "Success",
 datetime(2026-12-25T09:05:00Z), "ITSM-Connector", "spn-itsm-01", "203.0.113.50", "Success",
 datetime(2026-12-25T09:10:00Z), "ITSM-Connector", "spn-itsm-01", "198.51.100.90", "Success",
 datetime(2026-12-25T09:20:00Z), "Payroll-App", "spn-pay-02", "192.0.2.20", "Success"
];
let AppChanges = datatable(ChangeTime:datetime, AppName:string, Operation:string, Actor:string, ChangeResult:string)
[
 datetime(2026-12-25T09:12:00Z), "ITSM-Connector", "Add service principal credentials", "admin-lab", "Success"
];
Signins
| join kind=leftouter AppChanges on AppName
| project SignInTime=TimeGenerated, ChangeTime, AppName, ServicePrincipal,
          IPAddress, SignInResult=Result, Operation, Actor, ChangeResult
| order by SignInTime asc
```

**Expected synthetic result:** Four sign-in rows appear. The ITSM connector has activity from two source IPs, and the joined data shows a successful credential-add operation at 09:12 UTC. The sequence merits review but does not prove credential theft or mailbox access.

**Evidence to save:** Query output, identified source-IP change, and one benign explanation to test (for example, approved vendor egress or a planned integration change).
