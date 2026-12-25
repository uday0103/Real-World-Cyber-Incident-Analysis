# Incident 02 — SOC Investigation Lab

**Incident:** Ivanti Commercial ITSM Cloud Security Incident  
**Incident ID:** TL-2026-003  
**Lab type:** Defensive investigation / query-writing exercise  
**Status:** Queries prepared; execution and validation results not yet supplied.

## Lab objective

Practise a SOC investigation workflow for suspected misuse of customer integration credentials and cloud application identities. The exercise focuses on Microsoft Entra service-principal sign-ins, application credential changes, mailbox access, and event timeline construction.

> **Evidence and safety note:** The queries below were prepared as investigation examples during this exercise. No Sentinel query output, live tenant evidence, or confirmed detection result has been provided. Do not describe these queries as executed, tested, or validated. Use a test tenant or simulated logs only. Do not use real exposed credentials.

## 1. Check service-principal sign-in telemetry

**Purpose:** Confirm whether the Sentinel workspace contains service-principal sign-in events.

```kusto
AADServicePrincipalSignInLogs
| take 10
```

**Expected review:** Check whether the table exists and contains events. An empty result does not prove that no suspicious activity occurred; verify diagnostic settings, connector configuration, table availability, and retention.

**Result:** Not recorded — execution output not supplied.

## 2. Review repeated service-principal sign-ins

**Purpose:** Group sign-in activity by service principal and source IP for triage.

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

**Analyst review points:**
- Unexpected source IPs or locations.
- Repeated authentication failures.
- New or unfamiliar applications/resources.
- Changes from the normal integration pattern.

**Limitations:** A threshold of three attempts is only a triage heuristic. Result-code semantics and field availability should be checked in the workspace schema. An unfamiliar IP or failed sign-in alone is not proof of compromise.

**Result:** Not recorded — execution output not supplied.

## 3. Review application and service-principal changes

**Purpose:** Find potentially sensitive application changes for manual review.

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

**Analyst review points:**
- Client-secret or certificate additions.
- Unexpected application owners.
- Unusual permission or consent changes.
- Initiating identity, target application, result and correlation ID.

**Limitations:** Audit operation names vary. Inspect actual events and expand the query to match the tenant's recorded credential, permission, consent and ownership operations.

**Result:** Not recorded — execution output not supplied.

## 4. Review mailbox access activity

**Purpose:** Identify mailbox search and item-access events for correlation with application identity activity.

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

**Analyst review points:**
- Whether access was performed by a user or application identity.
- Unusual mailbox searches or item access.
- Source IP, user-agent and timing compared with expected integration behaviour.
- Whether the activity aligns with service-principal sign-ins and audit events.

**Limitations:** Confirm that the relevant Microsoft Defender for Cloud Apps / CloudAppEvents data is ingested and that the table's schema contains the projected fields. Mailbox access is not, by itself, proof of exfiltration.

**Result:** Not recorded — execution output not supplied.

## 5. Construct an event timeline

**Purpose:** Combine service-principal sign-ins and selected application changes into a chronological view.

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

**Timeline fields to capture:**

| Field | Record |
|---|---|
| Timestamp | Event date and time, including timezone |
| Event | Sign-in, application change or mailbox activity |
| Actor | User, service principal or application identity |
| Source IP | Origin address, if available |
| Evidence | Relevant event details and correlation ID |
| Assessment | Expected, suspicious or undetermined |
| Follow-up | Validation or response action |

**Limitations:** This is a partial timeline. The query does not include mailbox events and does not perform entity resolution across different log sources. Correlate using tenant, application/service-principal IDs, IP, timestamps and correlation IDs where available. Do not infer causality from time proximity alone.

**Result:** Not recorded — execution output not supplied.

## 6. Investigation workflow completed in this document

- [x] Defined the lab objective and defensive scope.
- [x] Prepared a service-principal telemetry availability check.
- [x] Prepared a service-principal sign-in triage query.
- [x] Prepared an application credential/change review query.
- [x] Prepared a mailbox access review query.
- [x] Prepared a partial chronological timeline query.
- [ ] Execute queries in a test Sentinel workspace or against clearly labelled synthetic logs.
- [ ] Record query outputs and relevant screenshots.
- [ ] Validate table schemas, operation names and connector availability.
- [ ] Document false positives, telemetry gaps and investigation conclusions.
- [ ] Prepare containment recommendations based on observed evidence.

## 7. Preliminary SOC response considerations

If suspicious application credential activity is confirmed in a real tenant:
1. Preserve relevant sign-in, audit, Graph and mailbox evidence.
2. Identify affected application registrations, service principals, permissions and credentials.
3. Coordinate credential rotation or revocation with the application owner and vendor guidance.
4. Review for newly added secrets/certificates, owners, permissions and consent grants.
5. Investigate mailbox and other cloud-resource access within the affected identity's permission scope.
6. Continue monitoring after containment and document any remaining token/session exposure.

These are general response considerations, not actions performed in a production environment.

## 8. Lab conclusion

This exercise prepared a Microsoft Sentinel investigation sequence for a third-party SaaS integration credential exposure scenario. It covers identity sign-ins, application changes, mailbox access and timeline construction.

**Current conclusion:** No incident finding can be made from this lab yet because no query results or telemetry evidence have been recorded. The next step is to execute the queries using authorised test data, validate the schemas, and document observed results separately from simulated examples.

## References

- Microsoft Security Research — Ivanti integration credential campaign analysis:  
  https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/
- Ivanti — IT Service Management Security Incident:  
  https://hub.ivanti.com/s/article/Ivanti-IT-Service-Management-Security-Incident?language=en_US
- Microsoft Learn — Microsoft Entra sign-in logs:  
  https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-ins
- Microsoft Learn — Audit logs:  
  https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-audit-logs
