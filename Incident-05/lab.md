# Incident 05 — Queensland Health MAPLE: Practical Third-Party Access Investigation Lab

> **Lab type:** Defensive third-party platform and identity investigation  
> **Platform:** Microsoft Sentinel / Microsoft Entra ID, or a local sample dataset  
> **Data:** Synthetic or authorised lab telemetry only  
> **Status:** Planned — add your own query results before marking tasks complete

## Lab objective

Practise how a SOC analyst can review identity events, investigate administrative changes and assess unusual access to a third-party service.

This lab is based on public reporting about the December 2026 Queensland Health MAPLE incident. It does not use MAPLE or Queensland Health internal logs and does not recreate the actual incident.

## Safety rules

- Use synthetic data or a lab tenant that you are authorised to access.
- Do not attempt to access MAPLE or any Queensland Health system.
- Do not use real personal, health or licence information in screenshots or notes.
- Do not disable accounts, revoke production access or change permissions without approval.
- Treat unusual events as leads for investigation, not proof of compromise.

## Step 1 — Check available identity telemetry

In Microsoft Sentinel, confirm whether your workspace receives Microsoft Entra sign-in and audit data.

Look for these tables:

- SigninLogs
- AuditLogs

If a table is not available, record which connector or data source is missing. An empty result does not prove that no suspicious activity occurred.

## Step 2 — Review sign-in activity

Run this query to summarise sign-in activity by user and application:

```kusto
SigninLogs
| where TimeGenerated > ago(7d)
| summarize
    SignInCount = count(),
    FailedCount = countif(ResultType != "0"),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    IPAddresses = make_set(IPAddress, 10)
    by UserPrincipalName, AppDisplayName
| order by FailedCount desc
```

**Questions**

1. Which users and applications show unusual sign-in activity?
2. Are there unfamiliar source IP addresses?
3. Are there repeated failures followed by a successful sign-in?
4. Does the activity match the user's normal role and location?
5. What additional evidence is needed before escalation?

Save the query output or a screenshot with sensitive values removed.

## Step 3 — Review audit events

Run this query to review available audit activity:

```kusto
AuditLogs
| where TimeGenerated > ago(7d)
| project TimeGenerated, Category, ActivityDisplayName,
          Result, InitiatedBy, TargetResources
| order by TimeGenerated desc
```

**Questions**

1. Were any accounts, roles, applications or permissions changed?
2. Which identity initiated the activity?
3. Was the change expected and approved?
4. Is there a matching change request or owner confirmation?

Not every administrative event is suspicious. Confirm the context before escalating.

## Step 4 — Review application and supplier access

If your lab contains application or cloud activity logs, review the available events for:

- Unusual application sign-ins.
- Unexpected administrator activity.
- New or changed application permissions.
- Unusual data searches or bulk reads.
- Downloads or data exports.
- Changes to integration credentials.

The exact tables and fields depend on the data connectors enabled in your lab. Record missing telemetry rather than assuming it exists.

## Step 5 — Build an investigation timeline

Use relevant events from your lab:

| Time (UTC) | User / application | Event | Evidence / analyst note |
|---|---|---|---|
| [time] | [identity] | [sign-in event] | [what you observed] |
| [time] | [application] | [audit or permission event] | [what you observed] |
| [time] | [supplier service] | [data access event] | [what you observed] |

Keep the timeline factual. Separate what the logs show from your interpretation.

## Step 6 — Write an initial assessment

Answer these questions in your lab notes:

1. Which user or application activity needs further review?
2. What normal activity could explain it?
3. Did you identify unexpected administrative or permission changes?
4. Is there evidence of unusual data access or export activity?
5. Which important logs are missing?
6. What supplier-side evidence would help confirm the scope?
7. Which teams should approve containment and notification?

Do not conclude that personal data was accessed based only on an unusual sign-in.

## Step 7 — Draft a safe response plan

- Identify the supplier service and internal business owner.
- Preserve relevant identity and audit logs.
- Request supplier-side authentication, administrator, data access and export records.
- Confirm which data fields and records may be affected.
- Review supplier accounts, integrations and permissions.
- Restrict or rotate access only through an approved process.
- Coordinate privacy, legal, security and business teams.
- Record customer or licence-holder notification actions where required.
- Monitor connected services after recovery.

## Lab progress checklist

- [ ] Confirm SigninLogs is available.
- [ ] Confirm AuditLogs is available.
- [ ] Run the sign-in activity query.
- [ ] Review audit events.
- [ ] Review application or supplier activity if available.
- [ ] Save query outputs or screenshots with sensitive data removed.
- [ ] Build an investigation timeline.
- [ ] List missing supplier-side evidence.
- [ ] Write an initial assessment.
- [ ] Draft a response plan.

## Lab conclusion

Complete this section only after you have run the queries and reviewed the results.

**What I observed:** [Add your actual findings.]

**What remains unclear:** [List the evidence you still need.]

**My assessment:** [State whether the lab evidence supports further investigation. Do not claim a breach unless the evidence supports it.]

**Evidence saved:** [List query outputs, screenshots or sample files.]

## References

- [Queensland Health — Media statement, 22 December 2026](https://www.health.qld.gov.au/newsroom/doh-media-releases/queensland-health-media-statement)
- [Microsoft Sentinel documentation](https://learn.microsoft.com/azure/sentinel/)
- [Microsoft Entra sign-in logs](https://learn.microsoft.com/entra/identity/monitoring-health/concept-sign-ins)

## Reproducible Exercise — Synthetic Third-Party Access Review

Use this self-contained KQL dataset to practise identity and audit correlation without using Queensland Health, MAPLE or real personal information.

```kusto
let Events = datatable(TimeGenerated:datetime, EventType:string, Identity:string, Application:string, Result:string, Detail:string)
[
 datetime(2026-12-25T12:00:00Z), "SignIn", "staff-lab-01", "MAPLE-Portal-Lab", "Success", "Known device sign-in",
 datetime(2026-12-25T12:05:00Z), "SignIn", "staff-lab-01", "MAPLE-Portal-Lab", "Failure", "Invalid password",
 datetime(2026-12-25T12:08:00Z), "Audit", "admin-lab", "MAPLE-Portal-Lab", "Success", "Application permission updated",
 datetime(2026-12-25T12:15:00Z), "DataAccess", "integration-lab", "MAPLE-Portal-Lab", "Success", "Bulk record query - sample event"
];
Events
| order by TimeGenerated asc
```

**Expected synthetic result:** Four events appear in order, including an application permission change and a bulk-query event. The dataset does not prove that personal data was viewed or extracted. In a real investigation, request supplier-side access and export records and validate the data scope with the platform owner.

**Evidence to save:** Timeline screenshot, telemetry-gap list and a short evidence-based assessment.
