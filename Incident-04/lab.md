# Incident 04 — Yotpo / Kmart: Practical Third-Party Access Investigation Lab

> **Lab type:** Defensive SaaS and third-party access investigation  
> **Platform:** Microsoft Sentinel / Microsoft Entra ID, or a local sample dataset  
> **Data:** Synthetic or authorised lab telemetry only  
> **Status:** Planned — add your own query results before marking tasks complete

## Lab objective

Practise how a SOC analyst can review application sign-ins, investigate application permission changes and assess unusual data access related to a third-party integration.

This lab is based on public reporting about the December 2026 Yotpo incident affecting Kmart customer information. It does not use Yotpo or Kmart internal logs and does not recreate the actual incident.

## Safety rules

- Use a lab tenant, synthetic data or logs you are authorised to access.
- Do not attempt to access Yotpo, Kmart or any other third-party system.
- Do not use real customer data in screenshots or notes.
- Do not revoke production credentials or change application permissions without approval.
- Treat unusual sign-ins or data access as leads for investigation, not proof of compromise.

## Step 1 — Check available identity telemetry

In Microsoft Sentinel, check whether the workspace receives Microsoft Entra service-principal sign-in and audit data.

Look for these tables:

- AADServicePrincipalSignInLogs
- AuditLogs

If a table is missing, record which connector or data source is not configured. An empty result does not prove that no suspicious activity occurred.

## Step 2 — Review service principal sign-ins

Run this query to summarise application sign-ins over the last seven days:

```kusto
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(7d)
| summarize
    SignInCount = count(),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    IPAddresses = make_set(IPAddress, 10),
    Resources = make_set(ResourceDisplayName, 10)
    by ServicePrincipalName, AppId
| order by SignInCount desc
```

**Questions**

1. Which service principals generated the most sign-ins?
2. Are any applications unfamiliar or no longer in use?
3. Are there source IP addresses or target resources that need explanation?
4. Does the activity match the application's normal business purpose?

Save the query output or a screenshot with sensitive values removed.

## Step 3 — Review application management events

Run this query to review application-related audit events:

```kusto
AuditLogs
| where TimeGenerated > ago(7d)
| where Category =~ "ApplicationManagement"
| project TimeGenerated, ActivityDisplayName,
          Result, InitiatedBy, TargetResources
| order by TimeGenerated desc
```

**Questions**

1. Were any application credentials or permissions added, removed or changed?
2. Which identity initiated each change?
3. Was the change approved and expected?
4. Is there a matching change ticket or application owner confirmation?

Not every application-management event is suspicious. Confirm the context before escalating.

## Step 4 — Review cloud application activity

If your Sentinel workspace has CloudAppEvents, use it to explore available application activity:

```kusto
CloudAppEvents
| where Timestamp > ago(7d)
| project Timestamp, Application, ActionType,
          AccountDisplayName, IPAddress,
          ObjectName, RawEventData
| order by Timestamp desc
```

Review the schema and available fields in your own tenant before using this query. Field availability and event coverage depend on connected products and licensing.

**Questions**

1. Are there unusual downloads, exports or access patterns?
2. Which user or application performed the activity?
3. Does the activity match the user's or integration's normal role?
4. What supplier-side records would you request to confirm the scope?

Retailer-side telemetry cannot establish what happened inside a supplier's platform.

## Step 5 — Build an investigation timeline

Use the events available in your authorised lab:

| Time (UTC) | Application / identity | Event | Evidence / analyst note |
|---|---|---|---|
| [time] | [application] | [sign-in or audit event] | [what you observed] |
| [time] | [application] | [permission or credential change] | [what you observed] |
| [time] | [application] | [data access event] | [what you observed] |

Keep the timeline factual. Separate what the logs show from your interpretation.

## Step 6 — Write an initial assessment

Answer these questions in your lab notes:

1. Which third-party integrations are in scope?
2. What customer data does each integration need?
3. Did you find unusual application sign-ins or permission changes?
4. Is there evidence of unusual data access or export activity?
5. Which important logs are missing?
6. What supplier-side evidence would help confirm the scope?
7. Which teams should approve containment and customer notification?

Do not conclude that data was stolen based only on an unusual sign-in.

## Step 7 — Draft a safe response plan

- Identify the supplier service, business owner and data fields shared.
- Preserve relevant identity, application and audit logs.
- Contact the supplier through the approved security and vendor-management process.
- Request the incident timeline, affected systems, access records, data categories and containment evidence.
- Review API keys, tokens, application permissions and supplier accounts.
- Rotate or revoke credentials only through an approved change process.
- Coordinate customer impact assessment with privacy, legal and customer support teams.
- Monitor integrations after recovery and record follow-up actions.

## Lab progress checklist

- [ ] Confirm service-principal sign-in telemetry is available.
- [ ] Run the service-principal sign-in query.
- [ ] Review application-management audit events.
- [ ] Review cloud application activity if available.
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

- [Microsoft Sentinel documentation](https://learn.microsoft.com/azure/sentinel/)
- [Microsoft Entra sign-in logs](https://learn.microsoft.com/entra/identity/monitoring-health/concept-sign-ins)
- [Reuters — Kmart and Yotpo incident, 19 December 2026](https://www.reuters.com/legal/litigation/australian-retailer-kmart-apologises-after-customers-hit-cyberattack-2026-12-19/)
- [ABC News — Kmart customer data breach, 19 December 2026](https://www.abc.net.au/news/2026-12-19/kmart-yotpo-data-breach/107519640)

## Reproducible Exercise — Synthetic Third-Party Application Events

The production-style queries above require Entra and cloud-app connectors. This self-contained query lets you practise a supplier integration review using fictional events.

```kusto
let Events = datatable(TimeGenerated:datetime, EventType:string, AppName:string, Actor:string, IPAddress:string, Detail:string)
[
 datetime(2026-12-25T11:00:00Z), "ServicePrincipalSignIn", "Yotpo-Connector-Lab", "spn-yotpo-lab", "198.51.100.10", "Routine API sign-in",
 datetime(2026-12-25T11:04:00Z), "ServicePrincipalSignIn", "Yotpo-Connector-Lab", "spn-yotpo-lab", "203.0.113.90", "Sign-in from different egress IP",
 datetime(2026-12-25T11:06:00Z), "ApplicationAudit", "Yotpo-Connector-Lab", "admin-lab", "", "Credential added",
 datetime(2026-12-25T11:12:00Z), "CloudActivity", "Yotpo-Connector-Lab", "spn-yotpo-lab", "203.0.113.90", "Bulk customer-record read event"
];
Events
| order by TimeGenerated asc
```

**Expected synthetic result:** Four events appear. The changed egress IP, credential addition and bulk-read event form a sequence to investigate. They do not establish that a real supplier or retailer experienced these events. Customer-side logs cannot prove what happened inside the supplier platform.

**Evidence to save:** Timeline screenshot and a list of supplier-side evidence to request (vendor audit logs, affected data categories, access/export records and containment timeline).
