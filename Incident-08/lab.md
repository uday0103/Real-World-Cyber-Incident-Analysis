# Incident 08 — Microsoft Entra Connect Health Metadata Exposure SOC Lab

**Incident ID:** TL-2026-009  
**Scenario:** Follow-on identity monitoring after unauthorised read-only access to tenant metadata  
**Lab status:** Planned — run the queries and record actual results before marking this lab complete.

## 1. Objective

Practise reviewing Microsoft Entra identity activity after a cloud service incident exposed administrator contact details and tenant configuration metadata.

This lab focuses on:
- Interactive administrator sign-ins.
- Non-interactive user sign-ins.
- Service principal sign-ins.
- Directory and application audit events.
- Follow-on phishing and suspicious identity activity.

The lab does not attempt to reproduce the Microsoft Entra Connect Health API vulnerability. Customer tenant logs may not contain the service-side API requests involved in the original exposure.

## 2. Scenario

Use this simulated scenario:

A cloud service provider notifies an organisation that administrator contact details and tenant metadata were accessed through a vulnerability in the provider's service. The provider reports read-only access and no unauthorised configuration changes.

The SOC team must review available tenant logs for suspicious follow-on activity and document any visibility gaps.

These are simulated investigation conditions, not claims about a specific affected tenant.

## 3. Requirements

- Microsoft Sentinel workspace.
- Microsoft Entra ID data connector configured.
- Available tables may include:
  - `SigninLogs`
  - `AADNonInteractiveUserSignInLogs`
  - `AADServicePrincipalSignInLogs`
  - `AuditLogs`

Microsoft documents these tables and their data sources in the Entra ID connector guidance. Availability depends on diagnostic settings, licensing, retention and workspace configuration.

Do not assume every table is enabled.

## 4. Exercise A — Check Available Tables

Run:

```kusto
union withsource=TableName
    (SigninLogs | take 1),
    (AADNonInteractiveUserSignInLogs | take 1),
    (AADServicePrincipalSignInLogs | take 1),
    (AuditLogs | take 1)
| summarize Records=count() by TableName
```

If the union fails because a table is unavailable or has a different schema, query each table separately.

**Record:**
- Tables available:
- Tables missing:
- Earliest retained timestamp:
- Latest retained timestamp:
- Any schema differences:

## 5. Exercise B — Review Administrator Sign-ins

```kusto
SigninLogs
| where TimeGenerated > ago(30d)
| where ResultType == "0"
| project TimeGenerated, UserPrincipalName,
          AppDisplayName, IPAddress,
          Location, DeviceDetail,
          ConditionalAccessStatus
| order by TimeGenerated desc
```

Use authorised account information to filter the results to administrator and technical contact accounts.

**Questions:**
1. Are there sign-ins from unfamiliar IP addresses or locations?
2. Are new devices or applications involved?
3. Did Conditional Access succeed, fail or not apply?
4. Is the activity consistent with the user's normal pattern?

A location or IP difference alone is not proof of compromise. Consider VPNs, mobile networks, travel and normal administrative work.

## 6. Exercise C — Review Non-Interactive Sign-ins

```kusto
AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(30d)
| project TimeGenerated, UserPrincipalName,
          AppDisplayName, IPAddress,
          ResourceDisplayName, ResultType
| order by TimeGenerated desc
```

Look for unexpected application sessions or background activity associated with privileged users.

**Record:**
- User:
- Application:
- Resource:
- Source IP:
- Result:
- Why the event needs or does not need further investigation:

Do not label routine token refresh activity malicious without supporting evidence.

## 7. Exercise D — Review Service Principal Sign-ins

```kusto
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(30d)
| project TimeGenerated, ServicePrincipalName,
          AppId, ResourceDisplayName,
          IPAddress, ResultType,
          ResultDescription
| order by TimeGenerated desc
```

Investigate:
- Applications that are not recognised by the team.
- New or unexpected source IP addresses.
- Access to resources outside the application's normal purpose.
- Failed sign-ins followed by successful activity.
- Service principal activity outside normal operating periods.

**Record:**
- Application / service principal:
- App ID:
- Resource:
- Source IP:
- Result:
- Baseline comparison:

## 8. Exercise E — Review Directory and Application Audit Events

```kusto
AuditLogs
| where TimeGenerated > ago(30d)
| project TimeGenerated, ActivityDisplayName,
          Category, Result, InitiatedBy,
          TargetResources, CorrelationId
| order by TimeGenerated desc
```

Review events involving:
- Privileged role assignments.
- Application consent and permission changes.
- Service principal credential additions.
- User and group changes.
- Authentication-method changes.

Use the actual activity names and target objects in your tenant. Do not assume the query identifies every security-relevant event without further filtering.

## 9. Exercise F — Review Follow-on Phishing

If authorised email security telemetry is available, review messages sent to administrator and technical contact accounts after the notification period.

Look for:
- Messages referencing Entra Connect, synchronisation failures or tenant configuration.
- Unexpected links to sign-in pages.
- Requests to re-authenticate or approve an application.
- Sender impersonation and lookalike domains.
- Authentication activity following a suspicious message.

Preserve the email headers and message evidence according to your organisation's process.

## 10. Exercise G — Build a Timeline

Use actual lab events:

| Time (UTC) | Source | Identity / App | Event | Assessment |
|---|---|---|---|---|
| | SigninLogs | | Interactive sign-in | |
| | Non-interactive sign-ins | | Background sign-in | |
| | Service principal logs | | Application sign-in | |
| | AuditLogs | | Directory or app change | |
| | Email security | | Suspected phishing | |

Correlate by user, app ID, source IP, target resource and timestamp where possible.

## 11. Exercise H — Write a SOC Assessment

Answer using only collected evidence:

1. Were unusual administrator sign-ins observed?
2. Were unexpected non-interactive sessions observed?
3. Were unusual service principal sign-ins observed?
4. Were unexpected role, app or credential changes observed?
5. Was there evidence of targeted phishing?
6. Which logs were unavailable?
7. Can the available customer logs confirm or disprove the original service-side API access?

For question 7, the expected limitation is important: customer-side Entra logs do not necessarily record the API requests made inside Microsoft's Connect Health service.

Use one of these conclusions:
- **Confirmed in lab:** supported by collected events.
- **Suspicious, needs validation:** unusual activity exists but is not conclusive.
- **Not observed:** no supporting event was found in available data.
- **Unable to assess:** required telemetry is unavailable.

## 12. Recommended Customer Response

For a real incident:
- Verify the advisory directly in Azure Service Health.
- Notify the SOC, IT operations and affected technical contacts.
- Review Entra sign-in and audit logs.
- Ensure privileged users use phishing-resistant MFA.
- Use Privileged Identity Management and just-in-time access where available.
- Alert users to targeted phishing referencing tenant details.
- Preserve the vendor notice and investigation timeline.
- Follow Microsoft's customer-specific guidance.

Do not rotate all credentials or change production settings solely because metadata was read. Base any containment action on the vendor's guidance and evidence of separate credential or account compromise.

## 13. Completion Checklist

- [ ] Checked available Entra log tables.
- [ ] Reviewed administrator sign-ins.
- [ ] Reviewed non-interactive sign-ins.
- [ ] Reviewed service principal sign-ins.
- [ ] Reviewed audit events.
- [ ] Reviewed relevant phishing telemetry, if available.
- [ ] Built a timeline using actual events.
- [ ] Documented the service-side visibility limitation.
- [ ] Wrote an evidence-based SOC assessment.

## 14. Results

**Lab execution date:**  
**Environment:**  
**Tables available:**  
**Administrator sign-in findings:**  
**Non-interactive sign-in findings:**  
**Service principal findings:**  
**Audit findings:**  
**Phishing findings:**  
**Evidence screenshots / exports:**  
**Conclusion:**  
**Next improvement:**

Do not mark this lab complete until queries have been run and actual results have been recorded. This exercise does not access Microsoft's internal service telemetry or any affected tenant's confidential data.

## References

- [Incident 08 findings report — Microsoft Entra Connect Health metadata exposure](https://github.com/uday0103/Real-World-Cyber-Incident-Analysis/blob/main/Incident-08/findings.md)
- [Microsoft Entra sign-in logs](https://learn.microsoft.com/entra/identity/monitoring-health/concept-sign-ins)
- [Microsoft Entra audit logs](https://learn.microsoft.com/entra/identity/monitoring-health/concept-audit-logs)
- [Microsoft Sentinel documentation](https://learn.microsoft.com/azure/sentinel/)

## Reproducible Exercise — Synthetic Customer-Side Identity Monitoring

This exercise models customer-side follow-on monitoring only. It cannot detect or reproduce the service-side API vulnerability described in the findings report. Run the self-contained query below without connecting to a real tenant.

```kusto
let Events = datatable(TimeGenerated:datetime, EventType:string, Identity:string, IPAddress:string, Detail:string)
[
 datetime(2026-12-25T15:00:00Z), "AdminSignIn", "admin-lab", "198.51.100.15", "Successful interactive sign-in",
 datetime(2026-12-25T15:10:00Z), "NonInteractiveSignIn", "admin-lab", "203.0.113.15", "Token-based sign-in from new IP",
 datetime(2026-12-25T15:12:00Z), "ServicePrincipalSignIn", "spn-monitor-lab", "203.0.113.15", "Application sign-in",
 datetime(2026-12-25T15:20:00Z), "Audit", "admin-lab", "", "Application owner updated"
];
Events
| order by TimeGenerated asc
```

**Expected synthetic result:** Four customer-side follow-on events appear in order. They are review leads only. They do not establish that the Microsoft service API was exploited; that requires Microsoft service-side evidence not represented in this lab.

**Evidence to save:** Timeline screenshot and a short statement separating provider-side incident facts from customer-side monitoring.
