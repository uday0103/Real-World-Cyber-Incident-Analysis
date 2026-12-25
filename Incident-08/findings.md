# Incident 08 — Microsoft Entra Connect Health Tenant Metadata Exposure

**Incident ID:** TL-2026-009  
**Organisation:** Microsoft and affected Microsoft Entra tenants  
**Incident date range:** 23 July–19 November 2026 (vulnerability exposure and remediation dates reported by Microsoft)  
**Customer notification:** 20–21 November 2026  
**Sector:** Cloud identity / Enterprise IT  
**Incident type:** Cloud service vulnerability; unauthorised read-only access to tenant metadata  
**Status:** Independent analysis based on Microsoft's customer notification as reproduced by reporting and CERT-EU

## 1. Executive Summary

Microsoft notified affected customers that attackers exploited a vulnerability in the Microsoft Entra Connect Health API. The flaw allowed unauthorised read-only access to tenant-level contact and configuration metadata.

The information included administrator and technical contact email addresses, tenant identifiers and names, regional information, Entra licensing tier, directory synchronisation status and Connect Health onboarding status. The API also returned an expired certificate that had previously been used by Connect Health.

Microsoft said it found no unauthorised configuration changes. It also stated that passwords, password hashes, authentication tokens, valid cryptographic keys, on-premises server and Active Directory topology details, and Azure subscription information were not exposed.

The main defensive concern is follow-on targeting. Knowing real administrator email addresses and details about a tenant can make phishing and social-engineering messages more convincing.

## 2. What Is Microsoft Entra Connect Health?

Microsoft Entra Connect Health is a cloud monitoring service for on-premises identity infrastructure. It provides administrators with visibility into health, performance, alerts and synchronisation issues for identity components such as Entra Connect Sync, AD FS and Active Directory Domain Services.

It helps organisations monitor hybrid identity infrastructure. It is not itself the same thing as the Entra ID authentication service.

## 3. What Happened

According to the customer notification reproduced by BleepingComputer:
- The vulnerability was introduced on 23 July 2026.
- Microsoft detected the issue on 9 November 2026.
- Microsoft deployed a server-side fix on 19 November 2026.
- Microsoft concluded its investigation on 20 November 2026.
- Microsoft determined that unauthorised read-only access to tenant-level metadata had occurred and said it found no unauthorised configuration changes.
- Affected customers were notified through Azure Service Health.

The reported issue was in the Entra Connect Health API. Public reporting does not provide a CVE identifier or a complete technical root-cause analysis.

## 4. Information Reportedly Accessed

Microsoft's customer notification listed these categories:

- Email addresses of tenant technical contacts and administrator accounts.
- Tenant ID, display name and initial domain name.
- Country code and regional information.
- Microsoft Entra licence tier.
- Directory synchronisation status and last synchronisation timestamp.
- Connect Health onboarding status.
- An expired certificate previously used to register Connect Health agents with a Microsoft internal service that had been decommissioned in late 2024.

Microsoft said the expired certificate was no longer in use.

## 5. Information Microsoft Said Was Not Exposed

Microsoft stated that the incident did not expose:
- User passwords or password hashes.
- Authentication tokens.
- Valid cryptographic keys.
- On-premises server or Active Directory topology details.
- Azure subscription information.

Microsoft also said it found no unauthorised configuration changes.

Do not describe this event as an administrator account takeover, mailbox compromise, password leak or tenant configuration compromise. Those claims are not supported by the published notification.

## 6. Timeline

| Date | Reported event |
|---|---|
| 23 July 2026 | Vulnerability introduced into the Entra Connect Health API. |
| 9 November 2026 | Microsoft detected the vulnerability. |
| 19 November 2026 | Microsoft deployed a server-side fix. |
| 20 November 2026 | Microsoft concluded its investigation and confirmed unauthorised read-only access. |
| 20–21 November 2026 | Microsoft began notifying affected customers through Azure Service Health. |

## 7. Scope and Impact

Microsoft has not publicly disclosed the total number of affected tenants or the identity of the attackers.

The confirmed impact described in the notification is read-only access to tenant contact and configuration metadata. The exposed information could help an attacker identify administrators, understand aspects of a tenant's identity setup and create more believable targeted phishing messages.

There is no public confirmation in the sources reviewed that attackers used the exposed data in subsequent phishing campaigns or gained access to customer tenants through this incident.

## 8. Security Control Assessment

Public information identifies an API vulnerability and unauthorised read access. It does not establish the full technical cause or prove which internal Microsoft controls failed.

Controls organisations should review after this type of exposure:

1. **Phishing-resistant MFA:** prioritise administrator and technical contact accounts.
2. **Privileged Identity Management:** use just-in-time role activation where available.
3. **Identity monitoring:** review risky sign-ins, unfamiliar devices, unusual locations and authentication changes.
4. **Audit monitoring:** review unexpected changes to users, roles, applications, credentials and authentication methods.
5. **Service principal governance:** review application permissions, credential additions and unusual application sign-ins.
6. **Phishing readiness:** warn technical contacts and administrators about messages referencing tenant names, synchronisation status or Connect Health alerts.
7. **Notification verification:** access Azure Service Health directly rather than following links in unsolicited email.
8. **Supplier incident response:** retain the vendor notice and track any follow-on activity as a separate investigation.

These are recommended customer-side controls, not confirmed failures in the affected tenants.

## 9. SOC Investigation Approach

The incident itself occurred in Microsoft's cloud service. A customer SOC may not have direct access to the service-side API request records that established the original unauthorised reads.

Customer-side investigation should focus on follow-on activity and any unexpected tenant changes.

### A. Review the Microsoft notification
- Confirm whether the tenant received a security advisory in Azure Service Health.
- Preserve the advisory and its affected-tenant details.
- Review Microsoft's recommended actions and the supplied read-only metadata inspection script.
- Remember that a current metadata snapshot does not establish exactly what an attacker accessed in the past.

### B. Review interactive sign-ins
- Check administrator and technical contact sign-ins.
- Investigate unusual IP addresses, devices, locations and authentication patterns.
- Review risk detections and Conditional Access outcomes where available.
- Compare activity with the organisation's normal baseline.

### C. Review non-interactive and service principal activity
- Investigate unusual application sign-ins.
- Review unexpected application consent, permission or credential changes.
- Check for unfamiliar service principals or changes to existing applications.
- Confirm whether the activity is expected and authorised.

### D. Review audit events
- Review changes to privileged roles, authentication methods, users, groups and enterprise applications.
- Look for activity that the organisation cannot explain.
- Correlate timestamps, initiating identity, source IP and target resource.

### E. Monitor for targeted phishing
- Alert technical contacts and privileged users.
- Review suspicious emails that mention tenant names, synchronisation failures or Connect Health alerts.
- Investigate credential-harvesting links and unusual authentication prompts.
- Treat any later sign-in compromise as a separate incident requiring its own evidence.

## 10. Illustrative Microsoft Sentinel KQL

These queries are starting points for checking customer-side identity activity. They do not detect the original Microsoft service-side API vulnerability or prove which metadata was accessed. Validate table availability, retention and field names in your workspace.

### A. Review successful administrator sign-ins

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

Filter the output to the technical contacts and administrator accounts identified in your organisation's authorised records.

### B. Review unusual application sign-ins

```kusto
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(30d)
| project TimeGenerated, ServicePrincipalName,
          AppId, ResourceDisplayName,
          IPAddress, ResultType,
          ResultDescription
| order by TimeGenerated desc
```

Check for unfamiliar applications, unexpected source IPs and unusual resource access. Establish a baseline before alerting.

### C. Review directory and application audit events

```kusto
AuditLogs
| where TimeGenerated > ago(30d)
| project TimeGenerated, ActivityDisplayName,
          Category, Result, InitiatedBy,
          TargetResources, CorrelationId
| order by TimeGenerated desc
```

Prioritise unexpected role assignments, application permission changes, credential additions and authentication-method changes. Adapt filters to the actual audit activity names in your tenant.

### D. Review non-interactive user sign-ins

```kusto
AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(30d)
| project TimeGenerated, UserPrincipalName,
          AppDisplayName, IPAddress,
          ResourceDisplayName, ResultType
| order by TimeGenerated desc
```

Investigate unexpected application sessions and token-related activity in context. A normal token refresh or background sign-in is not, by itself, evidence of compromise.

## 11. MITRE ATT&CK Mapping

No specific ATT&CK technique is assigned in this report.

The public notification confirms exploitation of an API flaw and read-only access to tenant metadata, but does not provide enough technical detail to map the exploit method confidently. Do not infer credential theft, account takeover, persistence or reconnaissance techniques without further evidence.

## 12. Response and Customer Actions

Microsoft stated that it deployed a server-side fix on 19 November 2026 and that customers did not need to install a software update or perform remediation to address the vulnerability itself.

The customer-side actions described in reporting include:
- Notify the SOC, IT operations and technical contacts.
- Review the Connect Health configuration.
- Use Microsoft's read-only script to inspect current metadata values, understanding that these may differ from the values exposed earlier.
- Review Entra audit and sign-in logs for suspicious follow-on activity.
- Ensure privileged accounts use phishing-resistant MFA.
- Use Privileged Identity Management for just-in-time role activation where available.
- Be alert for targeted phishing and social engineering.

## 13. Practical SOC Lab

The companion `lab.md` file contains an investigation exercise using Entra sign-in, audit and service principal logs. It focuses on identifying suspicious follow-on activity after an identity metadata exposure.

The exercise does not claim that the original API exploitation can be detected from customer tenant logs.

## 14. Key Lessons

- Metadata is useful to attackers even when passwords and tokens are not exposed.
- Administrator contact details and tenant configuration can make targeted phishing more convincing.
- Read-only access can still create meaningful security risk.
- Cloud service-side incidents may leave customers with limited visibility into the original exploit activity.
- SOC teams should distinguish the vendor's confirmed impact from customer-side follow-on indicators.
- Current configuration data does not prove what was accessed historically.

## 15. Sources

1. CERT-EU, *Cyber Brief (November 2026)*, section on Microsoft Entra Connect Health: https://cert.europa.eu/publications/threat-intelligence/cb26-12/
2. BleepingComputer, *Microsoft Entra Connect Health flaw exploited to steal tenant data*, 21 November 2026: https://www.bleepingcomputer.com/news/security/microsoft-entra-connect-health-flaw-exploited-to-steal-tenant-data/
3. Microsoft Learn, *What is Microsoft Entra Connect and Connect Health?*: https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/whatis-azure-ad-connect
4. Microsoft Learn, *Send Microsoft Entra ID data to Microsoft Sentinel*: https://learn.microsoft.com/azure/sentinel/connect-azure-active-directory
5. Microsoft Learn, *Microsoft Sentinel data connector reference*: https://learn.microsoft.com/azure/sentinel/data-connectors/microsoft-entra-id

## 16. Scope and Limitations

This is an independent learning report based on public reporting and Microsoft's customer notification as reproduced by BleepingComputer and summarised by CERT-EU. The original customer notification was distributed through Azure Service Health; a public Microsoft incident-specific technical advisory with full root-cause details was not located in the sources reviewed.

The affected tenant count, attacker identity, exact exploit method and full API request history have not been publicly disclosed. This report does not use Microsoft internal logs or affected customer tenant data.

The KQL queries are illustrative customer-side investigation starting points. They have not been run against an affected tenant and cannot independently prove or disprove the original service-side metadata access.
