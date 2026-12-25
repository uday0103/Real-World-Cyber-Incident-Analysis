# Incident 04 — Yotpo Supply-Chain Incident Affecting Kmart Customer Data

> **Incident ID:** TL-2026-005  
> **Incident period:** December 2026  
> **Organisations:** Yotpo and Kmart Australia  
> **Industry:** Retail / SaaS supplier  
> **Report type:** Public-source incident analysis from a SOC Analyst perspective

## Executive summary

Kmart Australia reported that an unauthorised third party accessed customer information stored on Yotpo, an e-commerce marketing platform used by Kmart to collect and display product reviews.

The information reported as accessed included customer names, email addresses, order numbers and products ordered. Kmart said phone numbers, postal addresses, passwords, payment details and Kmart account information were not accessed.

Yotpo said it became aware of claims about data access on 10 December 2026. It later said external cybersecurity experts had confirmed that the unauthorised access it identified was contained by 14 December.

The public reporting reviewed for this analysis does not explain the technical entry method, the exact systems accessed, the number of affected Kmart customers or whether other customer environments were accessed in the same way.

**Main SOC lesson:** A security incident at a SaaS supplier can expose customer data held outside the retailer's own network. Organisations need visibility into third-party access, data flows and supplier incident notifications.

## 1. What happened?

Kmart used Yotpo to collect and display customer product reviews. Kmart later informed customers that an unauthorised third party had accessed customer information held on Yotpo's platform.

The reported information included:

- Customer names.
- Email addresses.
- Order numbers.
- Products ordered.

Kmart said the following information was not accessed:

- Phone numbers.
- Postal addresses.
- Passwords.
- Payment details.
- Kmart account information.

Yotpo said it became aware of claims about data access on 10 December 2026. It stated that external cybersecurity experts had confirmed containment of the unauthorised access it identified by 14 December. Kmart's customer notification was reported on 19 December.

## 2. Publicly reported timeline

| Date | Publicly reported event |
|---|---|
| 10 December 2026 | Yotpo said it became aware of claims alleging access to its data. |
| 14 December 2026 | Yotpo said external cybersecurity experts had confirmed that the unauthorised access it identified was contained. |
| 19 December 2026 | Kmart's customer data exposure was publicly reported. Kmart described the information involved and advised customers to be alert to suspicious messages. |

This is a public reporting timeline. It does not show when the third party first gained access or how the activity took place.

## 3. What is known and what remains unknown?

| Topic | Current assessment |
|---|---|
| Unauthorised access to Yotpo data | Reported by Yotpo and Kmart |
| Kmart customer data accessed | Names, email addresses, order numbers and products ordered |
| Passwords and payment details | Kmart said these were not accessed |
| Phone numbers and postal addresses | Kmart said these were not accessed |
| Initial access method | Not publicly disclosed in the sources reviewed |
| Specific vulnerability or compromised account | Not publicly established |
| Number of affected Kmart customers | Not stated in the sources reviewed |
| Data extraction details | Yotpo's public statement reported data access; detailed extraction path is not established here |
| Other affected organisations | Public reporting mentioned other Yotpo customers; the full scope is not established by the sources used for this report |
| Containment | Yotpo said the unauthorised access it identified was contained by 14 December |

Do not assume that the supplier's entire platform or every customer tenant was compromised. The public information reviewed does not establish that.

## 4. Why this incident matters

Retailers often use external platforms for product reviews, marketing, loyalty programmes, analytics and customer engagement. These services may process customer information or connect to retailer systems through APIs and other integrations.

This creates a third-party risk: a supplier may hold customer data even when the supplier's systems are outside the retailer's direct network.

A retailer's security team should understand:

- What customer information each supplier receives.
- Why the supplier needs each data field.
- Which integrations and API credentials are active.
- Which supplier accounts can view or export customer data.
- How quickly the supplier notifies customers about a security incident.
- How access can be restricted or revoked during an incident.

## 5. SOC investigation approach

The public sources do not describe the technical attack path. The steps below are a defensive investigation plan, not a reconstruction of Yotpo's internal response.

**Step 1 — Confirm the supplier relationship and data scope**

Identify which business service uses the supplier, what information is shared, which environments are involved and which internal teams own the integration.

**Step 2 — Review supplier access evidence**

Request the supplier's incident timeline and relevant audit records through the approved vendor-management and incident-response process. Ask for the affected systems, accounts, access events, data categories, containment actions and evidence supporting the stated scope.

**Step 3 — Review integration identities and API access**

Check the retailer's own identity and application logs for unusual sign-ins, unexpected token use, new credentials, permission changes or activity from integration identities. Confirm whether API keys or tokens should be rotated or revoked.

**Step 4 — Review data access and export activity**

Where logs are available, investigate unusual bulk reads, exports, downloads, administrative access and changes to data-sharing settings. Compare activity with normal supplier integration behaviour.

**Step 5 — Assess customer impact**

Work with privacy, legal, customer support and the supplier to confirm the data fields involved, affected customer groups, notification requirements and protective advice.

**Step 6 — Contain and recover**

Follow the organisation's incident process to restrict suspicious integration access, rotate credentials where appropriate, review permissions and monitor the service after recovery. Coordinate changes with the supplier to avoid disrupting business services unnecessarily.

## 6. Security controls to review

These are recommended controls to assess. They are not confirmed failures in this incident.

- **Third-party risk management:** Maintain an inventory of suppliers that process customer information and review their security assurance.
- **Data minimisation:** Share only the customer fields needed for the supplier service.
- **Least privilege:** Limit supplier accounts, API tokens and application permissions to the required actions and data.
- **Credential management:** Store API keys securely, rotate them when required and revoke credentials that are no longer needed.
- **Access monitoring:** Review supplier administrative activity, API access, bulk data reads and exports where telemetry is available.
- **Contract and notification requirements:** Define incident notification timelines, evidence-sharing expectations and responsibilities for customer communication.
- **Incident exercises:** Practise how security, privacy, legal, procurement and customer support teams coordinate during a supplier breach.

## 7. Illustrative detection ideas

The examples below show investigation starting points. They are not confirmed detections for this incident and may need changes based on the data available in an organisation.

### Microsoft Sentinel — Entra service principal sign-ins

Use this only if the organisation sends Microsoft Entra service-principal sign-in data to Sentinel.

```kusto
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(7d)
| summarize
    SignInCount = count(),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    IPAddresses = make_set(IPAddress, 10)
    by ServicePrincipalName, AppId, ResourceDisplayName
| order by SignInCount desc
```

Review unfamiliar applications, unusual source IP addresses, unexpected resources and changes from the application's normal pattern. A high sign-in count alone is not proof of misuse.

### Microsoft Sentinel — application and audit changes

If the relevant audit events are available in the tenant, review application credential and permission changes:

```kusto
AuditLogs
| where TimeGenerated > ago(7d)
| where Category =~ "ApplicationManagement"
| project TimeGenerated, ActivityDisplayName,
          Result, InitiatedBy, TargetResources
| order by TimeGenerated desc
```

Check whether the change was expected, who initiated it and whether the application owner approved it.

### Important telemetry limitation

A retailer may not have direct access to a SaaS supplier's internal logs. Entra and retailer-side audit data can help investigate the retailer's own identities and integrations, but they cannot prove what happened inside Yotpo. Request supplier-side evidence through the formal incident process.

## 8. MITRE ATT&CK mapping

**No technique is mapped in this report.** The public sources reviewed confirm unauthorised access to supplier-held data but do not disclose the technical access method, compromised account, exploit or attacker actions needed to support a reliable technique mapping.

Do not infer phishing, valid-account abuse, API token theft or a specific initial-access technique without evidence.

## 9. Key lessons

1. A supplier breach can affect customer information even when the retailer's own network is not reported as compromised.
2. Organisations should know what data each third party can access and why.
3. API credentials and integration permissions need regular review.
4. Supplier-side audit logs are important during an investigation.
5. Customer notification and incident response need coordination across security, privacy, legal and business teams.
6. Public reporting does not always provide enough technical detail to identify the attack method.

## 10. Scope and limitations

This report is an independent analysis based on public reporting. It is not an investigation of Yotpo or Kmart's internal systems.

I did not access internal supplier logs, customer records or private incident-response material. The technical access method, affected account or vulnerability, exact data extraction path and total number of affected customers are not established by the sources reviewed.

The Sentinel queries are illustrative investigation examples. They have not been validated against Yotpo or Kmart telemetry and do not claim to detect this incident.

## References

- [Reuters — Kmart apologises after customers hit by cyberattack, 19 December 2026](https://www.reuters.com/legal/litigation/australian-retailer-kmart-apologises-after-customers-hit-cyberattack-2026-12-19/)
- [ABC News — Retail giant Kmart caught up in Yotpo customer data breach, 19 December 2026](https://www.abc.net.au/news/2026-12-19/kmart-yotpo-data-breach/107519640)
- [Microsoft Sentinel documentation](https://learn.microsoft.com/azure/sentinel/)
- [Microsoft Entra sign-in logs](https://learn.microsoft.com/entra/identity/monitoring-health/concept-sign-ins)
