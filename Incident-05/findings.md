# Incident 05 — Queensland Health MAPLE Third-Party Platform Breach

> **Incident ID:** TL-2026-006  
> **Incident period:** 7–10 December 2026  
> **Organisation:** Queensland Health  
> **Industry:** Healthcare / Government  
> **Report type:** Public-source incident analysis from a SOC Analyst perspective

## Executive summary

Queensland Health reported a cybersecurity breach involving MAPLE, a third-party platform used for licensing and regulatory compliance functions.

The department said an unauthorised user accessed the platform between 7 and 10 December 2026. Early advice from the provider indicated that 28,965 individuals and 6,841 businesses were affected.

The information reported as accessed included names, dates of birth, addresses, phone numbers, email addresses and licence details.

Queensland Health stated that there was no evidence its own network had been breached and that no patient or clinical records had been accessed.

The technical access method, the identity of the unauthorised user and the exact data extraction method were not disclosed in the public statement reviewed.

**Main SOC lesson:** A third-party platform can hold sensitive information for a government department. Security teams need clear visibility of supplier access, data flows, incident escalation and evidence from vendor systems.

## 1. What happened?

MAPLE supports Queensland Health's licensing and regulatory compliance functions under public health legislation. The department's examples include radiation safety, tobacco and other smoking products, medicines and poisons, and food.

Queensland Health reported that an unauthorised user accessed the system between 7 and 10 December 2026.

The department said early advice indicated that the incident affected:

- 28,965 individuals.
- 6,841 businesses.

The information reported as accessed included:

- Names.
- Dates of birth.
- Residential addresses.
- Phone numbers.
- Email addresses.
- Licence details.

Queensland Health said there was no evidence that its own network had been breached and no patient or clinical records had been accessed.

## 2. Publicly reported timeline

| Date | Publicly reported event |
|---|---|
| 7–10 December 2026 | An unauthorised user accessed the MAPLE system, according to Queensland Health. |
| 22 December 2026 | Queensland Health publicly disclosed the incident and said affected users were being notified. |
| 22 December 2026 | The department said its initial low-level assessment had been revised after further information. |

This timeline is based on the department's public statement. It is not an internal forensic timeline and does not identify the first point of access.

## 3. What is known and what remains unknown?

| Topic | Current assessment |
|---|---|
| Unauthorised access to MAPLE | Confirmed by Queensland Health |
| Incident window | 7–10 December 2026 |
| Individuals affected | Early advice identified 28,965 individuals |
| Businesses affected | Early advice identified 6,841 businesses |
| Information accessed | Names, dates of birth, addresses, phone numbers, emails and licence details |
| Initial access method | Not disclosed in the public statement reviewed |
| Compromised account or vulnerability | Not identified in the public statement reviewed |
| Threat actor | Not identified |
| Data extraction method | Not disclosed |
| Queensland Health network breach | No evidence reported by the department |
| Patient or clinical records | Department stated none were accessed |
| Supplier identity | Not named in the public statement reviewed |

Do not describe this as a breach of the Queensland Health clinical network. The department specifically stated that it had found no evidence of such a network breach or access to patient or clinical records.

## 4. Why this incident matters

Government departments often use external platforms to support licensing, compliance, payments, document handling and other business functions.

A third-party platform may store personal information even when it is separate from the department's core network. This means a supplier incident can create a serious privacy impact without evidence that the department's internal network or clinical systems were compromised.

Security teams should understand:

- Which suppliers store or process personal information.
- What data each supplier can access.
- Which supplier identities and administrators have access.
- What audit logs the supplier can provide.
- How quickly a supplier must report suspicious activity.
- How the department can verify the scope of an incident.
- Who coordinates privacy notifications and customer support.

## 5. SOC investigation approach

The public statement does not describe the technical attack path. The steps below are a defensive investigation plan, not a reconstruction of the MAPLE incident.

**Step 1 — Confirm the affected service and data**

Identify the supplier, platform owner, business process and data categories involved. Confirm which records and user groups are in scope using approved supplier evidence.

**Step 2 — Request supplier-side evidence**

Through the approved incident-response and vendor-management process, request the incident timeline, affected accounts, authentication records, administrative activity, data access and export logs, containment actions and evidence supporting the reported scope.

**Step 3 — Review identity and administrative activity**

Where logs are available, review unusual sign-ins, new accounts, privilege changes, suspicious administrator sessions, failed authentication patterns and changes to access policies.

**Step 4 — Review data access and exports**

Investigate unusual searches, bulk record access, downloads, exports and changes to data-sharing settings. Compare the activity with normal platform usage and the supplier's expected business processes.

**Step 5 — Check connected systems separately**

Review whether the supplier platform has integrations with departmental systems. Confirm the permissions and data exchanged. Do not assume that access to MAPLE means access to the Queensland Health network.

**Step 6 — Assess privacy and operational impact**

Coordinate with privacy, legal, business owners and the supplier to confirm the affected data, notification requirements and any follow-up support for individuals and businesses.

**Step 7 — Contain and monitor**

Use approved procedures to restrict suspicious supplier access, rotate or revoke credentials if required, review permissions and monitor connected services after recovery. Preserve evidence before making changes where possible.

## 6. Security controls to review

These are recommended controls to assess. They are not confirmed failures in this incident.

- **Third-party assurance:** Assess supplier security controls, access management, incident response and independent assurance.
- **Least privilege:** Limit supplier accounts and integrations to the minimum data and actions required.
- **Data minimisation:** Avoid storing personal information that is not required for the licensing or compliance process.
- **Strong authentication:** Require multi-factor authentication for privileged and remote access where supported.
- **Audit logging:** Ensure supplier administrative activity, data access and exports are logged and retained.
- **Monitoring and alerting:** Agree on how suspicious supplier activity is detected and escalated.
- **Incident notification:** Define clear notification timelines, evidence-sharing requirements and responsibilities.
- **Access reviews:** Review supplier users, administrators, service accounts and integrations regularly.
- **Incident exercises:** Practise how the department and supplier investigate, contain and communicate a breach together.

## 7. Illustrative investigation queries

The following examples are starting points for an organisation's own authorised Microsoft Sentinel environment. They are not detections for the MAPLE incident. Queensland Health's public statement does not identify Microsoft Sentinel as its monitoring platform, and these queries cannot access the supplier's internal logs.

### Microsoft Sentinel — Entra sign-in review

Use this only if the relevant Entra sign-in data is connected to Sentinel:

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

Review unusual source IP addresses, unfamiliar applications, repeated failures and changes from normal sign-in patterns. A failed sign-in by itself does not prove malicious access.

### Microsoft Sentinel — audit activity review

Use this only if Azure or Entra audit data is available in the workspace:

```kusto
AuditLogs
| where TimeGenerated > ago(7d)
| project TimeGenerated, Category, ActivityDisplayName,
          Result, InitiatedBy, TargetResources
| order by TimeGenerated desc
```

Look for unexpected account, role, application or permission changes. Confirm each event with the system owner.

### Supplier-side evidence

The department may not have direct access to the supplier's platform logs. Request supplier records covering authentication, administrator activity, data access, searches, exports and changes to permissions. Do not treat departmental logs as a substitute for supplier-side evidence.

## 8. MITRE ATT&CK mapping

**No ATT&CK technique is mapped in this report.** The public statement confirms unauthorised access but does not explain the initial access method, the account involved or the actions taken by the user.

Do not infer phishing, valid-account abuse, exploitation or data exfiltration techniques without supporting technical evidence.

## 9. Key lessons

1. A third-party platform can expose personal information even when the department's own network is not reported as breached.
2. Suppliers should provide timely access to relevant audit and incident evidence.
3. Departments need an accurate inventory of supplier-held data and integrations.
4. Least privilege, data minimisation and regular access reviews reduce third-party exposure.
5. Incident severity should be reassessed when new evidence changes the likely impact.
6. Public incident statements may not include enough technical detail to identify the attack method.

## 10. Scope and limitations

This report is an independent analysis based on public reporting, primarily Queensland Health's statement published on 22 December 2026.

I did not access MAPLE, Queensland Health internal systems, supplier logs or affected personal information. The supplier's identity, initial access method, compromised account, data extraction path and threat actor are not established by the public statement reviewed.

The Sentinel queries are illustrative examples. They have not been run against Queensland Health or MAPLE data and do not claim to detect this incident.

## References

- [Queensland Health — Media statement, 22 December 2026](https://www.health.qld.gov.au/newsroom/doh-media-releases/queensland-health-media-statement)
- [Queensland Government — Cyber response and incident updates](https://www.cdsb.qld.gov.au/news/cyber-response)
- [The Guardian — Queensland Health third-party MAPLE breach, 22 December 2026](https://www.theguardian.com/technology/2026/dec/22/australia-cyber-attacks-national-cabinet-protect-yourself-online-albanese-warns)
- [Microsoft Sentinel documentation](https://learn.microsoft.com/azure/sentinel/)
- [Microsoft Entra sign-in logs](https://learn.microsoft.com/entra/identity/monitoring-health/concept-sign-ins)
