# Incident 02 — Ivanti Commercial ITSM Cloud Security Incident

**Incident ID:** TL-2026-003  
**Research date:** 25 December 2026  
**Scope:** Independent SOC-oriented analysis based on public reporting and vendor / Microsoft guidance.

> **Evidence note:** This report is a public-source analysis. It is not an investigation of Ivanti or any customer tenant. Confirmed observations, analyst interpretation, and lab exercises are separated below. The campaign remains under investigation; details may change.

## 1. Executive summary

In December 2026, Ivanti suspended its commercial IT Service Management (ITSM) cloud environments after confirming that a database containing credentials customers had shared with ITSM was accessed. Microsoft tracked related activity as **Storm-3429**. Microsoft reported that the actor used exposed application credentials associated with Ivanti integrations to sign in to customer Microsoft Entra ID tenants, perform Microsoft Graph reconnaissance, search selected mailboxes, and, in some tenants, add credentials to other applications for continued access.

This is a third-party credential-exposure and cloud identity incident. It should not be described as a confirmed zero-day exploitation event: Ivanti said it did not believe a zero-day vulnerability was involved in the campaign.

## 2. What is confirmed in public sources?

- Ivanti confirmed access to a database containing credentials customers shared with Ivanti ITSM and suspended its ITSM cloud environments while investigating.
- Microsoft observed service-principal sign-ins using client secrets associated with Ivanti integrations beginning 18 December 2026.
- Microsoft observed Microsoft Graph reconnaissance, including queries for users, groups, directory roles, applications, service principals and, where permissions allowed, managed devices.
- Microsoft observed mailbox searches for credential-related terms and retrieval of selected messages.
- In multiple tenants, Microsoft observed attempts to add client secrets or certificates to other applications; some additions succeeded and were later used to sign in.
- In some environments, where permissions allowed, the actor accessed Azure storage account keys and AKS cluster credentials.
- Ivanti reported that credentials stored in ITSM should be considered compromised and rotated. It also reported customer attempts to use harvested credentials.

Sources: Microsoft Security Research (22 Dec 2026); Ivanti security incident advisory; NHS England Digital alert (22 Dec 2026).

## 3. High-level timeline

| Date (2026) | Publicly reported event |
|---|---|
| 17 Dec | Ivanti reported first suspicious activity in its WAZ environment. |
| 18 Dec | Microsoft observed the earliest successful service-principal sign-in in an affected tenant. |
| 18–21 Dec | Microsoft observed credential additions to other applications in multiple tenants. |
| 20 Dec | Ivanti observed activity in additional environments and suspended cloud ITSM service. |
| 21–22 Dec | Ivanti published its advisory and updated credential-rotation guidance; Microsoft published campaign analysis. |

Timeline is based on vendor and Microsoft reporting; it is not a complete incident chronology for every affected customer.

## 4. Technical context: why integration credentials matter

ITSM platforms commonly integrate with identity, email, endpoint management and business applications. A customer may register an application in its own Microsoft Entra tenant and provide its client ID, tenant ID and client secret to the SaaS platform.

A service principal can authenticate as an application rather than as an interactive user. Application-permission sign-ins do not produce a user MFA prompt. The application can access resources within the permissions granted to it. Therefore:
- A compromised client secret can allow app-only authentication.
- Broad application permissions can increase the impact.
- User-focused MFA controls do not, by themselves, protect app-only service-principal sign-ins.
- The customer tenant owner must review and rotate credentials for applications registered in that tenant.

Do not assume every integration had the same permissions or exposure. Actual access depends on each tenant's configuration.

## 5. Attack-chain analysis

1. **Credential exposure:** Ivanti confirmed access to a database holding customer-shared credentials.
2. **Cloud identity access:** Microsoft observed sign-ins to customer Entra tenants using client secrets associated with Ivanti applications.
3. **Discovery:** Microsoft Graph requests enumerated tenant users, groups, roles, applications, service principals and, where permitted, devices.
4. **Persistence attempts:** The actor attempted to add secrets and certificates to other applications/service principals. Microsoft confirmed successful changes in multiple tenants.
5. **Collection:** The actor searched mailboxes for credential-related terms and retrieved selected messages.
6. **Additional cloud access:** In some tenants with relevant permissions, Microsoft observed access to storage account keys and AKS cluster credentials.

This is a synthesis of Microsoft-observed activity, not a claim that every stage occurred in every customer tenant.

## 6. SOC investigation priorities

### Identity and application telemetry
- Review Entra service-principal sign-in logs from 17 December 2026 onward.
- Identify Ivanti-related enterprise applications and customer-created app registrations used for ITSM integrations.
- Compare source IPs, sign-in outcomes, resources and timestamps with expected integration behaviour.
- Investigate repeated failed client-secret attempts across multiple applications, including errors for invalid or expired secrets.
- Do not treat a foreign IP address, cloud-hosted IP, or scripted user-agent alone as proof of compromise.

### Audit and Microsoft Graph telemetry
- Review Entra audit logs for newly added client secrets, certificates, owners, app-role assignments and consent grants.
- Review Microsoft Graph activity logs for unusual directory enumeration and mailbox search/retrieval.
- Review Exchange mailbox audit records, including MailItemsAccessed, and inspect inbox rules, forwarding and delegated permissions.
- Where applicable, review Azure Activity logs, Storage account key operations, AKS credential requests and Key Vault access attempts.

### Evidence preservation
Export relevant Entra sign-in and audit logs, Microsoft Graph activity logs, Microsoft Purview audit records and Exchange mailbox audit data before retention windows expire. Microsoft notes that Entra sign-in log retention varies by licence; Graph activity logs are available only from the time diagnostic collection was enabled.

## 7. Illustrative detection logic

The queries below are **starting points for a lab**, not guaranteed detections. Validate table names, columns, ingestion, retention and normal application behaviour in the target tenant. Microsoft publishes more complete hunting queries in its campaign analysis.

### Microsoft Sentinel / Log Analytics — suspicious service-principal sign-ins

```kusto
AADServicePrincipalSignInLogs
| where TimeGenerated >= datetime(2026-12-17)
| summarize
    Attempts = count(),
    Successes = countif(ResultType == "0"),
    Applications = make_set(AppDisplayName, 20),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated)
  by IPAddress, ServicePrincipalName
| where Attempts >= 3
| order by Attempts desc
```

**Purpose:** identify repeated service-principal authentication activity for triage. This query is intentionally broad; it does not establish maliciousness or correlate across all applications by source IP. Confirm the schema and result-code semantics in your workspace.

### Microsoft Sentinel — application credential changes

```kusto
AuditLogs
| where TimeGenerated >= datetime(2026-12-17)
| where OperationName has_any (
    "Add service principal credentials",
    "Update application",
    "Add app role assignment"
)
| project TimeGenerated, OperationName, InitiatedBy,
          TargetResources, Result, CorrelationId
| order by TimeGenerated desc
```

**Purpose:** surface application changes for analyst review. Operation names vary; inspect actual audit events and include credential/certificate additions, owners, permissions and consent changes.

### Splunk SPL — service-principal sign-in review

```spl
index=azure sourcetype="azure:monitor:aad"
| search Category="ServicePrincipalSignInLogs"
| eval app=coalesce(AppDisplayName, ResourceDisplayName)
| stats count AS attempts
        earliest(_time) AS first_seen
        latest(_time) AS last_seen
        values(ResultType) AS result_codes
        values(app) AS applications
  BY IPAddress, ServicePrincipalName
| where attempts >= 3
| convert ctime(first_seen) ctime(last_seen)
| sort - attempts
```

**Purpose:** illustrative aggregation only. Adapt the sourcetype, event category and field names to the actual Splunk add-on and data model. Confirm whether successful/failed outcomes are represented by ResultType or another field.

## 8. MITRE ATT&CK mapping — provisional

| Technique | Why it may apply | Confidence / boundary |
|---|---|---|
| T1078.004 — Valid Accounts: Cloud Accounts | Stolen application credentials were used for cloud service-principal authentication. | High for cloud-account credential abuse; map the exact application identity carefully. |
| T1098.001 — Additional Cloud Credentials | Microsoft observed secrets/certificates added to other applications or service principals. | High where successful credential additions were observed. |
| T1087.004 — Account Discovery: Cloud Account | Microsoft Graph was used to enumerate users and cloud directory information. | High for reported discovery activity. |
| T1526 — Cloud Service Discovery | Applications, service principals and cloud resources were enumerated. | Candidate mapping; retain only where the observed actions meet the technique definition. |
| T1114.002 — Remote Email Collection | Microsoft reported mailbox searches and retrieval of selected messages through cloud APIs. | Candidate mapping; confirm exact technique fit against the observed collection method. |

Mapping reference: https://attack.mitre.org/  
Do not add techniques for malware execution, ransomware, or endpoint compromise: the public reporting cited here does not establish those actions in this campaign.

## 9. Containment and remediation priorities

1. Identify all credentials shared with Ivanti ITSM and rotate them, prioritising email/collaboration and identity integrations.
2. Disable affected service-principal sign-in where necessary to stop new token issuance; preserve the application configuration and evidence rather than deleting it immediately.
3. Review all applications in the tenant for unauthorised secrets, certificates, owners, permissions and consent grants—not only applications named Ivanti.
4. Review mailbox access and rotate additional credentials that may have been exposed in accessed messages.
5. Reduce application permissions to the minimum required; scope mailbox access to specific mailboxes where possible.
6. Consider Conditional Access for workload identities for supported single-tenant applications, after validating expected source IPs and testing in report-only mode.
7. Confirm the vendor has addressed the exposure before restoring integrations; continue monitoring after credential rotation because previously issued tokens may remain valid until expiry.

Follow current Ivanti and Microsoft guidance before making production changes.

## 10. Practical lab exercise

Use a test Microsoft Entra tenant or synthetic log dataset. Do not test against real customer tenants or use real exposed credentials.

- Create synthetic service-principal sign-in events with normal and unusual source IP patterns.
- Create synthetic audit events for app secret/certificate additions.
- Create Graph activity events for directory enumeration and mailbox search.
- Run the detection queries and document expected matches, false positives and missing telemetry.
- Write a short incident timeline and recommend containment actions.
- Record which logs were unavailable and how that affects confidence.

**Evidence to capture:** sample synthetic events, query output, triage notes, limitations and remediation checklist. Label all lab data as simulated.

## 11. Key lessons for SOC teams

- SaaS integrations are part of the organisation's identity attack surface.
- Service principals and workload identities need monitoring alongside human accounts.
- MFA for users does not protect every app-only authentication flow.
- Excessive application permissions can turn a single exposed secret into broad data access.
- Credential rotation must include secrets stored by third parties and credentials discovered in accessed mailboxes.
- Audit logs and Graph activity logs are essential for understanding what an application identity accessed.

## 12. Sources

1. Microsoft Security Research, “Storm-3429 uses AOFs and targets Ivanti integration credentials for Microsoft Graph reconnaissance and mailbox access” (22 Dec 2026):  
   https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/
2. Ivanti, “Ivanti IT Service Management Security Incident”:  
   https://hub.ivanti.com/s/article/Ivanti-IT-Service-Management-Security-Incident?language=en_US
3. NHS England Digital, “Customers Breached Following Ivanti IT Service Management (ITSM) Cloud Breach” (22 Dec 2026):  
   https://digital.nhs.uk/cyber-alerts/2026/cc-4928
4. Help Net Security, “AI-driven attack forces Ivanti to shut down its cloud ITSM platform” (23 Dec 2026):  
   https://www.helpnetsecurity.com/2026/12/23/ivanti-cloud-itsm-ai-attack-stolen-credentials/

---
**Analyst scope statement:** This document is an independent learning analysis based on public reporting. It does not claim access to Ivanti internal systems or affected customer telemetry. Confirmed public observations are distinguished from analyst hypotheses and simulated lab work.
