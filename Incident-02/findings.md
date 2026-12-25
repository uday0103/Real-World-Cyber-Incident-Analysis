# Incident 02 — Ivanti ITSM Cloud Security Incident

**Incident ID:** TL-2026-003  
**Research date:** 25 December 2026  
**Purpose:** Learn how a SOC team can investigate exposed cloud application credentials.

> **Important:** This report uses public information. I did not investigate Ivanti's systems or any customer's Microsoft 365 tenant. I separate facts reported by sources from my own analysis. The investigation was still developing when this report was prepared.

## 1. Summary

In December 2026, Ivanti stopped its commercial IT Service Management (ITSM) cloud service after finding that someone had accessed a database containing credentials shared by customers.

Microsoft linked related activity to a group it tracks as **Storm-3429**. Microsoft reported that the attackers used exposed application credentials connected to Ivanti integrations to access some customer Microsoft Entra ID tenants.

Microsoft also reported that the attackers searched directory information and mailboxes. In some customer environments, they added new credentials to other applications. This could help an attacker keep access.

This case is about exposed third-party credentials and cloud identity security. It should not be called a confirmed zero-day attack. Ivanti said it did not believe a zero-day vulnerability was involved.

## 2. What public sources reported

- Ivanti confirmed that a database containing credentials shared by ITSM customers had been accessed.
- Ivanti stopped its ITSM cloud service while it investigated.
- Microsoft saw sign-ins using application secrets linked to Ivanti integrations from 18 December 2026.
- Microsoft saw requests for information about users, groups, roles, applications and service principals in customer Entra tenants.
- Microsoft saw searches for credential-related information in some mailboxes and access to selected messages.
- In several tenants, Microsoft saw attempts to add new secrets or certificates to other applications. Some of these changes succeeded and were later used to sign in.
- In some environments, the attackers accessed Azure storage account keys and AKS cluster credentials where the application had enough permission.
- Ivanti advised customers to treat credentials stored in ITSM as exposed and rotate them.

These are findings reported by the sources. They do not mean that every action happened in every affected customer environment.

## 3. Reported timeline

| Date (2026) | Reported activity |
|---|---|
| 17 Dec | Ivanti reported the first suspicious activity in its WAZ environment. |
| 18 Dec | Microsoft saw the first successful service-principal sign-in in an affected tenant. |
| 18–21 Dec | Microsoft saw new application credentials added in more than one tenant. |
| 20 Dec | Ivanti found activity in more environments and stopped its cloud ITSM service. |
| 21–22 Dec | Ivanti and Microsoft published security updates and guidance. |

This is a short timeline from public reports. It is not a complete timeline for every customer.

## 4. Why application credentials matter

Companies often connect ITSM tools to email, identity systems and other business applications.

For example, a company may create an application in Microsoft Entra ID and give its client ID, tenant ID and client secret to an ITSM service. The service uses these details to connect to the company's systems.

A **service principal** is the identity an application uses to sign in and access resources.

Important points:
- If an application secret is stolen, someone else may be able to sign in as that application.
- The application can access the data and services allowed by its permissions.
- A user MFA prompt does not normally protect an app-only sign-in in the same way it protects a person signing in.
- Companies should review and rotate credentials shared with third-party services.
- The risk depends on the permissions and settings of each customer environment.

## 5. Reported attack steps

1. **Credential database accessed:** Ivanti confirmed that a database holding customer-shared credentials was accessed.
2. **Application sign-ins:** Microsoft saw sign-ins to customer Entra tenants using secrets linked to Ivanti integrations.
3. **Directory searches:** Microsoft saw requests for information about users, groups, roles and applications.
4. **New credentials added:** Microsoft saw attempts to add secrets or certificates to other applications. Some changes succeeded.
5. **Mailbox searches:** Microsoft saw searches for credential-related information and access to selected messages.
6. **Other cloud resources:** In some tenants, Microsoft saw access to storage keys and AKS credentials.

This list combines activity reported by Microsoft. It does not prove that every step happened in every tenant.

## 6. What a SOC analyst should check

### Sign-in activity
- Review service-principal sign-in logs from 17 December 2026 onward.
- Find applications used to connect Ivanti ITSM to the customer tenant.
- Check sign-in time, source IP, result and target resource.
- Compare the activity with the normal behaviour of the application.
- Do not call a sign-in malicious only because it came from another country or a cloud-hosted IP address.

### Application changes
- Check for new client secrets and certificates.
- Check whether application owners or permissions changed.
- Check who made each change and whether it was approved.
- Review new permission grants and admin consent.

### Mailbox and cloud activity
- Review mailbox searches and message access.
- Check inbox rules, forwarding settings and delegated access.
- Where logs are available, review Azure storage key access, AKS credential requests and Key Vault activity.

### Save the evidence
Keep copies of sign-in logs, audit logs, Microsoft Graph activity and mailbox audit records. Check log retention because older records may no longer be available. Microsoft Graph activity logs are only available if collection was enabled.

## 7. Example detection queries

These queries are starting points for learning. They are not confirmed detections for this incident. Check that the tables and columns exist in your workspace. Adjust the queries to match your data.

### Microsoft Sentinel — repeated application sign-ins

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

**What it does:** Groups application sign-ins by source IP and service principal. It helps an analyst find repeated activity. Three attempts is only a review threshold; it does not prove an attack.

### Microsoft Sentinel — application changes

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

**What it does:** Shows selected application changes for review. The exact operation names may be different in your tenant. Check the events in your own logs.

### Splunk — review application sign-ins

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

**What it does:** Groups sign-in events for review. The index, source type, category and field names depend on how Splunk receives your data. Update them to match your setup.

## 8. MITRE ATT&CK mapping

These are the techniques that may match the activity described in public reports.

| Technique | Simple explanation | Why it may apply |
|---|---|---|
| T1078.004 — Valid Accounts: Cloud Accounts | Using a valid cloud account or application identity. | Exposed application credentials were used to sign in. |
| T1098.001 — Additional Cloud Credentials | Adding another secret or certificate to a cloud application. | Microsoft reported that new application credentials were added in some tenants. |
| T1087.004 — Account Discovery: Cloud Account | Finding users and accounts in a cloud directory. | Microsoft reported searches for Entra directory information. |
| T1526 — Cloud Service Discovery | Finding cloud applications and services. | Microsoft reported searches for applications and service principals. |
| T1114.002 — Remote Email Collection | Collecting email through a remote service. | Microsoft reported mailbox searches and access to selected messages. |

Some mappings need to be checked against the exact activity in each tenant. Do not add malware or ransomware techniques: the public reports used for this analysis do not confirm those actions in this campaign.

Reference: https://attack.mitre.org/

## 9. Response and recovery steps

1. Find all credentials that were shared with Ivanti ITSM.
2. Work with the application owners to rotate or revoke exposed credentials.
3. Review applications for secrets, certificates, owners or permissions that were added without approval.
4. Check mailbox activity and review other credentials that may have been exposed in messages.
5. Give applications only the permissions they need.
6. Use workload identity security controls where supported. Test policy changes before applying them.
7. Follow Ivanti and Microsoft guidance before reconnecting integrations.
8. Continue monitoring after credential rotation. Check whether any existing sessions or tokens may still be active.

These are general response steps. They are not actions taken by me in a live customer system.

## 10. Practical learning exercise

Use a test Microsoft Entra tenant or made-up log data. Do not use real customer credentials or test against a real customer tenant.

- Create sample service-principal sign-in events.
- Create sample audit events for new application secrets or certificates.
- Create sample events for directory searches and mailbox access.
- Run the example queries.
- Record which events the queries find.
- Note normal activity that could create false alerts.
- Write a short timeline and response plan.
- Clearly mark all made-up data as simulated.

**Save as evidence:** sample logs, query output, screenshots, investigation notes and lessons learned.

## 11. Main lessons

- Third-party tools can be part of a company's identity security risk.
- Monitor application identities as well as user accounts.
- User MFA does not protect every application sign-in.
- Too many application permissions can increase the damage from a stolen secret.
- Rotate credentials shared with vendors.
- Keep and review sign-in, audit and mailbox logs.

## 12. Sources

1. Microsoft Security Research, campaign analysis (22 Dec 2026):  
   https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/
2. Ivanti, IT Service Management Security Incident:  
   https://hub.ivanti.com/s/article/Ivanti-IT-Service-Management-Security-Incident?language=en_US
3. NHS England Digital, security alert (22 Dec 2026):  
   https://digital.nhs.uk/cyber-alerts/2026/cc-4928
4. Help Net Security, incident report (23 Dec 2026):  
   https://www.helpnetsecurity.com/2026/12/23/ivanti-cloud-itsm-ai-attack-stolen-credentials/

---

**About this report:** This is my independent learning analysis based on public reports. I did not access Ivanti's internal systems or customer logs. The detection queries are examples and have not been confirmed as tested incident-specific rules.
