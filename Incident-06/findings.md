# Incident 06 — Binance Cryptocurrency Theft Following DevOps Endpoint Compromise

**Incident ID:** TL-2026-007  
**Organisation:** Binance  
**Sector:** Cryptocurrency / Financial Services  
**Incident date:** 29 October 2026  
**Public disclosure:** 3 November 2026  
**Incident type:** Endpoint compromise, social engineering, credential misuse and unauthorised wallet transactions  
**Status:** Independent analysis based on public reporting

## 1. Executive Summary

Binance disclosed that attackers compromised employee devices and gained unauthorised access to an internal wallet-signing service. The attackers then used that access to initiate cryptocurrency transactions outside the normal withdrawal process.

Binance described a multi-stage campaign. It included a tampered developer-tool installation, a fake recruitment process that delivered a malicious code repository, misuse of an internal AI tool, stolen engineer credentials and deployment of a container that triggered a malicious script.

The incident is a strong case study in how a developer workstation can become a path into sensitive production operations. Endpoint security, identity controls, secrets management, deployment permissions and transaction authorisation all matter.

This report separates Binance's published findings from defensive analysis. It does not claim access to Binance's internal logs or systems.

## 2. What Happened

Binance's 3 November 2026 report states that attackers obtained unauthorised access to an internal wallet-signing service and used it to initiate transactions outside the normal withdrawal process.

The attack involved multiple stages:
- A Wallet DevOps engineer downloaded a tampered Homebrew installation while trying to install an AI coding tool. Binance said it detected the anomaly, replaced the device and rotated related credentials, but the engineer's role and related team information had been exposed.
- In September, another engineer was approached through a job-recruitment process. A fake interview led the engineer to download a malicious code repository onto a work computer.
- The malicious repository executed code during setup. Binance described obfuscation, replacement of a legitimate development-tool component, command execution and communication with attacker-controlled infrastructure.
- On 20 October, the attacker used the compromised engineer's computer and an internal AI tool to gain access to systems used by two wallet engineers.
- Binance said a container-deployment permission token was present on the Wallet DevOps engineer's computer.
- On 29 October, the attacker accessed another engineer's computer using credentials stolen from the Wallet DevOps engineer, deployed a container and triggered a malicious script.
- The attacker used the resulting access to the wallet-signing service to initiate unauthorised transactions.

Binance also described malicious EIP-7702 authorisations that allowed an attacker-controlled smart contract to obtain partial execution rights over a hot wallet. These on-chain authorisations continued to operate independently of the normal withdrawal infrastructure, so suspending withdrawals alone did not fully stop the transfers.

## 3. Publicly Reported Impact

Binance reported approximately USD 6.34 billion in digital assets affected. Its 3 November update said approximately USD 2.85 billion had been frozen or intercepted, subject to reconciliation and market-price volatility. Binance also said it would absorb the financial impact for affected users.

These figures are Binance's reported values at the time of its initial update. They should not be presented as a final independently audited loss calculation.

## 4. Timeline

| Date | Publicly reported activity |
|---|---|
| June 2026 | A Wallet DevOps engineer downloaded a tampered Homebrew installation. Binance later detected an anomaly, replaced the device and rotated related credentials. |
| September 2026 | A second engineer was targeted through a fake recruitment and interview process and downloaded a malicious code repository. |
| 20 October 2026 | The attacker used the compromised computer and an internal AI tool to gain access to wallet engineers' systems. |
| 29 October 2026 | Stolen credentials were used to access an engineer's computer, deploy a container and trigger a malicious script. Unauthorised wallet transactions followed. |
| 3 November 2026 | Binance published its initial findings and response update. |

## 5. Technology and Security Areas Involved

- **Developer endpoints:** employee workstations used for software development and operational work.
- **Developer tooling and software supply chain:** Homebrew installation and a malicious code repository.
- **Internal AI tooling:** an internal tool was reportedly misused as part of the attack path.
- **Identity and credentials:** stolen engineer credentials and a container-deployment permission token.
- **Container deployment:** deployment access was used during the intrusion.
- **Wallet-signing service:** an internal service capable of authorising outgoing wallet transactions.
- **Multi-Party Computation (MPC):** Binance said the hot-wallet signing design affected the time and process needed to revoke malicious authorisations.
- **EIP-7702:** an Ethereum account-abstraction mechanism that was abused to create malicious delegation authorisations.

## 6. Security Control Assessment

Public reporting confirms that employee endpoints and credentials were compromised and that attackers reached wallet-signing operations. It does not establish every control gap or explain the full internal security architecture.

Controls worth assessing in a similar environment:

1. **Developer endpoint protection:** EDR coverage, tamper protection, application control and detection of unexpected binary replacement.
2. **Software provenance:** trusted download sources, package-signature verification, repository review and controls for developer tools.
3. **Credential protection:** hardware-backed or phishing-resistant MFA, short-lived credentials, secret scanning and secure token storage.
4. **Privileged access:** just-in-time access, least privilege, device-bound access and separation between development and production permissions.
5. **Container deployment:** approval workflows, signed images, deployment audit logs and restrictions on who can deploy to sensitive environments.
6. **Wallet transaction controls:** independent approvals, transaction limits, destination allowlists, behavioural monitoring and emergency revocation procedures.
7. **Internal AI tools:** strong identity boundaries, restricted tool permissions, audit trails and isolation from privileged credentials.

These are defensive recommendations, not confirmed findings that Binance lacked each control.

## 7. SOC Detection and Investigation

A SOC team investigating a similar event should correlate endpoint, identity, deployment and transaction telemetry rather than reviewing each alert in isolation.

### Endpoint telemetry
- Unusual installation or execution of developer tools.
- Unexpected file replacement, rename, deletion or symbolic-link changes.
- Shell activity launched by installers or development tools.
- New outbound connections from developer workstations.
- Execution of scripts or containers outside normal developer workflows.

### Identity and privileged-access telemetry
- Sign-ins from unusual devices or locations.
- Use of one engineer's credentials on another engineer's workstation.
- Access to deployment tokens or secrets outside expected workflows.
- Privilege changes and access to sensitive wallet infrastructure.

### Deployment and wallet telemetry
- Container deployments outside approved change windows.
- New or modified deployment identities.
- Signing requests that do not match normal withdrawal workflows.
- Unusual transaction volume, destinations, velocity or authorisation patterns.
- On-chain permission or delegation changes that remain active after a service shutdown.

### Correlation approach

Build a timeline using the employee device ID, user identity, process tree, file changes, network destinations, token use, container deployment ID, signing-service audit events and blockchain transaction identifiers. Preserve timestamps and original event records.

## 8. Illustrative Microsoft Sentinel / Defender XDR Queries

The following examples are starting points for a lab. They are not Binance-specific detections and have not been tested against Binance telemetry. Table availability and field names depend on the connected data sources.

### A. Review suspicious process activity

```kusto
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("zsh", "bash", "sh", "python", "curl", "wget")
| project Timestamp, DeviceName, AccountName,
          FileName, ProcessCommandLine,
          InitiatingProcessFileName
| order by Timestamp desc
```

### B. Review unexpected developer-tool file changes

```kusto
DeviceFileEvents
| where Timestamp > ago(7d)
| where ActionType in~ ("FileCreated", "FileModified",
                         "FileRenamed", "FileDeleted")
| project Timestamp, DeviceName, InitiatingProcessAccountName,
          ActionType, FileName, FolderPath,
          InitiatingProcessFileName
| order by Timestamp desc
```

### C. Review unusual endpoint network connections

```kusto
DeviceNetworkEvents
| where Timestamp > ago(7d)
| where ActionType == "ConnectionSuccess"
| project Timestamp, DeviceName, InitiatingProcessAccountName,
          InitiatingProcessFileName, RemoteIP,
          RemoteUrl, RemotePort
| order by Timestamp desc
```

### D. Review identity activity for privileged users

```kusto
SigninLogs
| where TimeGenerated > ago(7d)
| where ResultType == "0"
| project TimeGenerated, UserPrincipalName, AppDisplayName,
          IPAddress, Location, DeviceDetail
| order by TimeGenerated desc
```

### E. Review privileged configuration changes

```kusto
AuditLogs
| where TimeGenerated > ago(7d)
| project TimeGenerated, InitiatedBy, ActivityDisplayName,
          TargetResources, Result
| order by TimeGenerated desc
```

For this scenario, a production SOC would also need deployment-platform audit logs, secrets-manager events, wallet-signing service records and transaction authorisation telemetry. Generic endpoint and identity logs cannot independently prove that a wallet transaction was authorised or executed.

## 9. MITRE ATT&CK Mapping

Mappings below are limited to behaviours described in Binance's public report. They are analytical mappings, not a complete attacker profile.

| Tactic / Technique | Mapping | Evidence and confidence |
|---|---|---|
| Initial Access — Supply Chain Compromise | T1195.002 — Compromise Software Supply Chain | Binance described a tampered developer-tool installation. High confidence for the reported behaviour. |
| Execution — User Execution: Malicious File | T1204.002 — Malicious File | An engineer downloaded a malicious code repository that executed during setup. High confidence. |
| Execution — Unix Shell | T1059.004 — Unix Shell | Binance described a malicious script and zsh activity. High confidence for shell execution. |
| Credential Access / Lateral Movement — Valid Accounts | T1078 — Valid Accounts | Stolen engineer credentials were used to access another engineer's computer. High confidence for credential misuse; exact ATT&CK sub-technique is not established. |

Do not infer additional techniques such as credential dumping, persistence or specific malware families unless separate evidence supports them.

## 10. Response and Recovery

Binance reported that it:
- Rebuilt the affected wallet system in a new environment.
- Rebuilt the internal AI tool and strengthened its access controls.
- Replaced affected devices.
- Deactivated credentials and tokens associated with affected engineers.
- Conducted enhanced security analysis of employee devices.
- Improved behavioural anomaly detection and wallet-service risk controls.
- Worked with law enforcement, blockchain intelligence firms and industry partners to trace and freeze assets.
- Engaged independent cybersecurity firms to review the incident.

## 11. Practical SOC Lab

The companion `lab.md` file contains a defensive investigation exercise using endpoint, identity and audit telemetry. The exercise uses a simulated timeline and generic lab data. It does not reproduce Binance's systems or use real credentials, malware or wallet infrastructure.

## 12. Key Lessons

- A developer workstation can be part of the production attack surface.
- A trusted-looking recruitment process can be used to deliver malicious code.
- Rotating credentials after endpoint compromise is important, but responders must also review related identities, permissions, tokens and systems.
- Development and production privileges should be separated.
- Sensitive transaction systems need independent authorisation and monitoring.
- Emergency response plans must account for permissions or authorisations that remain active outside the normal application workflow.

## 13. Sources

1. Binance, *29 October 2026 Binance Security Incident: Initial Findings and Response Update* (3 November 2026): https://www.binance.com/en/blog/community/3229153443759566763
2. Reuters, *Binance hackers used fake job interview in $6.3 billion attack* (3 November 2026; updated 4 November): https://www.reuters.com/world/binance-says-hackers-used-fake-job-interview-compromise-computer-before-63-2026-11-03/
3. CERT-EU, *Cyber Brief 26-12 — November 2026* (1 December 2026): https://www.cert.europa.eu/publications/threat-intelligence/cb26-12
4. MITRE ATT&CK — T1195.002: https://attack.mitre.org/techniques/T1195/002/
5. MITRE ATT&CK — T1204.002: https://attack.mitre.org/techniques/T1204/002/
6. MITRE ATT&CK — T1059.004: https://attack.mitre.org/techniques/T1059/004/
7. MITRE ATT&CK — T1078: https://attack.mitre.org/techniques/T1078/

## 14. Scope and Limitations

This is an independent learning report based on public sources. It is not an internal forensic investigation and does not use Binance logs, endpoint images, source code or wallet records. Binance described its findings as an initial report and said the investigation and independent review were ongoing. Some technical details were intentionally not disclosed.

Detection queries are illustrative starting points. They have not been tested against Binance data and should be validated in a controlled lab before operational use.
