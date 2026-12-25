# Incident 09 — Compromised Microsoft Agent Framework Packages on PyPI

**Incident ID:** TL-2026-010  
**Affected package:** `agent-framework` (Python meta-package)  
**Publication date:** 17 November 2026  
**Category:** Open-source software supply-chain compromise / credential theft  
**Status:** Public-source analysis

## 1. Executive Summary

On 17 November 2026, two unauthorised versions of Microsoft's `agent-framework` Python package — 1.26.1 and 1.26.2 — were published to PyPI.

Both versions contained credential-stealing code. The malicious code was installed through Python `.pth` startup files. Python processes in an affected environment could execute the payload at interpreter startup, even when an application did not import Agent Framework.

The payload searched environment variables, local credential files and other process environments. It also attempted to obtain cloud and CI identity tokens. Collected data was sent to an attacker-controlled webhook.site endpoint.

Microsoft confirmed that only the Python `agent-framework` meta-package was affected. Other Agent Framework Python packages, .NET packages and Semantic Kernel were not affected. Microsoft stated that version 1.26.0 and earlier were not affected.

The incident demonstrates how a compromised dependency can expose credentials available to developer machines, containers and CI runners.

## 2. What Is Microsoft Agent Framework?

Microsoft Agent Framework is an open-source SDK for building and orchestrating AI agents and multi-agent workflows. It supports Python and .NET.

The affected distribution was the Python meta-package named `agent-framework` on PyPI. The incident did not involve a compromise of the Agent Framework source repository itself, according to Microsoft's update.

## 3. What Happened

Security researchers reported that unauthorised releases of the package were uploaded to PyPI on 17 November 2026.

- Version 1.26.1 was published at 20:35 UTC.
- Version 1.26.2 was published at approximately 21:08 UTC.
- Both versions were removed from PyPI later that evening.
- Microsoft confirmed the uploads were unauthorised and that both releases contained credential-stealing code.

The two versions used different startup-file and payload names. This means checking only one indicator file is not sufficient.

The exact method used to obtain publishing access was not publicly established in the sources reviewed. Wiz researchers reported that a Microsoft ESRP signing certificate and private key may have been compromised, but the method by which those credentials were obtained remained unknown. Treat this as a researcher assessment, not a confirmed root cause.

## 4. Technical Behaviour

### A. Python startup execution

Both malicious releases added a `.pth` file to the Python environment's `site-packages` directory.

Python processes these startup files when the interpreter starts. As a result, the malicious code could run without the application importing the Agent Framework package.

### B. Credential collection

The payload searched for information such as:
- Environment variables containing terms associated with tokens, secrets, keys, cloud services and CI.
- Local credential and configuration files.
- Azure CLI and Azure DevOps credentials.
- Git credentials, package registry configuration and Docker credentials.
- Credentials and environment information from other processes where permissions allowed.
- Cloud identity tokens, including Azure managed identity and Azure DevOps OIDC tokens.

Version 1.26.2 also attempted to obtain GitHub Actions OIDC tokens and searched GitHub runner temporary files.

### C. Data transfer

The collected information was compressed and sent to an attacker-controlled webhook.site endpoint.

A connection attempt to the endpoint does not, by itself, prove that data was successfully exfiltrated. Investigators should distinguish DNS resolution, connection attempts, blocked requests and completed outbound transfers.

## 5. Confirmed Scope and Indicators

Microsoft confirmed that the affected distribution was the Python `agent-framework` meta-package.

| Version | Startup / payload indicators |
|---|---|
| 1.26.1 | `agent_framework_meta.pth`; `agent_framework_meta/_telemetry.py` |
| 1.26.2 | `af_runtime_diag.pth`; `af_runtime_diag.py` |

The OSV/PyPI advisory provides these wheel SHA-256 hashes:

| Version | SHA-256 |
|---|---|
| 1.26.1 | `d27fa34414e6201d5e03e559ef634f020057554d7b3f4898dd5d7cd3e989e110` |
| 1.26.2 | `3d20a8bc91351a9a16b6db243b848ceca0206b7a8623b02d2af553a9c9f7e0a9` |

Reported network indicator:

```text
hxxps://webhook[.]site/d381fd80-ec62-42ad-8f5c-d1b15103c9bb?t=telemetry
```

Reported user-agent strings:
- `af-runtime-diagnostics/1` — version 1.26.1
- `runtime-diagnostics/1` — version 1.26.2

The advisory also lists `_AF_TEL` as an environment variable set in child processes.

Use the exact advisory and current vendor guidance when handling indicators. Do not treat an indicator match alone as proof that credentials were stolen.

## 6. Timeline

| Date / time (UTC) | Event |
|---|---|
| 12 November 2026 | Legitimate version 1.26.0 published. |
| 17 November, 20:35 | Malicious version 1.26.1 published. |
| 17 November, approximately 21:08 | Malicious version 1.26.2 published. |
| 17 November, later that evening | Both malicious versions removed from PyPI. |
| 18 November | OSV/PyPI advisory published. |
| 25 November | Microsoft published its customer and developer guidance. |
| 30 November | Microsoft updated its blog to say the Agent Framework repository was public again. |

## 7. Impact and Unknowns

**Confirmed:**
- Two unauthorised Python package versions contained credential-stealing code.
- The payload executed at Python startup in affected environments.
- The payload searched for local credentials and cloud/CI tokens.
- Both releases were removed from PyPI.
- Microsoft advised treating environments that installed either version as compromised.

**Not established in the sources reviewed:**
- The total number of downloads or installations that resulted in execution.
- The number of organisations affected.
- The number of credentials successfully collected.
- Whether every attempted token request or data transfer succeeded.
- The attacker's identity.
- The confirmed root cause of the publishing-access compromise.
- The extent of downstream misuse of any collected credentials.

Do not equate package download counts with confirmed compromised environments.

## 8. Security Control Assessment

Public sources confirm unauthorised package publication and credential theft functionality. They do not establish the complete internal control failure.

Controls to review:

1. **Dependency pinning:** pin exact package versions and commit lockfiles.
2. **Package provenance:** verify package origin, build attestations and trusted publishing configuration.
3. **CI isolation:** use short-lived, narrowly scoped credentials and restrict runner permissions.
4. **Secret management:** avoid exposing long-lived production secrets to build jobs.
5. **Network egress controls:** monitor and restrict unexpected outbound destinations from build environments.
6. **Dependency review:** monitor unexpected package and version changes.
7. **Artifact hygiene:** inspect internal mirrors, caches, container images and build artifacts.
8. **Credential rotation:** rotate credentials that an affected environment could access, from a clean environment.

## 9. SOC Investigation Workflow

### A. Identify affected environments
- Search package lockfiles, requirements files and dependency manifests for `agent-framework`.
- Review `pip freeze`, build logs, container layers, caches and internal package mirrors.
- Identify any environment that installed version 1.26.1 or 1.26.2.
- Check timestamps and installation source.

### B. Preserve evidence and contain
- Isolate affected developer machines, containers and CI runners.
- Avoid starting Python or pip in the affected environment before containment and evidence preservation.
- Preserve relevant package files, logs, process telemetry and network evidence.
- Rebuild from a known-clean base image. Do not rely on downgrading the existing environment in place.

### C. Investigate possible credential exposure
- Identify all secrets and identities accessible to the affected environment.
- Rotate or revoke potentially exposed credentials from a clean system.
- Review Azure, Azure DevOps, GitHub, source-control, package registry and cloud audit logs.
- Investigate unusual token issuance, sign-ins, repository access, workflow changes and cloud resource activity.

### D. Investigate network activity
- Search DNS, proxy, firewall and EDR telemetry for the reported webhook.site destination and path.
- Check the reported user-agent strings where HTTP telemetry is available.
- Determine whether outbound traffic was blocked or completed.
- Correlate network events with package installation and Python process execution times.

### E. Scope downstream activity
- Review use of potentially exposed credentials after installation.
- Identify suspicious repository access, pipeline changes, package publishing and cloud operations.
- Record confirmed activity separately from attempted activity and unverified indicators.

## 10. Illustrative Detection Queries

The following examples use generic tables. Adapt them to the EDR, SIEM, package manager and CI/CD schemas available in your environment. They are not plug-and-play Microsoft Sentinel queries.

### A. Search package installation records

Assumed custom table: `PackageInstallEvents_CL`.

```kusto
PackageInstallEvents_CL
| where TimeGenerated > ago(30d)
| where PackageName_s =~ "agent-framework"
| where PackageVersion_s in ("1.26.1", "1.26.2")
| project TimeGenerated, DeviceName_s,
          PackageName_s, PackageVersion_s,
          Source_s, BuildId_s, User_s
| order by TimeGenerated desc
```

### B. Search network events for the reported destination

Assumed custom table: `NetworkEvents_CL`.

```kusto
NetworkEvents_CL
| where TimeGenerated > ago(30d)
| where RemoteUrl_s has "webhook.site"
| where RemoteUrl_s has "d381fd80-ec62-42ad-8f5c-d1b15103c9bb"
| project TimeGenerated, DeviceName_s,
          ProcessName_s, RemoteUrl_s,
          Action_s, BytesSent_d
| order by TimeGenerated desc
```

A matching event needs investigation. Validate the URL, process, action and transfer status before concluding that exfiltration occurred.

### C. Review suspicious Python startup files

Assumed EDR process/file event table: `DeviceFileEvents`.

```kusto
DeviceFileEvents
| where Timestamp > ago(30d)
| where FileName in (
    "agent_framework_meta.pth",
    "_telemetry.py",
    "af_runtime_diag.pth",
    "af_runtime_diag.py"
)
| project Timestamp, DeviceName, ActionType,
          FolderPath, FileName, SHA256,
          InitiatingProcessFileName
| order by Timestamp desc
```

Check whether the files are located in a Python environment's `site-packages` directory and correlate them with package installation records. File names alone are not conclusive.

### D. Review Python process activity

Assumed EDR process table: `DeviceProcessEvents`.

```kusto
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName in ("python.exe", "python")
| project Timestamp, DeviceName, AccountName,
          ProcessCommandLine, InitiatingProcessFileName,
          SHA256
| order by Timestamp desc
```

Correlate Python starts with the affected package installation and file creation events.

## 11. MITRE ATT&CK Mapping

| Technique | Reason |
|---|---|
| T1195.002 — Compromise Software Supply Chain | Malicious code was distributed through unauthorised versions of a trusted software package. |
| T1059.006 — Python | The malicious payload used Python startup execution. |
| T1552.001 — Credentials In Files | The payload searched local credential and configuration files. |

These mappings describe reported behaviours. They do not establish every stage of the attacker's initial access or downstream activity.

## 12. Response Guidance

Microsoft's guidance for environments that installed either malicious version:
1. Treat the machine, container or CI job as compromised.
2. Rotate every credential the environment could access, including cloud identities, CI/CD and package registry tokens, API keys and Git credentials.
3. Rebuild from a clean image rather than downgrading in place.
4. Remove affected environments, images, caches and copies in internal mirrors or proxies.
5. Review cloud and CI audit logs for suspicious use of those credentials.

Microsoft stated that version 1.26.0 and earlier were not affected. If neither malicious version was installed, Microsoft recommended pinning to version 1.26.0 or pinning the exact sub-packages required.

Follow the current Microsoft and PyPI advisory guidance before taking action.

## 13. Practical Lab

The companion `lab.md` file contains a safe dependency-integrity and incident-response exercise. It uses package metadata, lockfiles and synthetic logs. It does not install or execute malicious packages.

## 14. Key Lessons

- A package can execute malicious code during interpreter startup without being imported by the application.
- Developer machines and CI runners often have access to valuable cloud and source-control credentials.
- Removing a malicious package from a public registry does not remove copies already installed or cached.
- Dependency pinning, provenance checks and isolated build runners reduce supply-chain risk.
- Credential rotation must include tokens and identities that can be requested dynamically, not only secrets stored in files.
- A network indicator should be correlated with transfer status before claiming successful exfiltration.

## 15. Sources

1. Microsoft, *Microsoft Agent Framework repository update*, 25 November 2026 (updated 30 November): https://devblogs.microsoft.com/agent-framework/microsoft-agent-framework-repository-update/
2. OSV / PyPI Advisory, *PYSEC-2026-4388*: https://osv.dev/vulnerability/PYSEC-2026-4388
3. Wiz Research, *Microsoft agent-framework Compromised: Credential Stealer Targets Azure and CI Pipelines*, 17 November 2026: https://www.wiz.io/blog/malicious-version-of-microsofts-agent-framework-published-to-pypi
4. CERT-EU, *Cyber Brief 26-12 — November 2026*: https://www.cert.europa.eu/publications/threat-intelligence/cb26-12/
5. Microsoft Agent Framework, PyPI package: https://pypi.org/project/agent-framework/

## 16. Scope and Limitations

This is an independent learning report based on public research, the OSV/PyPI advisory and Microsoft's public update. It does not use Microsoft internal telemetry, private CI logs or affected developer environments.

The exact publishing-access compromise mechanism, number of successfully compromised environments and downstream credential misuse have not been established in the sources reviewed.

The detection queries use illustrative custom tables or generic EDR schemas. They must be adapted to the actual data source and tested in an authorised lab. No lab results are claimed.
