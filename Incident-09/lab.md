# Incident 09 — Microsoft Agent Framework PyPI Compromise SOC Lab

**Incident ID:** TL-2026-010  
**Lab status:** Planned — complete the exercises and record actual results before marking this lab complete.

## 1. Objective

Practise detecting a compromised software dependency and investigating possible credential exposure in developer and CI environments.

This lab focuses on:
- Dependency inventory and version verification.
- Lockfiles and package installation logs.
- Python startup-file indicators.
- Network and process telemetry.
- CI/CD and cloud credential exposure.
- Evidence-based incident response.

**Safety:** Do not download, install or execute the malicious package versions. Do not visit or send traffic to the attacker-controlled endpoint. Use package metadata, trusted advisory information and synthetic logs only.

## 2. Incident Facts

The official Python package `agent-framework` had two unauthorised releases on PyPI on 17 November 2026:

- 1.26.1
- 1.26.2

Both contained credential-stealing code installed through Python `.pth` startup files. Microsoft confirmed that the Python meta-package was affected; other Agent Framework Python packages, .NET packages and Semantic Kernel were not affected. Microsoft stated that 1.26.0 and earlier were not affected.

## 3. Requirements

- Windows 10 or a Linux VM.
- Python available for normal package metadata inspection only.
- A text editor.
- Optional: Microsoft Sentinel or another SIEM with authorised sample telemetry.
- A copy of the OSV/PyPI advisory and Microsoft's public update.

Do not install either affected version. Do not run suspicious Python files or unpacked payload code.

## 4. Exercise A — Review Dependency Manifests

Search your own project folders for:
- `agent-framework`
- `agent-framework==1.26.1`
- `agent-framework==1.26.2`

Review common dependency files:
- `requirements.txt`
- `pyproject.toml`
- `poetry.lock`
- `uv.lock`
- `Pipfile.lock`

On Windows PowerShell, from a project folder:

```powershell
Get-ChildItem -Recurse -File -Include requirements*.txt,pyproject.toml,poetry.lock,uv.lock,Pipfile.lock |
    Select-String -Pattern 'agent-framework'
```

**Record:**
- Project:
- Manifest:
- Package present?:
- Pinned version:
- Lockfile present?:
- Result:

If the package is not present, record that result. Do not install it just to complete the exercise.

## 5. Exercise B — Inspect Installed Package Metadata Safely

If you have a normal, trusted Python environment, inspect package metadata without importing Agent Framework:

```powershell
python -m pip show agent-framework
python -m pip freeze | Select-String -Pattern '^agent-framework=='
```

Only run these commands in an environment you have no reason to suspect is affected. If you suspect that environment contains either malicious release, do not start Python or pip. Follow Microsoft's isolation and rebuild guidance instead.

**Record:**
- Environment:
- Reported package version:
- Python environment path:
- Evidence source:
- Assessment:

## 6. Exercise C — Understand the File Indicators

Use the published advisory to learn the indicator names. Do not create or execute these files.

| Version | Reported files |
|---|---|
| 1.26.1 | `agent_framework_meta.pth`; `agent_framework_meta/_telemetry.py` |
| 1.26.2 | `af_runtime_diag.pth`; `af_runtime_diag.py` |

The `.pth` extension matters because Python processes startup configuration files when the interpreter starts.

**Questions:**
1. Why could the payload run even if an application did not import Agent Framework?
2. Why is checking only one of the two indicator sets insufficient?
3. Why should a suspected affected environment not be used to run Python or pip before containment?

## 7. Exercise D — Review Package Hashes

Compare package hashes with the OSV/PyPI advisory. Do not download a malicious wheel to perform this exercise.

| Version | Advisory SHA-256 |
|---|---|
| 1.26.1 | `d27fa34414e6201d5e03e559ef634f020057554d7b3f4898dd5d7cd3e989e110` |
| 1.26.2 | `3d20a8bc91351a9a16b6db243b848ceca0206b7a8623b02d2af553a9c9f7e0a9` |

**Record:**
- Source checked:
- Hashes captured:
- Internal artifacts requiring review:
- Result:

A hash match is a strong file-identification signal. It does not alone prove that credentials were successfully exfiltrated.

## 8. Exercise E — Build a Synthetic Installation Timeline

Use this synthetic data only:

| Time (UTC) | Device | Event |
|---|---|---|
| 17 Nov 2026 20:42 | DEV-01 | CI dependency resolution records agent-framework 1.26.1 |
| 17 Nov 2026 20:43 | DEV-01 | Package installation completed |
| 17 Nov 2026 20:44 | DEV-01 | Python process started |
| 17 Nov 2026 20:45 | DEV-01 | Outbound request to webhook.site recorded; transfer result unknown |
| 17 Nov 2026 20:48 | CI-02 | Lockfile update records agent-framework 1.26.2 |
| 17 Nov 2026 20:50 | CI-02 | Build completed |

**Questions:**
1. Which environments require immediate investigation?
2. Which events show package installation?
3. Which event is a possible exfiltration indicator?
4. What evidence is missing before you can confirm successful data transfer?
5. Which cloud and CI credentials could those environments access?

Do not treat the synthetic events as real incident evidence.

## 9. Exercise F — Review Network and Process Telemetry

Use your SIEM or EDR only if authorised telemetry is available.

Look for:
- The advisory's webhook.site URL path.
- Reported user-agent strings.
- Python process starts after package installation.
- Creation of the reported startup-file indicators.
- Outbound connections from developer or CI environments.
- Unusual Azure, Azure DevOps, GitHub or package registry activity.

Distinguish:
- DNS lookup.
- Connection attempt.
- Blocked request.
- Completed outbound request.
- Confirmed transfer of data.

A connection to a domain alone does not prove that credentials were stolen.

## 10. Exercise G — Credential Exposure Assessment

For each affected environment, identify the types of credentials it could access:

- Azure CLI and managed identity.
- Azure DevOps service connections and OIDC.
- Git and source-control credentials.
- GitHub Actions OIDC.
- Package registry tokens.
- Docker credentials.
- API keys and environment variables.

Use a credential inventory or CI configuration review. Do not display or copy actual secrets into your report.

**Record:**
- Environment:
- Identity / credential type:
- Resource scope:
- Rotation or revocation required?:
- Evidence:

## 11. Exercise H — Write the SOC Response

Prepare a response plan:

1. Identify every environment that installed 1.26.1 or 1.26.2.
2. Isolate affected developer machines, containers and CI runners.
3. Preserve package, process, network and build evidence.
4. Identify all credentials reachable from each affected environment.
5. Rotate or revoke those credentials from a clean system.
6. Rebuild from a known-clean base image.
7. Remove affected caches, mirrors, images and artifacts.
8. Review cloud, source-control and CI audit logs for suspicious credential use.
9. Pin to a known-safe version in accordance with current vendor guidance.
10. Document the final scope and remaining uncertainty.

## 12. Exercise I — SOC Assessment

Use one of these conclusions for each finding:

- **Confirmed:** supported by collected evidence.
- **Suspicious:** requires further investigation.
- **Not observed:** no matching event in available telemetry.
- **Unable to assess:** required telemetry is missing.

Answer:
1. Was an affected package version present?
2. Was it installed or only referenced in a manifest?
3. Did Python start after installation?
4. Were startup-file indicators found?
5. Was outbound communication attempted?
6. Was data transfer confirmed?
7. Which credentials could the environment access?
8. Was there suspicious downstream use of those credentials?
9. Which systems were rebuilt or isolated?

## 13. Completion Checklist

- [ ] Reviewed dependency manifests.
- [ ] Checked installed package metadata safely, if appropriate.
- [ ] Reviewed both indicator sets.
- [ ] Recorded advisory hashes.
- [ ] Built an installation timeline.
- [ ] Reviewed available network and process telemetry.
- [ ] Assessed potentially exposed credentials.
- [ ] Drafted containment and recovery steps.
- [ ] Recorded evidence and limitations.

## 14. Results

**Lab execution date:**  
**Environment:**  
**Dependency review:**  
**Installed package version:**  
**File indicator review:**  
**Network findings:**  
**Process findings:**  
**Credential exposure assessment:**  
**Response actions:**  
**Conclusion:**  
**Evidence screenshots / exports:**  
**Next improvement:**

Do not mark this lab complete until the exercises have been performed and actual results recorded. This lab does not execute malware or access any affected organisation's systems.

## References

- [Incident 09 findings report — Microsoft Agent Framework PyPI package compromise](https://github.com/uday0103/Real-World-Cyber-Incident-Analysis/blob/main/Incident-09/findings.md)
- [OSV advisory — PYSEC-2026-4388](https://osv.dev/vulnerability/PYSEC-2026-4388)
- [PyPI — agent-framework](https://pypi.org/project/agent-framework/)
- [Microsoft Agent Framework repository update](https://devblogs.microsoft.com/agent-framework/microsoft-agent-framework-repository-update/)

## Reproducible Exercise — Synthetic Package Installation and Endpoint Timeline

Do not install or execute either malicious package version. This self-contained query uses fictional telemetry only and does not contact any indicator domain.

```kusto
let Events = datatable(TimeGenerated:datetime, Device:string, EventType:string, Detail:string, Assessment:string)
[
 datetime(2026-12-25T16:00:00Z), "DEV-LAB-02", "PackageResolution", "agent-framework 1.26.1 recorded in synthetic lockfile", "Affected version reference",
 datetime(2026-12-25T16:02:00Z), "DEV-LAB-02", "PackageInstall", "Synthetic package installation event", "Installation claimed by sample log",
 datetime(2026-12-25T16:03:00Z), "DEV-LAB-02", "Process", "python.exe started", "Process event only",
 datetime(2026-12-25T16:04:00Z), "DEV-LAB-02", "File", "agent_framework_meta.pth indicator reported", "File indicator event",
 datetime(2026-12-25T16:05:00Z), "DEV-LAB-02", "Network", "Outbound request attempt recorded; transfer status unknown", "Attempt is not proof of exfiltration"
];
Events
| order by TimeGenerated asc
```

**Expected synthetic result:** Five events appear in sequence. The sample supports a simulated affected-version installation and an outbound request attempt, but it does not establish successful data transfer or credential misuse. Never execute the package to reproduce this scenario.

**Evidence to save:** Timeline screenshot and a table separating package presence, installation, process execution, connection attempt and confirmed transfer.
