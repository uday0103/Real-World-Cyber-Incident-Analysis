# Real-World Cyber Incident Analysis

An ongoing cybersecurity learning project focused on understanding publicly reported cyber incidents from a Security Operations Center (SOC) perspective.

This repository documents practical findings from real-world incidents, including the technologies and services involved, reported impact, possible security risks, SOC investigation approaches, prevention measures, and key technical lessons.

## Project objectives

- Understand how real-world cyber incidents affect organisations and users.
- Identify the systems, platforms, and technologies involved.
- Separate confirmed facts from unknown details and analysis.
- Explore how SOC teams could investigate similar activity.
- Review practical security controls and prevention measures.
- Build hands-on knowledge through small, defensive lab exercises.

## Analysis format

Each incident analysis follows a consistent structure:

1. **Incident overview** — what was publicly reported.
2. **Technology and environment** — systems, platforms, and services involved.
3. **Known facts and unknowns** — what sources confirm and what remains undisclosed.
4. **SOC investigation approach** — logs, alerts, and evidence an analyst could review.
5. **Security controls** — practical controls to assess and improve.
6. **Detection ideas** — illustrative queries or investigation starting points where relevant.
7. **Key lessons and limitations** — what can be learned without overstating the evidence.
8. **Practical lab** — a defensive exercise using authorised or synthetic telemetry, where available.

## Incident tracker

| Incident | Topic | Documentation |
|---|---|---|
| [Incident 01](Incident-01/findings.md) | Cisco ASA / FTD VPN Web Server RCE — CVE-2026-131524 | Findings documented |
| [Incident 02](Incident-02/findings.md) · [Lab](Incident-02/lab.md) | Ivanti Commercial ITSM Cloud Incident | Findings and lab documented |
| [Incident 03](Incident-03/findings.md) · [Lab](Incident-03/lab.md) | ORLEN Cyberattack Affecting IT and Retail Services | Findings and lab documented |
| [Incident 04](Incident-04/findings.md) · [Lab](Incident-04/lab.md) | Yotpo Supply-Chain Incident Affecting Kmart Customer Data | Findings and lab documented |
| [Incident 05](Incident-05/findings.md) · [Lab](Incident-05/lab.md) | Queensland Health MAPLE Third-Party Platform Breach | Findings and lab documented |

The practical labs are marked as planned until the exercises have been run and actual results or screenshots have been saved. Documentation being present does not mean the lab has been completed.

## Repository structure

```text
Real-World-Cyber-Incident-Analysis/
├── README.md
├── Incident-01/
│   └── findings.md
├── Incident-02/
│   ├── findings.md
│   └── lab.md
├── Incident-03/
│   ├── findings.md
│   └── lab.md
├── Incident-04/
│   ├── findings.md
│   └── lab.md
└── Incident-05/
    ├── findings.md
    └── lab.md
```

## Research and accuracy

This is an independent learning project based on publicly available information. Public reports may not disclose internal logs, forensic evidence, the full attack path, or confirmed security control failures.

- Publicly reported facts are separated from analysis and investigation ideas.
- Unknown details are identified instead of being filled with assumptions.
- Suggested security controls are not presented as confirmed failures.
- MITRE ATT&CK techniques are included only when public evidence supports a reasonable mapping.
- Example queries are illustrative unless execution and results are documented.
- Practical labs use authorised or synthetic telemetry. They do not claim access to the affected organisations' internal systems.

This repository does not claim to reproduce an organisation's internal investigation or access confidential incident information.

## Who may find this useful

- Aspiring SOC Analysts
- Cybersecurity students and learners
- Anyone interested in incident response, threat detection, cloud security, and security operations

## Learning updates

I share concise learning summaries on LinkedIn and link them to the corresponding incident analysis and practical lab in this repository.

---

*Maintained as a personal cybersecurity learning and portfolio project.*
