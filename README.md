# Real-World Cyber Incident Analysis

An ongoing cybersecurity learning project focused on understanding publicly reported cyber incidents from a Security Operations Center (SOC) perspective.

This repository documents practical findings from real-world incidents, including the technologies involved, potential security control gaps, detection approaches, prevention measures, and key technical lessons.

## Project objectives

- Understand how real-world cyber incidents happen.
- Identify the technologies, systems, and attack techniques involved.
- Examine reported security control failures or potential gaps.
- Explore how SOC teams could detect similar activity.
- Understand practical prevention and mitigation measures.
- Build practical knowledge of security monitoring and incident investigation.

## Analysis format

Each incident analysis follows a simple, consistent structure:

1. **What happened?** – A brief incident overview.
2. **Technology involved** – Systems, platforms, and technologies related to the incident.
3. **Security controls** – Reported control failures or potential security gaps.
4. **How to detect** – Relevant logs, alerts, security tools, and investigation ideas.
5. **How to prevent** – Practical security controls and mitigation measures.
6. **Key learnings** – The main technical concepts learned.
7. **Practical exercise** – A small exercise to understand or investigate the concept.

## Incident tracker

| Incident | Topic | Status |
|---|---|---|
| [Incident 01](Incident-01/findings.md) | Cisco ASA/FTD VPN Web Server RCE (CVE-2026-131524) | Completed |
| Incident 02 | To be added | Planned |
| Incident 03 | To be added | Planned |

New analyses will be added as the learning project progresses.

## Repository structure

```text
Real-World-Cyber-Incident-Analysis/
├── README.md
├── Incident-01/
│   └── findings.md
├── Incident-02/
│   └── findings.md
├── Incident-03/
│   └── findings.md
└── ...
```

Each incident folder will contain a concise report with the key findings and practical learning exercise.

## Research and accuracy

This is an independent learning project based on publicly available information. Public incident reports may not disclose internal logs, forensic evidence, the complete attack path, or confirmed control failures.

Reported facts will be distinguished from analysis and learning assumptions. Where information is unavailable, that limitation will be stated rather than presenting speculation as fact. Practical exercises that do not use real incident data will be clearly identified as simulations.

This repository does not claim to reproduce an organisation's internal investigation or access confidential incident information.

## Who may find this useful

- Aspiring SOC Analysts
- Cybersecurity students and learners
- Anyone interested in incident response, threat detection, and security operations

## Learning updates

I share concise learning summaries on LinkedIn and link them to the corresponding analysis in this repository.

---

*Maintained as a personal cybersecurity learning and portfolio project.*
