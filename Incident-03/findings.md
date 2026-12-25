# Incident 03 — Orlen Cyberattack Affecting IT and Retail Services

> **Incident ID:** TL-2026-004  
> **Incident period:** 17–19 December 2026  
> **Organisation:** ORLEN Group  
> **Industry:** Energy / Critical Infrastructure  
> **Report type:** Public-source incident analysis from a SOC Analyst perspective

## Executive summary

ORLEN, a major energy company in Central Europe, reported a cyberattack affecting its IT infrastructure in December 2026. The incident disrupted some business services, including gas trading and card payments at some fuel stations. ORLEN disconnected the Płock refinery from its IT systems as a precaution. The refinery and energy facilities continued operating.

Public reporting later said that affected fuel depots had resumed operations and card payments had returned at fuel stations. Polish officials reported ransomware use, but public sources do not explain the technical entry method or provide a confirmed ransomware family.

This case shows why cybersecurity in the energy sector is not only about keeping computers online. IT services support business operations, fuel distribution, trading and customer services. A cyber incident can affect these services even when energy production continues.

**Main SOC lesson:** Detect and contain threats in corporate IT while protecting operational technology (OT) and keeping essential services running.

## 1. What happened?

On 17 December 2026, ORLEN confirmed a cyberattack on its infrastructure. Public reports described these effects:

- ORLEN disconnected the Płock refinery from IT systems as a precaution.
- The refinery and energy facilities continued operating.
- ORLEN halted gas trading on the Polish Power Exchange.
- Some fuel stations had problems accepting card payments.
- Operations at some sites in other countries were also affected.
- Fuel depot and payment services began returning to normal by 18 December, according to company statements reported by Polish media.

Polish officials later described the incident as involving ransomware. The public information reviewed for this report does not confirm the ransomware family, the initial access method, the systems first compromised or whether data was stolen.

## 2. Publicly reported timeline

| Date | Publicly reported event |
|---|---|
| 17 December 2026 | ORLEN reported a cyberattack affecting its infrastructure. Some IT-connected business services were disrupted. |
| 17 December 2026 | The Płock refinery was disconnected from IT systems as a precaution but continued operating. Gas trading was halted and some card payments were affected. |
| 18 December 2026 | ORLEN reported that affected fuel depots had resumed operations and fuel-station card payments were available again. |
| 21 December 2026 | Polish government officials met representatives of state-owned companies and security services to discuss cyber defence following recent incidents. |

This timeline reflects public reporting. It is not an internal incident timeline and does not show when an attacker first gained access.

## 3. What is known and what remains unknown?

| Topic | Current assessment |
|---|---|
| Cyberattack | Confirmed by ORLEN |
| Ransomware | Reported by Polish officials |
| Initial access method | Not publicly established in the sources reviewed |
| Ransomware family | Not confirmed in the sources reviewed |
| Threat actor | No confirmed public attribution |
| Data theft | Not established by the sources reviewed |
| Corporate IT disruption | Reported |
| Operational technology compromise | Not established; do not claim OT systems were compromised |
| Production impact | Refineries and energy facilities were reported to continue operating |
| Recovery | Some affected depot and payment services were reported restored by 18 December |

Do not treat speculation about the attacker's location or identity as confirmed attribution.

## 4. Why this incident matters

Energy companies depend on connected IT services for many business activities. Examples include trading and business applications, fuel depot scheduling and dispatch, retail payment systems, corporate identity and access services, communication systems and systems that exchange information with industrial environments.

An incident in corporate IT can interrupt business services without directly affecting industrial control systems. This distinction is important when assessing impact.

### IT and OT in simple terms

**Information Technology (IT)** supports business systems such as email, user accounts, office networks, trading applications and payment services.

**Operational Technology (OT)** monitors or controls physical processes and industrial equipment. Examples include industrial control systems used in energy and manufacturing.

IT and OT may exchange information, but they should not have unrestricted access to each other. Segmentation and controlled connections help limit the spread of an incident.

## 5. SOC investigation approach

The public reports do not disclose the actual attack path. The steps below are a defensive investigation plan, not a reconstruction of ORLEN's internal response.

**Step 1 — Confirm affected business services**

Work with service owners to identify affected systems, users, locations and business processes. Record which services are unavailable, degraded or operating through manual procedures.

**Step 2 — Review endpoint and identity activity**

Review available endpoint alerts, process activity, authentication events, privileged account use and changes to security controls. Look for unusual activity before the first reported disruption.

**Step 3 — Check for ransomware behaviour**

Depending on available telemetry, look for:
- Unusual file modification or rename activity across many files.
- Unexpected use of scripting tools or command-line utilities.
- Suspicious process execution and parent-child process relationships.
- Attempts to disable endpoint protection or delete backups.
- Unusual access to shared folders and remote systems.
- Unexpected connections between endpoints and servers.

These are general behaviours to investigate. They are not confirmed indicators from the ORLEN incident.

**Step 4 — Review network segmentation**

Check whether corporate IT systems can reach sensitive OT networks. Review firewall rules, remote access paths and unusual connections between IT and OT zones. Do not scan or interact with production OT systems without explicit authorisation and a safe test plan.

**Step 5 — Check backup and recovery readiness**

Confirm that backup systems are available, protected and separated from normal user and server access. Review backup job status and restoration test records. Do not assume that a successful backup job proves that recovery will work.

**Step 6 — Support business continuity**

Work with business and operations teams to identify critical services and safe manual procedures. Confirm that service restoration is approved by the relevant system owners and security teams.

## 6. Detection engineering — illustrative SIEM queries

The examples below are starting points for a lab. They are not detections built from ORLEN's internal logs and are not confirmed signatures for this incident. Field names and table availability depend on the SIEM and data connectors.

### Microsoft Sentinel — KQL: high-volume file activity

```kusto
DeviceFileEvents
| where Timestamp > ago(1d)
| summarize
    FileEvents = count(),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp)
    by DeviceName, InitiatingProcessAccountName,
       InitiatingProcessFileName
| where FileEvents > 100
| order by FileEvents desc
```

**What to check:** Review the device, account, process and affected file paths. A high event count can also come from normal software activity. Validate before escalating.

### Microsoft Sentinel — KQL: process activity

```kusto
DeviceProcessEvents
| where Timestamp > ago(1d)
| where FileName has_any ("powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe")
| project Timestamp, DeviceName, AccountName,
          FileName, ProcessCommandLine,
          InitiatingProcessFileName
| order by Timestamp desc
```

**What to check:** Review the command line, parent process, user, device and business reason for the activity. The presence of one of these tools is not proof of malicious activity.

### Splunk — SPL: endpoint event summary

```spl
index=endpoint earliest=-24h
| stats count min(_time) as firstSeen max(_time) as lastSeen
  by host user event_type process_name
| convert ctime(firstSeen) ctime(lastSeen)
| sort - count
```

**What to check:** Adjust the index and field names to match your data. Review high-volume events and compare them with normal activity.

### Detection notes

- These queries are generic investigation examples.
- They do not prove ransomware activity or identify the ORLEN attack.
- Test them against synthetic or authorised lab data before using them.
- Record the data source, query version, test period, expected result and false-positive cases.

## 7. MITRE ATT&CK mapping

The public reporting reviewed for this report does not provide enough technical detail to map the initial access method or a specific attacker technique with confidence.

Ransomware was reported by Polish officials, but this report does not assign a specific ATT&CK technique based only on that description. A technique should be added only when reliable evidence supports the behaviour.

For a future investigation, map observed actions separately. Confirmed malicious process execution, credential access, lateral movement or file encryption would each need evidence from logs or forensic findings.

## 8. Response and recovery priorities

| Priority | Action | Goal |
|---|---|---|
| Immediate | Confirm affected systems and business services | Understand the operational impact |
| Immediate | Isolate confirmed compromised IT assets using approved procedures | Limit further spread |
| High | Review identity, endpoint and network telemetry | Find suspicious activity and scope |
| High | Protect OT networks and review IT/OT connections | Reduce risk to industrial operations |
| High | Verify backup availability and recovery procedures | Support safe restoration |
| High | Coordinate incident response with IT, OT, legal and business teams | Make decisions with the right owners |
| Ongoing | Monitor restored systems and accounts | Identify returning or missed threats |
| Ongoing | Review segmentation, access controls and recovery exercises | Improve resilience |

Containment actions must be planned with system owners. Disconnecting systems without understanding operational dependencies can create additional safety or business risks.

## 9. Practical learning exercise

**Exercise:** Build a basic ransomware investigation using synthetic endpoint events.  
**Environment:** Microsoft Sentinel or a local sample dataset.  
**Status:** Planned lab exercise. No ORLEN internal logs or production systems are used.

### Tasks

1. Create or import a small synthetic dataset containing normal file activity and suspicious high-volume file changes.
2. Run the file-event KQL query and identify devices with unusually high activity.
3. Review process events around the same time.
4. Build a short timeline using device, user, process and event timestamps.
5. Write down which events need more investigation and which may be normal.
6. Draft a containment plan that protects business services and keeps OT systems out of scope unless authorised.
7. Document what evidence would be needed before calling an event ransomware.

### Evidence to save

- Sample dataset or a description of how it was generated.
- KQL query used.
- Query output or screenshots from your own lab.
- A short event timeline.
- Analyst notes explaining suspicious and benign events.
- A proposed response and recovery checklist.

Do not claim that a query was executed or validated until you have saved its actual output.

## 10. Key lessons for a SOC analyst

1. A cyberattack on corporate IT can disrupt important business services even when energy production continues.
2. IT and OT environments need clear separation and controlled connections.
3. Ransomware investigation requires endpoint, identity and network evidence.
4. Backups must be protected and restoration must be tested.
5. Incident response should include business continuity and safe service restoration.
6. Public reporting does not provide enough detail to guess the attacker or initial access method.

## 11. Sources

1. [Reuters — Cyberattack hits Orlen gas trading, plus Czech and Lithuanian operations](https://www.reuters.com/business/energy/polands-orlen-confirms-cyberattack-halts-gas-trading-exchange-2026-12-17/) — reported impact and company statements.
2. [Polskie Radio — Orlen restores operations at all fuel depots after cyberattack](https://www.polskieradio.pl/395/7786/Artykul/3765310,polands-orlen-restores-operations-at-all-fuel-depots-after-cyberattack) — recovery updates reported on 18 December.
3. [Polskie Radio — Cyberattack on energy giant Orlen disrupts fuel payments](https://www.polskieradio.pl/395/7786/Artykul/3764955,cyberattack-on-energy-giant-orlen-disrupts-fuel-payments-in-poland-shuts-stations-abroad) — service disruption and public statements.
4. [Polish Government — Recommendations for state-owned companies on security](https://www.gov.pl/web/sluzby-specjalne/rekomendacje-dla-spol-ek-skarbu-panstwa-dotyczace-bezpieczenstwa) — government follow-up after the incidents.
5. [The Record — Polish energy giants report cyberattacks](https://therecord.media/poland-orlen-tauron-cyber-incidents-disruptions) — additional reporting on service impact and public information limits.

---

## Scope and evidence limitations

This is an independent learning report based on public reporting and defensive analysis. It does not claim access to ORLEN systems, internal incident records, endpoint logs, network captures or forensic evidence. The investigation steps and SIEM queries are examples for a controlled lab. The public sources reviewed do not establish the initial access method, attacker identity, ransomware family, data theft or OT compromise.

*Last reviewed: 25 December 2026.*
