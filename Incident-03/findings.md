# Incident 03 — Orlen Cyberattack Affecting IT and Retail Services

> **Incident ID:** TL-2026-004  
> **Incident period:** 17–19 December 2026  
> **Organisation:** ORLEN Group  
> **Industry:** Energy / Critical Infrastructure  
> **Report type:** Public-source incident analysis from a SOC Analyst perspective

## Executive summary

ORLEN, a major energy company in Central Europe, reported a cyberattack affecting its IT infrastructure in December 2026. The incident disrupted some business services, including gas trading and card payments at some fuel stations.

As a precaution, ORLEN disconnected the Płock refinery from its IT systems. The refinery and energy facilities continued operating. Public reports later said that affected fuel depots had resumed operations and that card payments were available again at fuel stations.

Polish officials reported that ransomware was used. However, the public sources reviewed for this report do not explain how the attackers first got access or identify a confirmed ransomware family.

This incident shows that an attack on corporate IT can affect important business services even when energy production continues.

**Main SOC lesson:** Investigate and contain threats in corporate IT while protecting operational technology (OT) and keeping essential services running.

## 1. What happened?

On 17 December 2026, ORLEN confirmed a cyberattack affecting its infrastructure. Public reports described these effects:

- ORLEN disconnected the Płock refinery from IT systems as a precaution.
- The refinery and energy facilities continued operating.
- ORLEN stopped gas trading on the Polish Power Exchange.
- Some fuel stations had problems accepting card payments.
- Some business services in other countries were also affected.
- Polish media later reported that fuel depot operations and card payments had resumed.

Polish officials later said that ransomware was involved. The public information reviewed for this report does not confirm the ransomware family, the first system compromised, the initial access method or whether data was stolen.

## 2. Publicly reported timeline

| Date | Publicly reported event |
|---|---|
| 17 December 2026 | ORLEN reported a cyberattack affecting its infrastructure. Some IT-connected business services were disrupted. |
| 17 December 2026 | The Płock refinery was disconnected from IT systems as a precaution but continued operating. Gas trading stopped and some card payments were affected. |
| 18 December 2026 | ORLEN reported that affected fuel depots had resumed operations and fuel-station card payments were available again. |
| 21 December 2026 | Polish government officials met state-owned companies and security services to discuss cyber defence after recent incidents. |

This timeline is based on public reporting. It is not an internal incident timeline and does not show when the attacker first gained access.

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
| OT compromise | Not established; do not claim that OT systems were compromised |
| Production impact | Refineries and energy facilities were reported to continue operating |
| Recovery | Some depot and payment services were reported restored by 18 December |

Do not treat guesses about the attacker's identity or location as confirmed attribution.

## 4. Why this incident matters

Energy companies use IT systems to support many business activities. These can include trading applications, fuel depot scheduling, retail payment services, user accounts, communication systems and information exchange with industrial environments.

An attack on corporate IT can interrupt business services without directly affecting industrial control systems. This difference matters when assessing the impact of an incident.

### IT and OT in simple terms

**Information Technology (IT)** supports business systems such as email, user accounts, office networks, trading applications and payment services.

**Operational Technology (OT)** monitors or controls physical processes and industrial equipment. Industrial control systems used in energy and manufacturing are examples of OT.

IT and OT may exchange information, but they should not have unrestricted access to each other. Network segmentation and controlled connections help limit the spread of an incident.

## 5. SOC investigation approach

Public reports do not explain the actual attack path. The steps below are a defensive investigation plan. They are not a reconstruction of ORLEN's internal response.

**Step 1 — Confirm affected business services**

Work with service owners to identify affected systems, users, locations and business processes. Record which services are unavailable, slow or operating through manual procedures.

**Step 2 — Review endpoint and identity activity**

Review available endpoint alerts, process activity, authentication events, privileged account use and changes to security controls. Look for unusual activity before the reported service disruption.

**Step 3 — Check for ransomware behaviour**

Depending on the available logs, look for:

- Unusual file changes or file renaming across many files.
- Unexpected use of scripting tools or command-line utilities.
- Suspicious process execution and parent-child process relationships.
- Attempts to disable endpoint protection or delete backups.
- Unusual access to shared folders and remote systems.
- Unexpected connections between endpoints and servers.

These are general behaviours to investigate. They are not confirmed indicators from the ORLEN incident.

**Step 4 — Review network segmentation**

Check whether corporate IT systems can reach sensitive OT networks. Review firewall rules, remote access paths and unusual connections between IT and OT zones. Do not scan or interact with production OT systems without clear authorisation and a safe test plan.

**Step 5 — Check backup and recovery readiness**

Confirm that backup systems are available, protected and separated from normal user and server access. Review backup job status and restoration test records. A successful backup job does not always prove that recovery will work.

**Step 6 — Support business continuity**

Work with business and operations teams to identify critical services and safe manual procedures. Confirm that service restoration is approved by the relevant system owners and security teams.

## 6. Detection engineering — example SIEM queries

The queries below are starting points for a lab. They are not based on ORLEN's internal logs and are not confirmed signatures for this incident. Table names and fields depend on the SIEM and data connectors.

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

**What to check:** Review the device, account, process and affected file paths. A high event count can also come from normal software activity. Check the details before escalating.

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

**What to check:** Review the command line, parent process, user, device and business reason for the activity. The use of one of these tools does not prove malicious activity.

### Splunk — SPL: endpoint event summary

```spl
index=endpoint earliest=-24h
| stats count min(_time) as firstSeen max(_time) as lastSeen
  by host user event_type process_name
| convert ctime(firstSeen) ctime(lastSeen)
| sort - count
```

**What to check:** Change the index and field names to match your data. Review high-volume events and compare them with normal activity.

### Detection notes

- These queries are general investigation examples.
- They do not prove ransomware activity or identify the ORLEN attack.
- Test them with synthetic or authorised lab data before using them.
- Record the data source, query version, test period, expected result and possible false positives.

## 7. MITRE ATT&CK mapping

The public reports reviewed for this analysis do not provide enough technical detail to map the initial access method or a specific attacker technique with confidence.

Polish officials reported ransomware use, but this report does not assign a specific ATT&CK technique based only on that statement. Add a technique only when reliable evidence supports the behaviour.

For a future investigation, map each observed action separately. Process execution, credential access, lateral movement and file encryption each need supporting evidence from logs or forensic findings.

## 8. Response and recovery priorities

| Priority | Action | Goal |
|---|---|---|
| Immediate | Confirm affected systems and business services | Understand the impact |
| Immediate | Isolate confirmed compromised IT assets using approved procedures | Limit further spread |
| High | Review identity, endpoint and network logs | Find suspicious activity and understand the scope |
| High | Protect OT networks and review IT/OT connections | Reduce risk to industrial operations |
| High | Check backup availability and recovery procedures | Support safe restoration |
| High | Coordinate response with IT, OT, legal and business teams | Make decisions with the right owners |
| Ongoing | Monitor restored systems and accounts | Find missed or returning threats |
| Ongoing | Review segmentation, access controls and recovery exercises | Improve resilience |

Plan containment actions with system owners. Disconnecting systems without understanding their operational dependencies can create additional safety or business risks.

## 9. Practical learning exercise

**Exercise:** Build a basic ransomware investigation using synthetic endpoint events.  
**Environment:** Microsoft Sentinel or a local sample dataset.  
**Status:** Planned lab exercise. No ORLEN internal logs or production systems are used.

### Tasks

1. Create or import a small synthetic dataset with normal file activity and suspicious high-volume file changes.
2. Run the file-event KQL query and identify devices with unusual activity.
3. Review process events from the same time.
4. Build a short timeline using device, user, process and event timestamps.
5. Record which events need more investigation and which may be normal.
6. Draft a containment plan that protects business services and keeps OT systems out of scope unless authorised.
7. List the evidence needed before calling an event ransomware.

### Evidence to save

- Sample dataset or a description of how it was created.
- KQL query used.
- Query output or screenshots from your own lab.
- A short event timeline.
- Analyst notes explaining suspicious and normal events.
- A proposed response and recovery checklist.

Do not say that a query was run or tested until you have saved its actual output.

## 10. Key lessons for a SOC analyst

1. An attack on corporate IT can disrupt important business services even when energy production continues.
2. IT and OT environments need clear separation and controlled connections.
3. Ransomware investigations need endpoint, identity and network evidence.
4. Backups must be protected, and recovery must be tested.
5. Incident response should include business continuity and safe service restoration.
6. Public reports do not provide enough detail to guess the attacker or initial access method.

## 11. Sources

1. [Reuters — Cyberattack hits Orlen gas trading, plus Czech and Lithuanian operations](https://www.reuters.com/business/energy/polands-orlen-confirms-cyberattack-halts-gas-trading-exchange-2026-12-17/) — reported impact and company statements.
2. [Polskie Radio — Orlen restores operations at all fuel depots after cyberattack](https://www.polskieradio.pl/395/7786/Artykul/3765310,polands-orlen-restores-operations-at-all-fuel-depots-after-cyberattack) — recovery updates reported on 18 December.
3. [Polskie Radio — Cyberattack on energy giant Orlen disrupts fuel payments](https://www.polskieradio.pl/395/7786/Artykul/3764955,cyberattack-on-energy-giant-orlen-disrupts-fuel-payments-in-poland-shuts-stations-abroad) — service disruption and public statements.
4. [Polish Government — Recommendations for state-owned companies on security](https://www.gov.pl/web/sluzby-specjalne/rekomendacje-dla-spol-ek-skarbu-panstwa-dotyczace-bezpieczenstwa) — government follow-up after the incidents.
5. [The Record — Polish energy giants report cyberattacks](https://therecord.media/poland-orlen-tauron-cyber-incidents-disruptions) — additional reporting and public information limits.

---

## Scope and evidence limitations

This is an independent learning report based on public reporting and defensive analysis. It does not claim access to ORLEN systems, internal incident records, endpoint logs, network captures or forensic evidence. The investigation steps and SIEM queries are examples for a controlled lab. The public sources reviewed do not establish the initial access method, attacker identity, ransomware family, data theft or OT compromise.

*Last reviewed: 25 December 2026.*
