# Incident 01 — Cisco ASA / FTD VPN RCE SOC Lab

**Incident:** Cisco Secure Firewall ASA and FTD VPN web-server remote code execution  
**Vulnerability:** CVE-2026-131524  
**Primary ATT&CK mapping in the findings report:** T1190 — Exploit Public-Facing Application  
**Lab type:** Defensive log analysis using synthetic events  
**Status:** Planned — complete the exercises and record your actual results.

## 1. Objective

Practise how a SOC Analyst investigates suspicious activity against an internet-facing VPN service.

By the end of this lab, you should be able to:
- Identify suspicious HTTP activity directed at a VPN web service.
- Correlate firewall, authentication and endpoint events.
- Separate an exploit attempt from evidence of successful compromise.
- Build a short incident timeline.
- Recommend containment and recovery steps.

This is a defensive investigation exercise. It does not reproduce the vulnerability, send exploit traffic or require access to a Cisco firewall.

## 2. Incident Background

Cisco disclosed a critical vulnerability affecting certain releases of Cisco Secure Firewall ASA Software and Cisco Secure Firewall Threat Defense (FTD) Software when the relevant VPN services are configured. The vulnerability is in the VPN web server and could allow an unauthenticated remote attacker to cause denial of service or execute code with root privileges.

Refer to the findings report and Cisco's advisory for affected releases and remediation. Do not assume every ASA or FTD device is affected: verify the exact software release and VPN configuration against Cisco's advisory and Software Checker.

The public sources reviewed do not establish a specific customer compromise or a complete attacker sequence. This lab therefore uses synthetic events to practise investigation, not to recreate a real victim's logs.

## 3. Requirements

- Microsoft Sentinel / Log Analytics, Splunk, or a text editor for reviewing the examples.
- Basic understanding of firewall, VPN, HTTP and authentication logs.
- Synthetic events included in this lab.
- No production firewall or external target is required.

## 4. Investigation Questions

Keep these questions in mind:
1. Was the VPN service exposed and running an affected software release?
2. Were suspicious requests received by the VPN web service?
3. Did the activity result in a crash, unexpected process, configuration change or other post-exploitation evidence?
4. Do authentication or session logs show unusual access?
5. What evidence supports an attempted attack, and what evidence would be needed to confirm compromise?

## 5. Exercise A — Establish Asset Exposure

Before investigating events, identify the firewall assets in scope.

Create or use an asset inventory with these fields:

| Field | Example value |
|---|---|
| Asset name | FW-VPN-01 |
| Product | Cisco Secure Firewall ASA / FTD |
| Software release | Record the actual release |
| VPN service | Record enabled remote-access services |
| Internet-facing | Yes / No |
| Business owner | Record owner |
| Advisory status | Affected / Not affected / Needs verification |
| Remediation status | Fixed release / Pending / Not applicable |

Tasks:
- Check the exact release and configuration against Cisco's advisory.
- Record whether the relevant VPN service is enabled.
- Identify the owner and maintenance window.
- Do not label an asset vulnerable based only on the product name.

**Record your result:** Which assets require remediation, and what evidence supports that decision?

## 6. Exercise B — Review Synthetic VPN Web Requests

The following events are fictional and designed for this exercise. They are not Cisco log samples or indicators from the real incident.

| Time (UTC) | Source IP | Destination | Request summary | Result |
|---|---|---|---|---|
| 08:10 | 198.51.100.24 | VPN gateway | Normal VPN portal request | HTTP 200 |
| 08:12 | 203.0.113.77 | VPN gateway | Repeated unusual requests to VPN web paths | HTTP 400 |
| 08:13 | 203.0.113.77 | VPN gateway | Further malformed request pattern | HTTP 400 |
| 08:16 | 192.0.2.45 | VPN gateway | Normal portal request | HTTP 200 |
| 08:20 | 203.0.113.77 | VPN gateway | Request pattern stops | No further event |

These addresses are reserved for documentation and examples. They are not live threat indicators.

Questions:
- Which source should be investigated first?
- What makes the request pattern unusual?
- Do HTTP 400 responses prove that exploitation failed?
- What additional server-side and device telemetry would you need?

**Important:** An HTTP response code alone does not prove whether code execution occurred.

## 7. Exercise C — Hunt for Suspicious VPN Web Activity in Sentinel

The query below assumes you have normalised web or reverse-proxy events into a custom table named `VpnWeb_CL`. The table and field names are examples; your environment may use different names.

```kusto
VpnWeb_CL
| where TimeGenerated > ago(24h)
| project TimeGenerated, SrcIpAddr, DstIpAddr,
          RequestMethod, RequestUri, HttpStatus,
          UserAgent, DeviceName
| order by TimeGenerated desc
```

Next, group repeated requests by source:

```kusto
VpnWeb_CL
| where TimeGenerated > ago(24h)
| summarize
    RequestCount = count(),
    DistinctUris = dcount(RequestUri),
    StatusCodes = make_set(HttpStatus, 10),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated)
    by SrcIpAddr, DstIpAddr
| where RequestCount >= 10 or DistinctUris >= 8
| order by RequestCount desc
```

Tasks:
- Run the query only if your workspace contains a matching table.
- If the table is unavailable, inspect the query and note which fields your log source provides.
- Identify repeated requests and unusual URI patterns.
- Do not treat request volume alone as proof of exploitation.

**Record:** Table used, time range, notable source IPs (redact if needed), and your assessment.

## 8. Exercise D — Review Firewall and VPN Events

Firewall event IDs and message formats vary by product, software release and logging configuration. Do not copy an event ID from an unrelated environment and assume it applies.

Review available logs for:
- VPN web service errors and restarts.
- Unexpected process or service behaviour, if process telemetry is available.
- Device crashes or failovers.
- Unusual administrative logins or configuration changes.
- Unexpected VPN sessions or authentication patterns.
- Changes to logging, access policies or device configuration.

Example Splunk search using illustrative field names:

```spl
index=firewall sourcetype=*vpn*
| search host="FW-VPN-01"
| table _time host src_ip dest_ip user action message
| sort _time
```

Adapt the index, sourcetype and field names to your environment.

Questions:
- Did the device report errors or service instability?
- Were there unexpected administrative actions?
- Did a suspicious request precede any unusual device event?
- Are logs complete for the investigation window?

## 9. Exercise E — Look for Post-Exploitation Evidence

A request to a vulnerable service is not the same as confirmed code execution. To assess possible compromise, review endpoint or appliance telemetry where available.

Look for:
- Unexpected child processes or commands associated with the appliance service.
- New or modified files outside expected update activity.
- Unexpected outbound connections from the firewall.
- Unusual privileged activity.
- Unauthorised configuration or account changes.
- Security monitoring or logging being disabled.

Do not run payloads or attempt to exploit a firewall. Use only approved telemetry and vendor-supported investigation procedures.

Questions:
1. Is there evidence beyond suspicious inbound requests?
2. Can you connect the evidence to the affected device and time window?
3. Is there a benign explanation, such as a health check or authorised maintenance?
4. What evidence is still missing?

## 10. Exercise F — Build an Investigation Timeline

Complete this table from the synthetic events and any lab telemetry you have:

| Time (UTC) | Source | Event | Evidence | Assessment |
|---|---|---|---|---|
| | | First suspicious request | | |
| | | Repeated request pattern | | |
| | | Firewall / VPN event | | |
| | | Authentication or admin event | | |
| | | Post-exploitation check | | |

Use one of these labels:
- **Observed:** directly present in the logs.
- **Suspicious:** unusual and requires further investigation.
- **Not observed:** no matching event found in the reviewed data.
- **Unable to assess:** required telemetry is unavailable.

## 11. Exercise G — Write Your SOC Assessment

Answer briefly:
1. Was the device running an affected release and configuration?
2. Was suspicious traffic observed?
3. Is there evidence of successful code execution?
4. Is there evidence of device compromise or service disruption?
5. Were unusual VPN sessions or administrative actions observed?
6. What is the current severity and why?
7. What additional evidence is required?

Use careful wording. For example:

- Good: “Repeated unusual requests were observed against the VPN web service. Available logs do not establish successful code execution.”
- Avoid: “The firewall was hacked” when the evidence only shows suspicious requests.

## 12. Recommended Defensive Response

Follow your organisation's incident-response process and Cisco's current advisory:
1. Confirm affected software releases and VPN configuration.
2. Prioritise upgrade to a Cisco fixed release according to the advisory.
3. Preserve relevant firewall, VPN, authentication and network telemetry.
4. Restrict exposure only through approved change control and business continuity procedures.
5. Investigate suspicious activity and any post-exploitation evidence.
6. Review administrative credentials and sessions if compromise is suspected.
7. Validate the fixed release and monitor the service after remediation.
8. Document actions, evidence, timestamps and approvals.

Do not rely on a workaround where Cisco states that no workaround addresses the vulnerability. Use the vendor advisory for the supported remediation.

## 13. MITRE ATT&CK

The findings report maps the disclosed exploitation of an internet-facing application to:

- **T1190 — Exploit Public-Facing Application**
- **Tactic:** Initial Access

This is a mapping of the disclosed vulnerability exploitation scenario. Do not add execution, persistence, credential access or other techniques unless separate evidence supports them.

Reference: https://attack.mitre.org/techniques/T1190/

## 14. Completion Checklist

- [ ] Checked the asset's software release and VPN configuration against Cisco's advisory.
- [ ] Identified whether the device is exposed.
- [ ] Reviewed synthetic VPN web request events.
- [ ] Reviewed available firewall and VPN logs.
- [ ] Checked for post-exploitation evidence.
- [ ] Built an investigation timeline.
- [ ] Wrote an evidence-based SOC assessment.
- [ ] Documented remediation and monitoring recommendations.
- [ ] Saved screenshots or query output, with sensitive values redacted.

## 15. Lab Results

**Execution date:**  
**SIEM / environment:**  
**Asset release and exposure status:**  
**Tables / sourcetypes reviewed:**  
**Suspicious activity observed:**  
**Post-exploitation evidence:**  
**Timeline summary:**  
**SOC assessment:**  
**Remediation recommendation:**  
**Evidence screenshots / exports:**  
**Next improvement:**

Do not mark this lab complete until you have performed the exercises and recorded actual results. If you only review the synthetic examples, label the work as a tabletop exercise rather than a completed SIEM investigation.

## 16. References

1. Cisco Security Advisory — CVE-2026-131524: https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-vpn-rce-r4rHZ4QV
2. CERT-EU Security Advisory 2026-028: https://cert.europa.eu/publications/security-advisories/2026-028
3. MITRE ATT&CK T1190 — Exploit Public-Facing Application: https://attack.mitre.org/techniques/T1190/
4. Incident 01 findings report: https://github.com/uday0103/Real-World-Cyber-Incident-Analysis/blob/main/Incident-01/findings.md

## Reproducible Exercise — Self-Contained KQL Dataset

Run this in Microsoft Sentinel Logs or another Kusto environment. The rows are fictional and use documentation-only IP ranges.

```kusto
let VpnEvents = datatable(TimeGenerated:datetime, SrcIpAddr:string, RequestUri:string, HttpStatus:int, DeviceName:string)
[
 datetime(2026-12-25T08:10:00Z), "198.51.100.24", "/remote/login", 200, "LAB-VPN-01",
 datetime(2026-12-25T08:12:00Z), "203.0.113.77", "/remote/portal", 400, "LAB-VPN-01",
 datetime(2026-12-25T08:13:00Z), "203.0.113.77", "/remote/portal", 400, "LAB-VPN-01",
 datetime(2026-12-25T08:14:00Z), "203.0.113.77", "/remote/session", 400, "LAB-VPN-01",
 datetime(2026-12-25T08:16:00Z), "192.0.2.45", "/remote/login", 200, "LAB-VPN-01"
];
VpnEvents
| summarize Requests=count(), ErrorResponses=countif(HttpStatus >= 400),
            FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
            Paths=make_set(RequestUri)
    by SrcIpAddr, DeviceName
| order by Requests desc
```

**Expected synthetic result:** 203.0.113.77 has 3 requests and 3 error responses. This is an investigation lead only; it does not prove exploitation or code execution. The other two sources each have one successful request.

**Evidence to save:** Query screenshot or exported result, query date, and a note explaining why HTTP 400 responses do not establish exploit success.
