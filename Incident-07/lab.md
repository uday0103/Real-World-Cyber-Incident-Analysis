# Incident 07 — Client-Side Supply-Chain SOC Lab

**Incident ID:** TL-2026-008  
**Scenario:** Malicious JavaScript delivered through a trusted third-party web experimentation platform  
**Lab status:** Planned — record actual query results and evidence before marking the lab complete.

## 1. Objective

Practise how a SOC or web-security analyst can investigate suspicious third-party JavaScript changes and determine whether a website may have delivered unexpected code to visitors.

This lab focuses on:
- Third-party script inventory and integrity.
- Project or tag-manager change history.
- Content Security Policy (CSP) reports.
- Browser network connections.
- Payment-page and cryptocurrency workflow exposure.
- Building an evidence-based incident timeline.

This is a defensive exercise. Do not inject code into a live website or test against a real third-party platform.

## 2. Scenario

Use this simulated scenario:

A company uses a third-party experimentation platform to load JavaScript on its public website. A monitoring alert reports that the script content changed unexpectedly, although the script URL and hosting domain remain the same. Browser telemetry then shows a new external destination and CSP violation reports on some pages.

Your task is to determine:
1. Which pages loaded the changed script?
2. When did the script content change?
3. Did the browser attempt to connect to an unfamiliar destination?
4. Did CSP block the activity or only report it?
5. Were payment or authentication pages in scope?
6. What evidence is needed before declaring impact?

These events are simulated and are not additional claims about any named victim.

## 3. Lab Requirements

Use one of the following:
- A controlled website or local static test page with synthetic browser telemetry.
- Microsoft Sentinel with custom tables populated from synthetic CSV data.
- A web-security monitoring tool that records script URLs, SHA-256 hashes, CSP reports and browser requests.

Create or ingest these example custom tables only if your environment supports them:

| Example table | Purpose |
|---|---|
| `BrowserScriptInventory_CL` | Script URL, hash, page URL, device and timestamp |
| `CspReports_CL` | Document URL, blocked URL, directive and disposition |
| `BrowserNetworkEvents_CL` | Browser destination, initiating script and page |
| `ThirdPartyProjectAudit_CL` | Project changes, actor, action and timestamp |

The table names and fields below are illustrative. Your actual connector may use different names.

## 4. Exercise A — Build a Third-Party Script Inventory

Create a list of scripts loaded by your authorised test page.

Record:
- Script URL and source domain.
- Business owner and purpose.
- Pages where the script runs.
- Whether the script is required on payment or login pages.
- Approved version or SHA-256 hash, if available.

**Questions:**
1. Which scripts are loaded from third-party domains?
2. Are any scripts unnecessary on sensitive pages?
3. Is there an owner responsible for reviewing each script?

## 5. Exercise B — Compare Script Hashes

If you have script inventory telemetry in `BrowserScriptInventory_CL`, run:

```kusto
BrowserScriptInventory_CL
| where TimeGenerated > ago(7d)
| summarize FirstSeen=min(TimeGenerated),
            LastSeen=max(TimeGenerated),
            Pages=dcount(PageUrl),
            Devices=dcount(DeviceId)
    by ScriptUrl, ScriptSha256
| order by FirstSeen desc
```

Compare the hashes with your approved baseline.

**Questions:**
1. Did the content hash change while the URL stayed the same?
2. Which pages loaded the changed version?
3. Is the change expected and approved?
4. Can you retrieve the previous version for comparison?

A hash change is a signal to investigate, not proof of malicious code.

## 6. Exercise C — Review CSP Reports

If CSP reports are ingested into `CspReports_CL`, run:

```kusto
CspReports_CL
| where TimeGenerated > ago(7d)
| project TimeGenerated, DocumentUri,
          BlockedUri, ViolatedDirective,
          SourceFile, Disposition
| order by TimeGenerated desc
```

Review:
- Unexpected script sources.
- Unrecognised connect-src destinations.
- Whether the report shows `enforce` or `report`.
- Which pages generated the violation.

**Important:** A report-only policy records violations but does not block the resource. Confirm enforcement before concluding that CSP prevented execution.

## 7. Exercise D — Review Browser Network Activity

If browser network events are available in `BrowserNetworkEvents_CL`, run:

```kusto
BrowserNetworkEvents_CL
| where TimeGenerated > ago(7d)
| summarize Requests=count(),
            Pages=dcount(PageUrl),
            Users=dcount(UserId)
    by DestinationHost, InitiatingScriptUrl
| order by Requests desc
```

Investigate:
- New external destinations.
- Requests initiated by unfamiliar scripts.
- Unexpected connections from payment or login pages.
- Whether the destination is approved for the script's business purpose.

Do not treat a destination as malicious solely because it is unfamiliar. Validate it against the organisation's approved service inventory and threat intelligence.

## 8. Exercise E — Review Project and Tag Changes

If your lab has project audit events in `ThirdPartyProjectAudit_CL`, run:

```kusto
ThirdPartyProjectAudit_CL
| where TimeGenerated > ago(30d)
| project TimeGenerated, ProjectName,
          Actor, Action, ChangedField,
          PreviousValue, NewValue
| order by TimeGenerated desc
```

Look for:
- Unapproved Project JavaScript changes.
- Unexpected user or role changes.
- Archived projects being reactivated.
- Changes outside normal release windows.
- Missing change tickets or approvals.

If the vendor does not provide these logs, record the visibility gap and request an incident-specific audit export.

## 9. Exercise F — Assess Sensitive Page Exposure

Build a list of pages where the third-party script was active:
- Payment and checkout pages.
- Login and account pages.
- Cryptocurrency transfer or wallet pages.
- General content pages.

For each page, record whether it used:
- First-party payment form fields.
- Hosted payment iframes.
- A strict enforced CSP.
- Client-side script integrity monitoring.

Do not assume payment iframe data was accessible to the script. The Optimizely incident reporting specifically distinguished hosted payment fields from fields entered directly into the website.

## 10. Exercise G — Build an Evidence Timeline

Use actual events from your lab:

| Time (UTC) | Evidence source | Event | Page / project | Assessment |
|---|---|---|---|---|
| | Script inventory | Hash changed | | |
| | Project audit | JavaScript modified | | |
| | CSP report | Policy violation | | |
| | Browser network | External request | | |
| | Payment / fraud | Unusual transaction | | |

Preserve the original event, source, timestamp and hash where possible. Avoid relying only on a current script download: the malicious version may already have been removed.

## 11. Exercise H — Write a SOC Assessment

Answer using only evidence collected in your lab:

1. Was an unexpected script change observed?
2. Which pages loaded the changed script?
3. Did the browser attempt an unfamiliar outbound connection?
4. Did CSP block the connection or only report it?
5. Were payment or authentication pages exposed?
6. Is there evidence of data theft or fraudulent transactions?
7. Which vendor-side logs or records are missing?

Choose a conclusion:
- **Confirmed in lab:** supported by collected events.
- **Suspicious, needs validation:** unusual activity exists but is not conclusive.
- **Not observed:** no supporting event was found in available data.
- **Unable to assess:** required telemetry is unavailable.

## 12. Defensive Response Considerations

For a real incident, coordinate with web operations, AppSec, the third-party vendor, payment operations and incident response.

Depending on evidence and authorisation:
- Disable or remove the affected third-party snippet from sensitive pages.
- Preserve script versions, hashes, response headers and project history.
- Review and restrict third-party project permissions.
- Check CSP reports and browser outbound requests.
- Assess payment and cryptocurrency activity during the exact exposure window.
- Coordinate with payment providers and relevant fraud teams.
- Restore a known-clean script version and verify its integrity.
- Retain evidence before logs or historical script versions expire.

Do not run these actions against a production site as part of this learning lab.

## 13. Completion Checklist

- [ ] Built a third-party script inventory.
- [ ] Recorded script hashes.
- [ ] Compared script hashes with an approved baseline.
- [ ] Reviewed CSP reports and enforcement mode.
- [ ] Reviewed browser network destinations.
- [ ] Reviewed third-party project audit events.
- [ ] Identified whether sensitive pages were in scope.
- [ ] Built a timeline from actual lab evidence.
- [ ] Documented telemetry gaps.
- [ ] Wrote an evidence-based SOC assessment.

## 14. Results

**Lab execution date:**  
**Environment:**  
**Script inventory / hashes:**  
**CSP findings:**  
**Browser network findings:**  
**Project audit findings:**  
**Evidence screenshots / exports:**  
**Conclusion:**  
**Next improvement:**

Do not mark this lab complete until the exercises have been run and actual results have been recorded. No Optimizely internal data is used in this lab.

## References

- [Incident 07 findings report — Optimizely client-side supply-chain attack](https://github.com/uday0103/Real-World-Cyber-Incident-Analysis/blob/main/Incident-07/findings.md)
- [Optimizely security incident update](https://www.optimizely.com/field-notes/articles/web-experimentation-security-incident-update)
- [Report URI research](https://blog.report-uri.com/worlds-largest-brands-infected-with-malware-via-optimizely/)
- [Microsoft Sentinel documentation](https://learn.microsoft.com/azure/sentinel/)

## Reproducible Exercise — Synthetic Script Integrity and Browser Events

The custom tables in the earlier examples are not built-in Sentinel tables. Use this self-contained query first; it does not require custom-table ingestion or a live website.

```kusto
let Events = datatable(TimeGenerated:datetime, EventType:string, Page:string, Actor:string, Detail:string)
[
 datetime(2026-12-25T14:00:00Z), "ScriptBaseline", "/checkout", "script-monitor", "Approved SHA256: aaa111",
 datetime(2026-12-25T14:05:00Z), "ScriptObserved", "/checkout", "browser-lab", "Observed SHA256: bbb222",
 datetime(2026-12-25T14:06:00Z), "CSPReport", "/checkout", "browser-lab", "connect-src violation; disposition=report",
 datetime(2026-12-25T14:07:00Z), "BrowserRequest", "/checkout", "browser-lab", "Request to unapproved.example.test",
 datetime(2026-12-25T14:12:00Z), "ProjectAudit", "project-lab", "admin-lab", "Project JavaScript edited"
];
Events
| order by TimeGenerated asc
```

**Expected synthetic result:** The observed script hash differs from the baseline; the CSP event is report-only, not an enforced block; a browser request and project edit are also present. These are linked sample events, not proof of data theft or actual payment-page compromise.

**Evidence to save:** Timeline screenshot and a note explaining why report-only CSP must not be described as blocking the request.
