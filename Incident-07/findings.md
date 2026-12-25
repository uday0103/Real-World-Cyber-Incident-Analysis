# Incident 07 — Optimizely Web Client-Side Supply-Chain Attack

**Incident ID:** TL-2026-008  
**Organisation:** Optimizely and affected customer organisations  
**Incident date:** 16 November 2026  
**Sector:** Web platforms / Retail / Finance / Technology / Media  
**Incident type:** Third-party platform compromise; unauthorised client-side JavaScript modification  
**Status:** Independent analysis based on public reporting

## 1. Executive Summary

On 16 November 2026, an attacker exploited a flaw in the Optimizely Web Experimentation account signup flow. The attacker impersonated users on customer accounts and inserted malicious JavaScript into some customer projects.

The affected scripts were then served to website visitors through Optimizely's normal JavaScript delivery path. This meant malicious code could run in a visitor's browser without the affected organisation's own web server or source repository being changed.

Report URI identified 188 infected snippets associated with 178 organisations after examining 1,611 Optimizely snippets. The injected code attempted to replace cryptocurrency wallet addresses, capture payment-card details entered directly into website forms, collect certain browser-accessible data and deliver iOS exploit chains.

This case shows why third-party JavaScript is part of an organisation's attack surface. A trusted script provider can influence what executes in the browser, including on payment and account pages.

## 2. What Happened

Optimizely Web Experimentation allows customers to add a JavaScript snippet to their websites. The snippet can include a customer-editable Project JavaScript field that runs on pages where the snippet is installed.

Optimizely's 25 November update explains that the attacker abused a legacy free-trial signup flow. The attacker created trial accounts and used publicly available information to identify real customer users. A legacy impersonation feature then allowed the attacker to act as those users and edit Project JavaScript.

Optimizely stated that:
- No customer passwords or credentials were stolen.
- No Optimizely administrator account was compromised.
- Only Web Experimentation was affected; Feature Experimentation, SDKs and legacy Full Stack were not affected.
- The injected script ran in visitors' browsers on pages loading affected snippets.

The injected code loaded an additional script from attacker-controlled infrastructure. Report URI observed several loader versions, including an encoded URL and an inline fallback. The script was rebuilt multiple times during the day.

## 3. Timeline

All times below are UTC on 16 November 2026 unless stated otherwise.

| Time / Date | Publicly reported event |
|---|---|
| 13 November, 18:40 | Optimizely says the attacker created test accounts. |
| 00:37 | Attacker began probing the signup flaw. |
| 01:20 | Early test code appeared in a small number of customer projects. |
| 07:51 | First malicious code was written to a customer project; main attack spread. |
| 13:34 | Optimizely detected the incident after a customer reported a malicious script. |
| 13:43 | A card-skimming version appeared, according to Optimizely and researchers. |
| 16:06 | Optimizely began blocking the malicious outbound code. |
| 16:10 | Optimizely fixed the signup-flow flaw. |
| 16:52–16:53 | Attacker sessions were ended and tokens revoked. |
| 22:24 | Injected code was removed from all affected projects. |

Per-customer exposure times may differ. Optimizely advised customers to obtain their own project-specific window.

## 4. Reported Scope and Impact

Report URI examined 1,611 distinct Optimizely snippets and found 188 infected snippets associated with 178 organisations. The researcher noted that the actual number could be higher because the investigation could only examine snippets it had identified.

The campaign affected organisations across sectors including banking and finance, technology, retail, media, travel and healthcare.

The payload had several capabilities:

### Cryptocurrency address replacement
The script searched for cryptocurrency wallet addresses and attempted to replace them with attacker-controlled addresses. It could modify page content, form fields, links and clipboard-related activity. Report URI identified cryptocurrency transfers to attacker wallets.

### Payment-card skimming
A later version monitored form submissions and browser requests for card numbers, expiry dates and CVV values. It could access fields entered directly into the website's own forms. Cards entered into hosted payment iframes such as Stripe or Adyen were not accessible to this script.

### Browser data collection
When a wallet address was replaced near payment or wallet-related wording, the script sent the page URL, JavaScript-accessible cookies, original address and a screenshot to attacker infrastructure. Cookies marked HttpOnly were not accessible through document.cookie.

### iOS exploit delivery
The script attempted to load additional exploit chains on some iPhones and iPads. Researchers identified Coruna and DarkSword. Optimizely said it had no reports of infected devices at the time of its public update; successful device compromise was not established.

## 5. What Was and Was Not Confirmed

**Confirmed in public reporting**
- A flaw in the Web Experimentation signup flow was exploited.
- Customer users were impersonated without stealing their passwords.
- Project JavaScript was modified.
- Malicious code was delivered through affected website snippets.
- 188 infected snippets across 178 organisations were identified by Report URI.
- Optimizely fixed the flaw, ended attacker sessions, revoked tokens and removed injected code.
- Report URI identified cryptocurrency transfers to attacker-controlled wallets.

**Not established**
- The complete number of visitors who received the malicious script.
- The number of payment-card details successfully captured.
- The number of visitors whose cookies or screenshots were exfiltrated.
- Whether any iOS devices were successfully compromised.
- The complete final financial impact across all victims.
- The final findings of Optimizely's independent forensic investigation.

Do not claim that all 178 organisations suffered a confirmed internal network breach or confirmed customer-data theft.

## 6. Security Control Assessment

Public reporting identifies the signup-flow weakness and the attacker’s ability to impersonate customer users. It does not prove that every affected customer lacked specific web-security controls.

Controls worth assessing in organisations that rely on third-party scripts:

1. **Third-party script inventory:** maintain an inventory of scripts, owners, business purpose, source and pages where each script runs.
2. **JavaScript integrity monitoring:** record script hashes and alert on unexpected content changes, even when the URL and domain remain the same.
3. **Content Security Policy (CSP):** use an enforced, restrictive policy for script sources and outbound connections. Report-only CSP is useful for testing but does not block malicious code.
4. **Script minimisation:** avoid loading experimentation or marketing scripts on sensitive pages unless required.
5. **Vendor access governance:** review vendor project permissions, session controls, audit logs and change history.
6. **Payment-page protection:** use hosted payment fields where appropriate and monitor payment-page script changes in line with PCI DSS requirements.
7. **Browser-side visibility:** collect CSP reports, client-side script inventory, browser network events and relevant fraud telemetry.
8. **Incident readiness:** retain historical script versions, project audit logs, CDN/WAF logs and payment/fraud records.

These are defensive recommendations, not claims that affected customers failed to implement each control.

## 7. SOC Investigation Approach

A SOC team should investigate the website supply chain and the browser execution path, not only the organisation's servers.

### A. Third-party project changes
- Review Optimizely project history and administrative audit events.
- Identify unexpected changes to Project JavaScript.
- Check whether archived projects were reopened.
- Confirm the exact customer-specific exposure window with the vendor.

### B. Script integrity
- Compare current script hashes with previously recorded versions.
- Identify new or modified scripts loaded from trusted third-party domains.
- Preserve the affected script bytes, response headers, SHA-256 hash and collection time.
- Check for external loaders and unexpected use of eval or dynamically created script elements.

### C. Browser and network telemetry
- Review CSP violation reports.
- Identify unexpected browser connections to unfamiliar domains.
- Correlate the page URL, script hash, timestamp and visitor session where lawful and available.
- Review CDN, WAF and web telemetry for the exposure window.

### D. Payment and fraud telemetry
- Review payment attempts and fraud alerts during the affected window.
- Investigate unusual wallet-address changes or transfers.
- Coordinate with payment providers and fraud teams.
- Do not assume that every visitor to an affected site had payment information stolen.

### E. Scope and evidence
- Determine which pages loaded the affected snippet.
- Identify whether those pages contained first-party payment fields or cryptocurrency transfer workflows.
- Check whether a strict CSP blocked the injected loader or its outbound connections.
- Preserve evidence before scripts or logs expire.

## 8. Illustrative Detection Ideas

The following are examples of detection logic. They are not Optimizely-specific Sentinel tables and have not been tested against victim telemetry. Adapt table and field names to the data actually collected.

### A. Detect unexpected script hashes

If browser script inventory is ingested into a custom table named `BrowserScriptInventory_CL`:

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

Compare hashes with an approved baseline. A new hash is an investigation lead, not proof of malicious activity.

### B. Review CSP violation reports

If CSP reports are ingested into `CspReports_CL`:

```kusto
CspReports_CL
| where TimeGenerated > ago(7d)
| project TimeGenerated, DocumentUri,
          BlockedUri, ViolatedDirective,
          SourceFile, Disposition
| order by TimeGenerated desc
```

Prioritise unexpected script sources and outbound connections on sensitive pages. Confirm whether the policy was enforced or report-only.

### C. Review unexpected browser connections

If browser network events are ingested into `BrowserNetworkEvents_CL`:

```kusto
BrowserNetworkEvents_CL
| where TimeGenerated > ago(7d)
| summarize Requests=count(),
            Pages=dcount(PageUrl),
            Users=dcount(UserId)
    by DestinationHost, InitiatingScriptUrl
| order by Requests desc
```

Enrich unfamiliar destinations and compare them with the approved third-party service inventory.

## 9. MITRE ATT&CK Mapping

These are cautious mappings to the reported behaviours. They are not a complete attacker profile.

| Technique | Mapping | Rationale |
|---|---|---|
| T1195.002 — Compromise Software Supply Chain | Supply-chain compromise | Malicious code was delivered to customer websites through a third-party web experimentation service. This is a useful high-level mapping of the supply-chain impact. |
| T1189 — Drive-by Compromise | Initial access / user exposure | Visitors' browsers received malicious code when they visited affected websites. Use this mapping for the browser-delivery behaviour, not as a claim that every visitor's device was compromised. |
| T1059.007 — JavaScript | Command and scripting interpreter | The injected payload executed JavaScript in visitors' browsers. |

The exact ATT&CK mapping should be revisited if the final forensic report provides additional detail.

## 10. Response and Recovery

Optimizely's public update states that it:
- Fixed the vulnerable signup flow.
- Ended attacker sessions and revoked tokens.
- Removed malicious code from affected projects.
- Restored affected projects to clean versions.
- Reviewed project history and re-archived projects reopened by the attacker.
- Engaged Mandiant to support the investigation.
- Strengthened account creation, sign-in and internal support-tool controls.

For affected customers, Optimizely recommended reviewing the pages that loaded the snippet during the exposure window, CSP reports, browser outbound requests, payment and cryptocurrency activity, and retaining relevant web, CDN, WAF and fraud logs.

## 11. Practical SOC Lab

The companion `lab.md` file contains a safe investigation exercise focused on script integrity, CSP reports, browser network activity and third-party project audit history. It uses synthetic or authorised telemetry and does not reproduce the attack against a live website.

## 12. Key Lessons

- A trusted third-party script can become a path to compromise visitors.
- A script URL or trusted CDN domain does not guarantee that the code content is safe.
- Script hashes and historical versions help establish what actually ran in a browser.
- CSP can block unauthorised script sources when configured and enforced correctly.
- Payment pages and cryptocurrency workflows need additional client-side security monitoring.
- SOC teams need visibility into browser-side activity, not only servers and endpoints.

## 13. Sources

1. Optimizely, *Web Experimentation security incident update*, 25 November 2026: https://www.optimizely.com/field-notes/articles/web-experimentation-security-incident-update
2. Optimizely, *Security Incident Initial Report for Customers – Optimizely Web Experimentation*, 17 November 2026: https://pages.optimizely.com/rs/947-RKE-048/images/Security%20Incident%20Report%20-%20Optimizely%20Web%20Experimentation%20-%20Nov%2017%202026.pdf
3. Scott Helme / Report URI, *World's Largest Brands Infected With Malware Via Optimizely*, 16 November 2026: https://blog.report-uri.com/worlds-largest-brands-infected-with-malware-via-optimizely/
4. Reuters, *Popular websites compromised in bid to steal crypto, target iPhone users*, 17 November 2026: https://www.reuters.com/legal/government/popular-websites-subverted-bid-steal-crypto-target-iphone-users-2026-11-17/
5. CERT-EU, *Cyber Brief (November 2026)*: https://www.cert.europa.eu/publications/threat-intelligence/cb26-12/
6. MITRE ATT&CK — T1195.002: https://attack.mitre.org/techniques/T1195/002/
7. MITRE ATT&CK — T1189: https://attack.mitre.org/techniques/T1189/
8. MITRE ATT&CK — T1059.007: https://attack.mitre.org/techniques/T1059/007/

## 14. Scope and Limitations

This is an independent learning report based on public sources. It does not use Optimizely's internal logs, customer project records, browser telemetry or Mandiant's forensic report. Optimizely stated that its investigation was ongoing in its 25 November update.

The number of organisations with infected snippets is based on Report URI's research sample. It is not a confirmed count of organisations with internal network compromise or confirmed customer-data theft.

The KQL examples use illustrative custom table names and assumed fields. They must be adapted to an actual authorised lab dataset and tested before operational use.
