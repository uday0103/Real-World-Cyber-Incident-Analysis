# Incident 10 — Bank of India Suspected Cybersecurity Incident

**Incident ID:** TL-2026-001  
**Organisation:** Bank of India (BOI)  
**Disclosure date:** 24 December 2026  
**Sector:** Banking / Financial Services  
**Incident type:** Attempted cyber incident; suspected customer credential compromise  
**Status:** Investigation ongoing in the latest public disclosure reviewed

## 1. Executive Summary

Bank of India disclosed that it detected an attempted cybersecurity incident in the transaction flow of its Universal Application (UA). The bank said credentials of a few customers were suspected to have been compromised.

As a precaution, BOI temporarily suspended fund transfer and beneficiary addition services across Retail Internet Banking, Retail Mobile Banking and Corporate Internet Banking. The bank said it had taken measures to safeguard affected customers and that a detailed assessment was underway.

Based on the findings available at the time of its disclosure, BOI said the incident had no material impact on domestic operations, financial performance or business continuity.

This report treats the event as a suspected credential-related incident. Public information reviewed does not confirm unauthorised transfers, financial loss, a successful account takeover, the initial access method or the number of affected customers.

## 2. What Happened

In a stock-exchange disclosure dated 24 December 2026 under Regulation 30 of SEBI LODR, Bank of India stated:
- An attempted cyber incident was detected in the transaction flow of its Universal Application.
- Credentials of a few customers were suspected to be compromised.
- Fund transfers and beneficiary additions were temporarily suspended across retail internet banking, retail mobile banking and corporate internet banking.
- The bank took measures to safeguard affected customers.
- A detailed assessment was underway.
- Based on findings available at that time, no material impact on domestic operations, financial performance or business continuity was reported.

## 3. Confirmed Facts vs Unknowns

### Confirmed by the bank's disclosure
- An attempted incident was detected in the Universal Application transaction flow.
- A few customer credentials were suspected to be compromised.
- The bank temporarily suspended fund transfers and beneficiary additions across the stated digital banking channels.
- The bank reported no material impact on domestic operations, financial performance or business continuity based on its findings at that time.
- The assessment was ongoing.

### Not publicly established in the disclosure reviewed
- How the suspected credentials were obtained.
- Whether any customer account was successfully accessed.
- Whether unauthorised transactions were completed.
- Whether customer funds or data were lost or accessed.
- The number of customers potentially affected.
- The specific vulnerability, malware, attacker or infrastructure involved.
- Whether the incident involved phishing, credential stuffing, malware, session theft or another method.

Do not describe this as confirmed theft or confirmed account takeover.

## 4. Technology and Attack Surface

The bank specifically identified the transaction flow of its Universal Application and the following digital banking channels:
- Retail Internet Banking.
- Retail Mobile Banking.
- Corporate Internet Banking.

The public disclosure does not provide the underlying architecture, API endpoints, authentication mechanism, transaction controls or affected application components. These details are therefore not inferred in this report.

## 5. Timeline

| Date | Event |
|---|---|
| 24 December 2026 | BOI disclosed that an attempted cyber incident had been detected in the Universal Application transaction flow. |
| 24 December 2026 | BOI reported temporary suspension of fund transfers and beneficiary additions across retail and corporate digital banking channels. |
| 24 December 2026 | BOI stated that a detailed assessment was underway and reported no material impact on domestic operations, financial performance or business continuity based on findings available at that time. |

The public disclosure reviewed does not specify the exact time of detection or the date the suspicious activity began.

## 6. Security Control Assessment

The public disclosure does not identify the technical root cause or establish which security controls failed. The following are defensive controls to review, not confirmed control failures:

1. **Strong customer authentication:** Review MFA and transaction authentication for high-risk actions.
2. **Credential protection:** Review password reuse, phishing exposure, credential stuffing protections and compromised-credential detection.
3. **Transaction monitoring:** Detect unusual beneficiary creation, transaction velocity, new payees and abnormal transfer patterns.
4. **Session security:** Review session creation, token lifetime, device binding and suspicious session reuse.
5. **Risk-based controls:** Apply additional verification for unusual devices, locations, payees or transaction behaviour.
6. **API and application monitoring:** Review authentication failures, abnormal request patterns and transaction-flow anomalies.
7. **Customer protection:** Have a process to notify potentially affected customers and protect accounts while facts are established.

## 7. SOC Investigation Workflow

A SOC team investigating a similar banking incident should:

### A. Establish scope
- Identify affected application components and digital banking channels.
- Confirm the time window and customer accounts involved.
- Preserve application, authentication, API gateway and transaction logs.
- Obtain the bank's incident-response timeline and approved indicators.

### B. Investigate authentication activity
- Review successful and failed sign-ins.
- Look for repeated failures followed by success.
- Identify unfamiliar devices, IP addresses, geographies and user agents.
- Compare activity with the customer's normal baseline.
- Check for unusual session creation or token use where logs are available.

### C. Investigate beneficiary and transfer activity
- Review new beneficiary creation and modifications.
- Identify transfers immediately following suspicious sign-ins or beneficiary changes.
- Compare amount, frequency, destination and timing with normal customer activity.
- Check whether transaction limits or additional verification were triggered.

### D. Correlate application and network telemetry
- Review API gateway and application logs for unusual request sequences.
- Investigate abnormal request rates, session reuse and authentication anomalies.
- Correlate source IP, device, account, session and transaction identifiers.
- Distinguish blocked attempts from successful actions.

### E. Assess customer impact
- Confirm whether credentials were actually used by an unauthorised party.
- Determine whether data was viewed or transactions were completed.
- Coordinate customer protection and notification through approved bank processes.
- Do not infer financial loss from a suspected credential compromise alone.

## 8. Illustrative Detection Logic

The following examples are conceptual detection starting points. They are not BOI-specific queries, and the bank's actual log schema is not public.

### A. Repeated authentication failures followed by success

Assumed table: `AuthenticationEvents_CL`.

```kusto
AuthenticationEvents_CL
| where TimeGenerated > ago(24h)
| summarize
    FailedAttempts = countif(Result_s == "Failure"),
    SuccessfulAttempts = countif(Result_s == "Success"),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated)
    by AccountId_s, SourceIP_s, DeviceId_s
| where FailedAttempts >= 5 and SuccessfulAttempts > 0
| order by LastSeen desc
```

### B. New beneficiary followed by a transfer

Assumed table: `BankingTransactionEvents_CL`.

```kusto
let NewBeneficiaries =
    BankingTransactionEvents_CL
    | where TimeGenerated > ago(24h)
    | where EventType_s == "BeneficiaryAdded"
    | project AccountId_s, BeneficiaryId_s,
              BeneficiaryTime = TimeGenerated;
let Transfers =
    BankingTransactionEvents_CL
    | where TimeGenerated > ago(24h)
    | where EventType_s == "Transfer"
    | project AccountId_s, BeneficiaryId_s,
              TransferTime = TimeGenerated,
              Amount = Amount_d, SourceIP = SourceIP_s;
NewBeneficiaries
| join kind=inner Transfers on AccountId_s, BeneficiaryId_s
| where TransferTime between (BeneficiaryTime .. BeneficiaryTime + 1h)
| project AccountId_s, BeneficiaryId_s,
          BeneficiaryTime, TransferTime, Amount, SourceIP
| order by TransferTime desc
```

### C. Unusual transaction velocity

Assumed table: `BankingTransactionEvents_CL`.

```kusto
BankingTransactionEvents_CL
| where TimeGenerated > ago(1h)
| where EventType_s == "Transfer"
| summarize
    TransferCount = count(),
    TotalAmount = sum(Amount_d),
    UniqueBeneficiaries = dcount(BeneficiaryId_s)
    by AccountId_s, bin(TimeGenerated, 10m)
| where TransferCount >= 5 or UniqueBeneficiaries >= 3
| order by TimeGenerated desc
```

Thresholds must be baselined and tuned. Legitimate customer activity can also trigger these patterns.

## 9. MITRE ATT&CK

No specific ATT&CK technique is assigned in this report.

The public disclosure only states that customer credentials were suspected to be compromised. It does not establish how they were obtained or what an attacker did with them. Mapping phishing, credential stuffing, valid-account use or other techniques without further evidence would be speculative.

## 10. Response Priorities

For a similar suspected banking credential incident:
1. Preserve authentication, session, application, API and transaction logs.
2. Identify potentially affected customer accounts.
3. Apply approved account protection measures and additional verification.
4. Review beneficiary creation and transfer activity for suspicious sequences.
5. Revoke suspicious sessions and reset credentials where evidence and incident policy justify it.
6. Investigate possible credential theft and follow-on account activity.
7. Coordinate customer communication and regulatory reporting through the bank's established process.
8. Restore suspended services only after the bank's security and operational teams approve.

## 11. Practical Lab

The companion `lab.md` contains a synthetic banking authentication and transaction investigation. It uses sample data only and does not connect to BOI systems or real customer accounts.

## 12. Key Lessons

- A suspected credential compromise should be investigated without prematurely declaring account takeover or financial theft.
- Beneficiary creation and fund transfers should be correlated with authentication and session telemetry.
- Temporary suspension of high-risk transaction functions can reduce exposure while an investigation is underway.
- SOC teams need application, identity, API and transaction logs to build a reliable timeline.
- Public incident reporting may not reveal the exact attack method or affected customer count.

## 13. Sources

1. Bank of India, Regulation 30 disclosure under SEBI LODR, dated 24 December 2026: https://nsearchives.nseindia.com/corporate/BANKINDIA2_24122026194751_SKM_36726122414200.pdf
2. Financial Express, *BOI halts online fund transfers after cyber scare; SBI Life detects suspicious activity*, 25 December 2026: https://www.financialexpress.com/business/banking-finance/boi-halts-online-fund-transfers-after-cyber-scare-sbi-life-detects-suspicious-activity/4419047/
3. Moneycontrol, *Impact, customers and services affected: What we know about Bank of India cyberattack so far*, 25 December 2026: https://www.moneycontrol.com/news/india/impact-customers-and-services-affected-what-we-know-about-bank-of-india-cyberattack-so-far-14111388.html

## 14. Scope and Limitations

This report is an independent analysis based on Bank of India's public regulatory disclosure and secondary reporting. It does not use BOI internal logs, customer data or investigation findings.

The bank's disclosure described suspected customer credential compromise and an attempted incident. The technical access method, confirmed account impact, financial loss, attacker identity and affected customer count were not established in the sources reviewed.

The KQL examples use assumed custom table names and fields. They are illustrative detection logic, not tested BOI detections. No lab execution or real-world investigation is claimed.
