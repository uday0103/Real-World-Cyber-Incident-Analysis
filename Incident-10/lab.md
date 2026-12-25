# Incident 10 — Bank of India Suspected Cybersecurity Incident SOC Lab

**Incident ID:** TL-2026-001  
**Scenario:** Investigate suspected customer credential compromise and unusual digital banking transactions  
**Lab status:** Planned — execute the exercises and record actual results before marking this lab complete.

## 1. Objective

Practise investigating a suspected banking credential incident using synthetic authentication, beneficiary and transfer events.

You will:
- Review failed and successful authentication events.
- Identify unusual sign-in patterns.
- Correlate beneficiary creation with transfers.
- Detect unusual transaction velocity.
- Build a timeline and write an evidence-based SOC assessment.

This lab does not connect to Bank of India systems and does not use real customer information.

## 2. Incident Background

On 24 December 2026, Bank of India disclosed an attempted cyber incident in the transaction flow of its Universal Application. The bank said credentials of a few customers were suspected to be compromised.

BOI temporarily suspended fund transfers and beneficiary additions across Retail Internet Banking, Retail Mobile Banking and Corporate Internet Banking. It reported no material impact on domestic operations, financial performance or business continuity based on the findings available at the time. A detailed assessment was underway.

The public disclosure did not confirm account takeover, unauthorised transfers, financial loss or the initial access method.

## 3. Requirements

- Microsoft Sentinel or another SIEM that supports KQL, or an offline text editor for query review.
- Synthetic event data in the examples below.
- No connection to any real banking system.
- Do not use real customer account numbers, credentials, IP addresses or transaction data.

## 4. Synthetic Scenario Data

Use this fictional data for reasoning. It is not BOI telemetry.

| Time (UTC) | Account | Event | Source IP | Details |
|---|---|---|---|---|
| 09:00 | ACCT-1001 | Login failure | 198.51.100.24 | Incorrect password |
| 09:02 | ACCT-1001 | Login failure | 198.51.100.24 | Incorrect password |
| 09:04 | ACCT-1001 | Login success | 198.51.100.24 | New device |
| 09:08 | ACCT-1001 | Beneficiary added | 198.51.100.24 | BEN-9001 |
| 09:12 | ACCT-1001 | Transfer | 198.51.100.24 | BEN-9001; amount 48,000 |
| 09:20 | ACCT-1002 | Login success | 203.0.113.18 | Known device |
| 09:24 | ACCT-1002 | Transfer | 203.0.113.18 | Existing beneficiary; amount 2,000 |
| 09:26 | ACCT-1002 | Transfer | 203.0.113.18 | Existing beneficiary; amount 2,500 |

The IP ranges shown are reserved for documentation and examples. They are not live indicators.

## 5. Exercise A — Review Authentication Events

Assumed custom table: `AuthenticationEvents_CL`.

```kusto
AuthenticationEvents_CL
| where TimeGenerated > ago(24h)
| project TimeGenerated, AccountId_s,
          Result_s, SourceIP_s, DeviceId_s,
          Application_s
| order by TimeGenerated asc
```

Questions:
1. Which account has repeated authentication failures?
2. Did a successful sign-in follow those failures?
3. Was a new device involved?
4. What additional evidence would you request before concluding account compromise?

## 6. Exercise B — Detect Failures Followed by Success

```kusto
AuthenticationEvents_CL
| where TimeGenerated > ago(24h)
| summarize
    FailedAttempts = countif(Result_s == "Failure"),
    SuccessfulAttempts = countif(Result_s == "Success"),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated)
    by AccountId_s, SourceIP_s, DeviceId_s
| where FailedAttempts >= 2 and SuccessfulAttempts > 0
| order by LastSeen desc
```

Record:
- Account:
- Source IP:
- Device:
- Failed attempts:
- Successful attempts:
- Assessment:

A failed-then-successful sequence is a lead for investigation, not proof of credential theft.

## 7. Exercise C — Correlate New Beneficiary and Transfer

Assumed custom table: `BankingTransactionEvents_CL`.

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

Questions:
1. Was a transfer made shortly after a new beneficiary was added?
2. How much time passed between the events?
3. Did the same account and source IP appear in both events?
4. What customer verification or transaction approval evidence is required?

## 8. Exercise D — Review Transaction Velocity

```kusto
BankingTransactionEvents_CL
| where TimeGenerated > ago(1h)
| where EventType_s == "Transfer"
| summarize
    TransferCount = count(),
    TotalAmount = sum(Amount_d),
    UniqueBeneficiaries = dcount(BeneficiaryId_s)
    by AccountId_s, bin(TimeGenerated, 10m)
| order by TimeGenerated desc
```

Identify:
- Accounts with multiple transfers in a short window.
- Unusual total amounts.
- Transfers to multiple new beneficiaries.

Tune thresholds against normal behaviour. A high transaction count is not automatically malicious.

## 9. Exercise E — Build an Investigation Timeline

| Time (UTC) | Account | Event | Evidence source | Assessment |
|---|---|---|---|---|
| | | Authentication failure | | |
| | | Authentication success | | |
| | | Beneficiary added | | |
| | | Transfer | | |

Correlate using account ID, device, source IP, session identifier and transaction reference where available.

## 10. Exercise F — Write the SOC Assessment

Answer using only the available synthetic events:
1. Which account requires further investigation?
2. Is there a sequence of failed logins followed by success?
3. Was a new device involved?
4. Was a beneficiary added?
5. Did a transfer follow the beneficiary addition?
6. Is there evidence of successful unauthorised access?
7. Is there evidence of financial loss?
8. Which additional logs or customer verification records are required?

Use these assessment labels:
- **Confirmed in lab:** directly supported by the synthetic events.
- **Suspicious:** requires further investigation.
- **Not observed:** no matching event was present.
- **Unable to assess:** the required telemetry is unavailable.

Do not convert a suspicious sequence into a confirmed compromise.

## 11. Recommended Response Workflow

For a real banking incident, follow the organisation's approved playbooks:
- Preserve identity, application, API and transaction logs.
- Identify potentially affected accounts.
- Apply approved protective controls.
- Review new beneficiary and transfer activity.
- Revoke suspicious sessions where appropriate.
- Reset credentials only where justified by evidence and policy.
- Coordinate customer communication and fraud response.
- Restore suspended services only after security and operational approval.

## 12. Completion Checklist

- [ ] Reviewed authentication events.
- [ ] Identified failed-then-successful login sequences.
- [ ] Correlated beneficiary creation and transfers.
- [ ] Reviewed transaction velocity.
- [ ] Built an event timeline.
- [ ] Documented evidence and unknowns.
- [ ] Wrote a SOC assessment.
- [ ] Captured screenshots or exported synthetic query results.

## 13. Results

**Lab execution date:**  
**Environment:**  
**Tables used:**  
**Authentication findings:**  
**Beneficiary findings:**  
**Transfer findings:**  
**Timeline:**  
**SOC assessment:**  
**Evidence screenshots / exports:**  
**Next improvement:**

Do not mark this lab complete until you have executed the exercise and recorded actual results. All example data is synthetic.

## References

- [Incident 10 findings report — Bank of India suspected cybersecurity incident](https://github.com/uday0103/Real-World-Cyber-Incident-Analysis/blob/main/Incident-10/findings.md)
- [Bank of India regulatory disclosure — NSE filing, 24 December 2026](https://nsearchives.nseindia.com/corporate/BANKINDIA2_24122026194751_SKM_36726122414200.pdf)
