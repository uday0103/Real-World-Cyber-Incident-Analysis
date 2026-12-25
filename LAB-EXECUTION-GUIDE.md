# Lab Execution Guide

This guide explains how to run the self-contained synthetic KQL exercises in Incident 01–10.

## What these exercises are

Each incident lab contains a section titled **Reproducible Exercise**. Its KQL query creates a small fictional dataset in memory with the Kusto `datatable` operator. It does not need a custom Sentinel table, a production connector, a real victim environment or access to the affected organisation.

The sample rows are designed to practise query reading, event ordering and evidence-based assessment. They are not real incident logs and do not prove that a named organisation experienced the sample activity.

## Run an exercise

1. Open a Microsoft Sentinel workspace where you are authorised to work.
2. Select **Logs**.
3. Open the relevant incident's `lab.md` file in this repository.
4. Find **Reproducible Exercise** and copy the complete KQL code block.
5. Paste the query into the Logs query editor and run it.
6. Compare the returned rows with the **Expected synthetic result** note below the query.
7. Save a screenshot or export of the result. Keep the query, date, environment and output together.
8. Write a short assessment that separates observed synthetic events from your interpretation.

If you do not have access to a Sentinel workspace, do not claim that the query was executed. You can still review the query logic, but mark the exercise as **reviewed only — not executed**.

## What to capture as evidence

For each incident, record:

| Field | What to include |
|---|---|
| Incident | Incident number and lab title |
| Execution date | Date and time, including timezone |
| Environment | Sentinel workspace or other Kusto environment; do not expose tenant IDs |
| Query | Exact query or a saved copy/version |
| Output | Screenshot or exported synthetic result |
| Observation | What the returned rows show |
| Assessment | What the evidence supports and does not support |
| Limitation | Synthetic data, missing fields, or unavailable telemetry |

Redact tenant names, email addresses, tokens, internal IP addresses and other sensitive values before adding evidence to a public repository.

## Important distinctions

- **Query prepared:** the query exists in the report.
- **Query reviewed:** the syntax and intended logic were inspected.
- **Synthetic query executed:** the self-contained query was run and its sample output was captured.
- **Real telemetry investigated:** authorised environment logs were queried and the data source, time range and evidence were recorded.

Do not describe a synthetic query as a real incident detection. Do not describe expected output as actual output. Do not claim that a lab is complete until you have saved your own execution evidence.

## Lab-specific limitations

- Incident 01: synthetic VPN web requests do not establish successful exploitation or code execution.
- Incident 02: synthetic application sign-ins and audit events do not establish credential theft or mailbox access.
- Incident 03: synthetic endpoint events do not establish ransomware, data theft or OT compromise.
- Incidents 04–05: customer-side synthetic events cannot prove what happened inside a supplier's environment or establish personal-data extraction.
- Incident 06: synthetic endpoint, identity and deployment events do not prove that one event caused another without corroborating identifiers and records.
- Incident 07: a hash mismatch and report-only CSP event are investigation leads; report-only CSP does not block a request.
- Incident 08: the exercise covers customer-side follow-on monitoring only; it cannot reproduce or detect the provider-side service API vulnerability.
- Incident 09: never install or execute the affected package versions. The exercise uses fictional events and does not contact any indicator domain.
- Incident 10: synthetic authentication and transaction events do not prove account takeover or financial loss at Bank of India.

## Completion standard

A lab can be marked **synthetic exercise executed** only after the query has been run and the result saved. A lab can be described as a **real-telemetry investigation** only when authorised real telemetry was actually queried and its source and scope are documented. These are different levels of evidence.
