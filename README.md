# MQTT Protocol-Level Vulnerabilities in HiveMQ Cloud

This repository contains proof-of-concept code and documentation for **16 security vulnerabilities** discovered in HiveMQ Cloud (Serverless / Starter plan) during academic security research.

These vulnerabilities exploit weaknesses in how HiveMQ Cloud implements MQTT v3.1.1 / v5.0 protocol features, including session management, Will (LWT) messages, retained messages, and MQTT v5 properties. They are **not** buffer overflows or implementation bugs — they are **protocol-level access control and trust boundary failures**.

## Vulnerability Summary

| ID | Title | Category | Severity |
|----|-------|----------|----------|
| 01 | [Will Message Injection via Abnormal Disconnect](01-will-message-injection/poc_report.md) | Will Abuse | HIGH |
| 02 | [Persistent Session Destruction via Clean Session Flag](02-clean-session-destroy/poc_report.md) | Session Hijack | HIGH |
| 03 | [Persistent State Poisoning via Retained Will Messages](03-will-retain-persistence/poc_report.md) | Will + Retain | HIGH |
| 05 | [Cross-Credential Session Hijack](05-session-hijack/poc_report.md) | Session Hijack | **CRITICAL** |
| 06 | [Resource Exhaustion via Zombie Sessions](06-session-expiry-exhaustion/poc_report.md) | DoS | MEDIUM |
| 07 | [Will Message with Near-Permanent Expiry](07-will-expiry-persistence/poc_report.md) | Will + Retain | MEDIUM |
| 08 | [DISCONNECT Reason Code 0x04 Will Trigger](08-disconnect-will-trigger/poc_report.md) | Will Abuse | MEDIUM |
| 09 | [Telemetry Data Injection via MQTT PUBLISH](09-publish-payload-injection/poc_report.md) | Data Injection | MEDIUM |
| 10 | [MQTT v5 Response Topic Redirection](10-response-topic-redirect/poc_report.md) | MQTTv5 Property | MEDIUM |
| 11 | [MQTT v5 Correlation Data Spoofing](11-correlation-data-spoof/poc_report.md) | MQTTv5 Property | MEDIUM |
| 12 | [MQTT v5 User Property Forgery](12-user-property-spoof/poc_report.md) | MQTTv5 Property | MEDIUM |
| 13 | [MQTT v5 Content-Type Property Forgery](13-content-type-spoof/poc_report.md) | MQTTv5 Property | LOW |
| 14 | [MQTT v5 Payload Format Indicator Validation Bypass](14-payload-format-bypass/poc_report.md) | MQTTv5 Property | MEDIUM |
| 15 | [Will Correlation Data and Response Topic Injection](15-will-correlation-injection/poc_report.md) | Will + MQTTv5 | MEDIUM |
| 16 | [Retained Message with Maximum Expiry Persistence](16-retain-expiry-persistence/poc_report.md) | Retain Abuse | LOW |

## Key Findings

### Critical: Cross-Credential Session Hijack (#05)

HiveMQ Cloud does not bind MQTT Client ID to authenticated credentials. An attacker holding credential `device-b` can connect using `device-a`'s Client ID, inherit the entire persistent session (queued messages + subscriptions), and destroy it. **No platform-level mitigation exists.** AWS IoT Core prevents this via `${iot:Connection.Thing.ThingName}` policy binding — HiveMQ Cloud has no equivalent.

### Will Message as Shadow Publication Channel (#01, #03, #07, #08, #15)

The MQTT Will (LWT) mechanism operates as an unmonitored publication channel. Attackers set malicious Will payloads at CONNECT time, then trigger delivery via abnormal disconnect or MQTT v5 `DISCONNECT(0x04)`. This bypasses per-PUBLISH rate limiting, payload validation, and audit logging.

### MQTT v5 Property Trust Issues (#10–#15)

MQTT v5 properties (`Response Topic`, `Correlation Data`, `User Property`, `Content-Type`, `Payload Format Indicator`) are forwarded verbatim without validation or integrity protection, enabling redirection, spoofing, and parsing confusion attacks.

## Repository Structure

Each vulnerability directory contains:

| File | Description |
|------|-------------|
| `poc_report.md` | Full vulnerability report with root cause analysis and test results |
| `poc.py` | Self-contained Python PoC script (credentials via CLI args) |
| `test_log.txt` | Raw output from test execution |

## Requirements

```
pip install paho-mqtt
```

All PoC scripts accept credentials via command-line arguments. No hardcoded secrets.

```bash
python <poc-dir>/poc.py \
  --host <cluster>.s1.eu.hivemq.cloud --port 8883 --tls \
  --username <user> --password <pass>
```

## Related CVEs

These vulnerabilities are analogous to publicly disclosed MQTT protocol-level CVEs:

- **CVE-2026-33215** — MQTT Session and Message Hijacking via Client ID Malfeasance in NATS-Server (CVSS 6.5). Same vulnerability class as our #05.
- **CVE-2024-42655** — Access Control Bypass via MQTT Wildcard in NanoMQ (CVSS 6.9, CWE-284).

## CWE Classifications

| CWE | Name | Applicable PoCs |
|-----|------|-----------------|
| CWE-287 | Improper Authentication | #05 |
| CWE-284 | Improper Access Control | #02, #05, #06 |
| CWE-345 | Insufficient Verification of Data Authenticity | #01, #03, #09–#13, #15 |
| CWE-400 | Uncontrolled Resource Consumption | #06, #07, #16 |
| CWE-862 | Missing Authorization | #01, #03, #08 |

## Responsible Disclosure

These vulnerabilities were reported to HiveMQ through their official security reporting channel before public disclosure.

## License

This research is published for educational and responsible disclosure purposes only.
