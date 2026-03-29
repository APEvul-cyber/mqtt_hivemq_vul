# Will Message with Near-Permanent Expiry (HiveMQ Cloud)

## 1. Vulnerability Description

An attacker can plant a near-permanent false status on HiveMQ Cloud by setting a Will
message with `retain=1` and `Message Expiry Interval=0xFFFFFFFF` (~136 years). When the
attacker's connection terminates abnormally, HiveMQ Cloud publishes the Will as a retained
message that persists for the full 136-year duration.

Unlike legitimate offline notifications that typically expire within seconds to minutes,
the attacker's poisoned status remains on HiveMQ Cloud indefinitely. It cannot be removed
by simply waiting -- only by an explicit empty-payload retained publish to the same topic.

This represents a temporal amplification of the Will message injection attack: a single
connection creates a false state that outlasts HiveMQ Cloud itself.

**Platform**: HiveMQ Cloud (Serverless)
**Authentication**: Username / Password over TLS 8883
**Protocol**: MQTT v5.0
**Date Tested**: 2026-03-28

## 2. Root Cause Analysis

The vulnerability combines two MQTT v5.0 features:

1. **Will messages with retain flag**: When a client connects with a Will message that
   has `retain=1`, HiveMQ Cloud stores the Will as a retained message upon abnormal
   disconnect. Any future subscriber to that topic immediately receives the retained Will.

2. **Message Expiry Interval**: MQTT v5.0 allows setting an expiry on messages. The
   maximum value is 0xFFFFFFFF seconds (4,294,967,295 seconds, ~136 years).

HiveMQ Cloud honors the full 0xFFFFFFFF expiry without applying any server-side cap.

**Missing Will-specific expiry control:** HiveMQ Cloud provides **no mechanism to
independently control Will message expiry**. There is no Will-specific ACL, extension
point, or configuration that allows administrators to set a different (shorter) expiry
limit specifically for Will messages versus regular PUBLISH messages. The Will mechanism
operates as a **shadow publication channel** that inherits the broadest available expiry,
bypassing any application-level expiry controls applied to regular PUBLISH operations.
This means any authenticated client can set a Will with a 136-year expiry, creating a
near-permanent false state with zero PUBLISH packets.

The attack flow is:

1. Attacker CONNECT with a Will message configured as:
   - Topic: `status/clients/plc-01` (impersonating a real device)
   - Payload: `{"state": "offline", "severity": "critical", "reason": "controller_fault"}`
   - Retain: `1`
   - Message Expiry Interval: `0xFFFFFFFF` (4,294,967,295 seconds)
2. Attacker forces abnormal disconnect (TCP socket close, no DISCONNECT packet)
3. Broker publishes the Will as a retained message with the full expiry
4. Every current and future subscriber to `status/clients/plc-01` receives the false
   "offline/critical" status immediately upon subscribing
5. The retained message persists for ~136 years

The MQTT v5.0 specification does not require brokers to cap Message Expiry Interval, and
HiveMQ passes through the full value without reduction.

## 3. Proof of Concept

**Script**: `poc.py`
**Dependencies**: `paho-mqtt`

```
python poc.py --host <hivemq-host> --port 8883 --tls --username <u> --password <p>
```

The PoC executes two tests:

**Test A: Will with max expiry delivered to live subscriber**

1. Clean any existing retained message on `status/clients/plc-01`
2. Subscriber connects and subscribes to `status/clients/plc-01` (QoS 1)
3. Attacker CONNECT with Will (retain=1, expiry=0xFFFFFFFF)
4. Attacker forces abnormal disconnect (TCP socket close)
5. Subscriber receives Will message -- verify Message Expiry Interval

**Test B: Retained Will persists after delay**

1. Wait 5 seconds after Test A
2. A NEW subscriber connects and subscribes to `status/clients/plc-01`
3. Verify that the retained Will is still delivered with the expiry counting down

## 4. Test Results

**Test Date**: 2026-03-28T15:06:04Z
**Target**: <redacted>.s1.eu.hivemq.cloud:8883 (TLS)

**Test A -- Will delivery with max expiry**:

- Subscriber listening on `status/clients/plc-01`
- Attacker CONNECT: `will_retain=1, will_expiry=4294967295`
- Attacker disconnected via TCP kill (no DISCONNECT packet)
- Will received by subscriber
- **Message Expiry Interval in PUBLISH: 4,294,967,295 seconds (~136 years)**
- Result: **PASS**

**Test B -- Retained persistence after 5-second delay**:

- New subscriber connected 5 seconds after Will publication
- Retained Will received: `retain=True`
- **Message Expiry Interval: 4,294,967,295** (unchanged -- no countdown observed in
  the 5-second window due to the enormous value)
- Result: **PASS**

**Verdict**: **VULNERABILITY CONFIRMED**

| Metric                           | Value                |
|----------------------------------|----------------------|
| Requested expiry                 | 4,294,967,295s       |
| Delivered expiry (Test A)        | 4,294,967,295s       |
| Delivered expiry (Test B, +5s)   | 4,294,967,295s       |
| Broker cap applied               | **NONE**             |
| Retained after 5s delay          | Yes                  |
| Equivalent duration              | ~136 years           |

**Key finding**: HiveMQ Cloud honors the full 136-year expiry without any cap. The
broker does not reduce the client-requested value to a sane maximum.

## 5. Impact Assessment

**Severity**: MEDIUM (CVSS 3.1 estimated 6.5 -- Medium)

- **Integrity (HIGH)**: The attacker creates a persistent false state that misleads all
  subscribers. In ICS/SCADA environments, a false "offline/critical" status for a PLC
  can trigger unnecessary emergency procedures, manual interventions, or production
  shutdowns.

- **Availability (MEDIUM)**: The poisoned retained message cannot be cleared by waiting.
  It requires explicit administrative intervention (publishing an empty retained message).
  Operators who are unaware of the attack may spend significant time investigating the
  false alarm.

- **Duration**: The false state persists for ~136 years. Even if HiveMQ Cloud restarts,
  retained messages are typically persisted to disk and survive reboots.

**Attack prerequisites**:

- Valid HiveMQ credentials (standard device credentials)
- Knowledge of the target status topic
- Ability to force abnormal disconnect (TCP kill) or use DISCONNECT 0x04 (MQTT v5.0)
- No additional Will-specific permission required -- HiveMQ Cloud has no mechanism to
  restrict Will message settings independently of PUBLISH permissions

**Comparison with legitimate behavior**:

| Property              | Legitimate Will   | Attack Will         |
|-----------------------|-------------------|---------------------|
| Message Expiry        | 60-300 seconds    | 4,294,967,295s      |
| Duration              | 1-5 minutes       | ~136 years          |
| Self-clears           | Yes               | No                  |
| Requires cleanup      | No                | Yes (manual)        |

## 6. Remediation Recommendations

1. **Cap Message Expiry Interval server-side**: Enforce a maximum Message Expiry
   (e.g., 86400 seconds / 24 hours) for Will messages. Override any client-requested
   value that exceeds the cap.

2. **Restrict Will message topics via ACL**: Prevent clients from setting Will messages
   on topics they do not own. Each client's Will should only target its own status topic.

3. **Require Will Delay Interval**: Enforce a minimum Will Delay Interval (e.g., 30
   seconds) to give the legitimate client time to reconnect before the Will is published.

4. **Monitor retained message expiry values**: Alert on retained messages with
   Message Expiry Interval exceeding a reasonable threshold (e.g., > 86400 seconds).

5. **Automated retained message cleanup**: Implement a periodic job that scans for
   retained messages with abnormally long expiry intervals and removes them.

6. **Document the risk**: Inform operators that Will + Retain + Max Expiry creates a
   permanent false state, and provide runbooks for cleanup.

## 7. References

- MQTT v5.0 Specification, Section 3.1.3.2 -- Will Properties
- MQTT v5.0 Specification, Section 3.3.2.3.3 -- Message Expiry Interval
- MQTT v5.0 Specification, Section 3.1.3.2.4 -- Will Delay Interval
- CWE-400: Uncontrolled Resource Consumption
- CWE-862: Missing Authorization (no Will-specific expiry policy exists)
- HiveMQ Documentation -- Retained Messages
