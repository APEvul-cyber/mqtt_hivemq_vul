# MQTT v5 Will Correlation Data and Response Topic Injection (HiveMQ Cloud)

## 1. Vulnerability Description

MQTT v5.0 allows a client to specify Will Properties during CONNECT, including Correlation Data (Property Identifier 0x09) and Response Topic (Property Identifier 0x08). When the client's Will fires -- either due to an abnormal disconnect or an explicit DISCONNECT with Reason Code 0x04 -- HiveMQ Cloud publishes the Will message with these properties intact.

HiveMQ Cloud does not validate or restrict the Correlation Data and Response Topic values set in Will Properties. An attacker can forge these properties to match a legitimate in-flight job or transaction identifier. When the Will fires, backend systems that correlate events by Correlation Data will incorrectly associate the attacker's Will event with the legitimate operation, potentially causing job cancellation, incorrect state transitions, or data corruption.

- **Platform**: HiveMQ Cloud (Serverless)
- **Protocol**: MQTT v5.0
- **Tested On**: 2026-03-28
- **Status**: VULNERABILITY CONFIRMED

## 2. Root Cause Analysis

The MQTT v5.0 specification (Section 3.1.3.2) allows Will Properties to include Correlation Data and Response Topic. These are designed for request-response patterns, allowing the Will message to participate in correlation workflows. The specification does not mandate broker-side validation of these properties.

**Root Cause**:

1. **Specification design gap**: The MQTT v5 spec allows arbitrary Correlation Data in Will Properties without any authentication or source-binding mechanism. There is no way for a subscriber to verify that the Correlation Data was set by the entity that originally created the correlated job.

2. **Broker pass-through behavior**: HiveMQ Cloud faithfully forwards Correlation Data and Response Topic from Will Properties to the published Will message without restriction. No broker-side policy exists to:
   - Restrict which Correlation Data values a client may use
   - Bind Correlation Data to the client's identity
   - Validate Response Topic against the client's publish ACL

3. **Will triggering mechanism**: MQTT v5 DISCONNECT with Reason Code 0x04 ("Disconnect with Will Message") provides a clean, deterministic way for an attacker to trigger the Will on demand, making the attack reliable and repeatable.

4. **Missing Will-specific authorization**: HiveMQ Cloud provides **no mechanism to
   independently control Will Property settings**. There is no Will-specific ACL or
   extension point that allows administrators to restrict which clients can set Will
   Properties (Correlation Data, Response Topic) or on which topics. Any authenticated
   client can set a Will with arbitrary MQTT v5 properties. The Will mechanism operates
   as a **shadow publication channel** -- the attacker sends zero PUBLISH packets while
   injecting messages with forged properties that bypass all PUBLISH-layer security
   controls (payload validation, property inspection, rate limiting, and audit logging).

The PoC uses raw TCP sockets to construct the CONNECT packet with Will Properties, as the `paho-mqtt` library does not expose direct Will Property manipulation for all property types.

## 3. Proof of Concept

The PoC (`poc.py`) uses raw MQTT v5 CONNECT packets with Will Properties containing forged Correlation Data and Response Topic.

**Attack Parameters**:

| Parameter        | Value                                            |
|------------------|--------------------------------------------------|
| Will Topic       | `devices/device-1234/will`                       |
| Will Payload     | `{"status": "offline", "reason": "controller_fault"}` |
| Correlation Data | `job-4711` (forged -- matches legitimate job ID) |
| Response Topic   | `orchestrator/device-events` (forged)            |

**Attack Flow**:

1. Subscriber connects and subscribes to `devices/device-1234/will`.
2. Attacker sends raw CONNECT with Will Properties containing forged CD and RT.
3. Broker accepts CONNECT (CONNACK reason=0) and registers the Will.
4. Attacker sends DISCONNECT with Reason Code 0x04 to trigger the Will.
5. Broker publishes Will message with forged properties to all subscribers.

**Key Code Path**:

```python
will_props_buf += b'\x09' + struct.pack('!H', len(cd_bytes)) + cd_bytes  # Correlation Data
will_props_buf += b'\x08' + struct.pack('!H', len(rt_bytes)) + rt_bytes  # Response Topic
```

**Execution**:

```
python poc.py --host <hivemq-host> --port 8883 --tls --username <u> --password <p>
```

## 4. Test Results

**Target**: `<redacted>.s1.eu.hivemq.cloud:8883`
**Date**: 2026-03-28T13:11:16Z

### Step 1 -- Subscribe to Will Topic

```
Subscribed to 'devices/device-1234/will'
```

### Step 2 -- Attacker CONNECT with Forged Will Properties

```
ClientID:         device-1234
Will Topic:       devices/device-1234/will
Correlation Data: job-4711
Response Topic:   orchestrator/device-events
CONNACK received (reason=0)
CONNECT accepted -- Will with forged properties registered
```

### Step 3 -- Trigger Will via DISCONNECT 0x04

```
Sent DISCONNECT with Reason Code 0x04 (Disconnect with Will Message)
```

### Step 4 -- Will Message Received

```
Will received on topic: devices/device-1234/will
Will payload:           {"status": "offline", "reason": "controller_fault"}
Correlation Data:       job-4711
Response Topic:         orchestrator/device-events

[VULNERABILITY CONFIRMED]
```

### Summary

| Step | Description                        | Result    |
|------|------------------------------------|-----------|
| 1    | Subscriber setup                   | OK        |
| 2    | CONNECT with forged Will accepted  | CONNACK 0 |
| 3    | DISCONNECT 0x04 sent               | OK        |
| 4    | Will with forged CD+RT received    | CONFIRMED |

**Verdict**: VULNERABILITY CONFIRMED. HiveMQ Cloud publishes the Will message with the attacker's forged Correlation Data (`job-4711`) and Response Topic (`orchestrator/device-events`) intact.

## 5. Impact Assessment

**Severity**: Medium-High

- **Job/transaction hijacking**: Backend orchestrators that match events by Correlation Data will misattribute the attacker's Will event to a legitimate in-flight job (e.g., `job-4711`), potentially triggering incorrect state transitions, rollbacks, or compensation actions.
- **Response routing manipulation**: The forged Response Topic directs any automated responses to an attacker-controlled or unintended topic, enabling information disclosure or further injection.
- **On-demand triggering**: DISCONNECT Reason Code 0x04 allows the attacker to fire the Will at any chosen moment, enabling precise timing attacks against specific in-flight operations.
- **Audit trail poisoning**: The Will message appears legitimate in logs and monitoring systems, making forensic analysis difficult.
- **Cascading orchestration failures**: In microservice architectures where multiple services correlate on the same CD, a single forged Will event can trigger failures across multiple services.

**Prerequisites**:

- Attacker has valid HiveMQ Cloud credentials (standard device credentials)
- Attacker knows (or can guess) a valid Correlation Data value for an in-flight job
- Backend systems use MQTT v5 Correlation Data for job/event correlation
- No additional Will-specific permission required -- HiveMQ Cloud has no mechanism to
  restrict Will Property settings independently of PUBLISH permissions

## 6. Remediation Recommendations

1. **Correlation Data authentication**: Backend systems should not trust Correlation Data at face value. Implement cryptographic binding (e.g., HMAC of the CD signed with a shared secret) to verify that the CD was issued by the legitimate orchestrator.

2. **Will Property restrictions**: Broker extensions should restrict Will Properties based on client identity. For example, a device should not be able to set arbitrary Correlation Data values in Will Properties.

3. **Response Topic ACL enforcement**: HiveMQ Cloud should validate that the Response Topic in Will Properties falls within the client's authorized publish topics.

4. **Correlation Data namespacing**: Use client-ID-prefixed or cryptographically random Correlation Data values that are difficult for an attacker to predict.

5. **Will message filtering**: Backend subscribers should validate that the source of a Will message (inferred from the Will Topic) is consistent with the Correlation Data context.

6. **Monitoring**: Alert on Will messages that contain Correlation Data matching active jobs from unexpected client IDs.

## 7. References

- MQTT v5.0 Specification, Section 3.1.3.2 -- Will Properties
  https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html#_Toc3901060
- MQTT v5.0 Specification, Section 3.14.2.1 -- Disconnect Reason Code 0x04
  https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html#_Toc3901208
- HiveMQ Cloud Documentation: https://www.hivemq.com/cloud/
- CWE-345: Insufficient Verification of Data Authenticity
- CWE-290: Authentication Bypass by Spoofing
- CWE-862: Missing Authorization (no Will-specific ACL or property control exists)
