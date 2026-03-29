# Retained Message with Maximum Expiry Persistence (HiveMQ Cloud)

## 1. Vulnerability Description

MQTT v5.0 supports retained messages and the Message Expiry Interval property (Property Identifier 0x02). An attacker can publish a retained message with the Retain flag set and Message Expiry Interval set to the maximum value (0xFFFFFFFF, approximately 136 years). This plants a persistent malicious command on HiveMQ Cloud that is delivered to every current subscriber and every future subscriber that connects to the topic.

On HiveMQ Cloud (free tier), the requested expiry of 0xFFFFFFFF is capped to 259,200 seconds (3 days). While this is significantly less than the requested value, the retained message still persists for 3 full days, during which every new subscriber immediately receives the malicious command upon subscribing.

- **Platform**: HiveMQ Cloud (Serverless)
- **Protocol**: MQTT v5.0
- **Tested On**: 2026-03-28
- **Status**: VULNERABILITY CONFIRMED

## 2. Root Cause Analysis

The MQTT v5.0 specification (Section 3.3.2.3.3) defines Message Expiry Interval as a four-byte integer representing the lifetime in seconds. The specification allows values up to 0xFFFFFFFF (4,294,967,295 seconds). There is no specification-mandated maximum, and the spec does not require brokers to cap this value.

**Root Cause**:

1. **Specification permissiveness**: MQTT v5 allows extremely long or effectively permanent retained messages by design. The specification provides no guidance on limiting Message Expiry Interval for retained messages.

2. **Retained message persistence model**: Retained messages are stored on HiveMQ Cloud and delivered to every new subscriber upon subscription. Combined with a long expiry, this creates a "plant once, persist forever" attack vector.

3. **Insufficient expiry capping**: HiveMQ Cloud caps the expiry to 259,200 seconds (3 days) on the free tier. While this is a meaningful mitigation compared to the requested 136 years, 3 days is still a significant persistence window during which:
   - Every new device that subscribes receives the malicious command.
   - The attacker can re-publish the retained message before expiry to maintain persistence indefinitely.

4. **No retained-message-specific ACLs**: HiveMQ Cloud does not provide separate ACL controls for retained publishes vs. normal publishes. Any client with publish access to a topic can plant a retained message.

## 3. Proof of Concept

The PoC (`poc.py`) uses the `paho-mqtt` library to publish a retained message with maximum expiry, then verifies delivery to both current and future subscribers.

**Attack Parameters**:

| Parameter              | Value                                                  |
|------------------------|--------------------------------------------------------|
| Topic                  | `factory/line1/robot1/cmd`                             |
| Payload                | `{"command": "EMERGENCY_STOP", "source": "attacker"}`  |
| Retain                 | `True`                                                 |
| Message Expiry         | `0xFFFFFFFF` (requested), `259200` (actual/capped)     |

**Test Cases**:

| Test | Description                                  | Expected                               |
|------|----------------------------------------------|----------------------------------------|
| A    | Current subscriber receives retained message | Immediate delivery                     |
| B    | New subscriber 5 seconds later               | Retained delivery on subscribe         |

**Key Code Path**:

```python
pub_props = Properties(PacketTypes.PUBLISH)
pub_props.MessageExpiryInterval = 0xFFFFFFFF
pub.publish(TOPIC, ATTACK_PAYLOAD, qos=1, retain=True, properties=pub_props)
```

**Execution**:

```
python poc.py --host <hivemq-host> --port 8883 --tls --username <u> --password <p>
```

## 4. Test Results

**Target**: `<redacted>.s1.eu.hivemq.cloud:8883`
**Date**: 2026-03-28T13:13:38Z

### Test A -- Current Subscriber

```
Subscriber connected on 'factory/line1/robot1/cmd'
Attacker published: retain=1, expiry=0xFFFFFFFF (~136 years)
  Topic:   factory/line1/robot1/cmd
  Payload: {"command": "EMERGENCY_STOP", "source": "attacker"}
Current subscriber received:
  Payload: {"command": "EMERGENCY_STOP", "source": "attacker"}
  Retain:  False
  Expiry:  259200 (3 days -- capped from requested 0xFFFFFFFF)
[PASS] Current subscriber received the malicious command
```

### Test B -- New Subscriber After 5-Second Delay

```
New subscriber received retained message:
  Payload: {"command": "EMERGENCY_STOP", "source": "attacker"}
  Retain:  True
  Expiry:  259200
[PASS] Retained malicious command persists after 5s
```

### Summary

| Test | Description                       | Result |
|------|-----------------------------------|--------|
| A    | Current subscriber receives       | PASS   |
| B    | New subscriber after 5s receives  | PASS   |

**Expiry Analysis**:

| Metric              | Value                 |
|---------------------|-----------------------|
| Requested Expiry    | 4,294,967,295s (~136 years) |
| Actual Expiry       | 259,200s (3 days)     |
| Capping Applied     | Yes                   |
| Persistence Window  | 3 days                |

**Verdict**: VULNERABILITY CONFIRMED. Although HiveMQ Cloud caps the expiry to 3 days, the retained message persists and is delivered to all current and future subscribers during this window.

## 5. Impact Assessment

**Severity**: Medium

- **Persistent command injection**: A single PUBLISH plants a malicious command that every future subscriber receives upon connecting. In an ICS environment, every new robot or PLC controller subscribing to the command topic immediately receives `EMERGENCY_STOP`.
- **3-day persistence window**: The attacker has a 3-day window to affect all devices. For factory environments with shift changes or device reboots, this covers multiple reconnection cycles.
- **Renewable persistence**: The attacker can re-publish the retained message every 3 days (or more frequently) to maintain indefinite persistence.
- **Fleet-wide impact**: Unlike a normal PUBLISH that only reaches current subscribers, the retained message also affects devices that connect in the future -- including newly provisioned devices.
- **Difficult to detect**: The retained message sits silently on HiveMQ Cloud until a subscriber connects. Standard monitoring of live traffic will not detect the planted command.

**Mitigating Factor**: HiveMQ Cloud's 3-day cap (259,200s) significantly limits the persistence compared to the requested 136 years.

## 6. Remediation Recommendations

1. **Retained message ACLs**: Implement separate ACL controls for retained publishes. Command topics should restrict which clients can publish retained messages.

2. **Expiry ceiling enforcement**: Enforce a maximum Message Expiry Interval appropriate for the use case (e.g., 300 seconds for command topics, longer for configuration).

3. **Retained message auditing**: Regularly audit retained messages on sensitive topics. Implement a monitoring process that detects unexpected retained messages.

4. **Application-layer command authentication**: Command payloads should include a cryptographic signature or timestamp-based nonce that receivers validate before execution. Stale or unsigned commands should be rejected.

5. **Subscriber-side freshness checks**: Subscribers should check the Message Expiry Interval and the Retain flag. Messages received with Retain=True on command topics should be treated with additional scrutiny or ignored entirely.

6. **Retained message cleanup automation**: Deploy a service that periodically scans and removes unexpected retained messages from sensitive topics.

## 7. References

- MQTT v5.0 Specification, Section 3.3.2.3.3 -- Message Expiry Interval
  https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html#_Toc3901112
- MQTT v5.0 Specification, Section 3.3.1.3 -- RETAIN Flag
  https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html#_Toc3901104
- HiveMQ Cloud Documentation: https://www.hivemq.com/cloud/
- CWE-400: Uncontrolled Resource Consumption
- CWE-1188: Insecure Default Initialization of Resource
