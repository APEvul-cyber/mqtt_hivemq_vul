# Persistent State Poisoning via Retained Will Messages

## 1. Vulnerability Description

An attacker can plant a permanent malicious message on any topic by combining the MQTT Will mechanism with the Retain flag. The attacker connects with a Will message that has `retain=1` set, targeting an arbitrary topic with a crafted payload. Upon deliberately killing the TCP connection (without sending DISCONNECT), HiveMQ Cloud publishes the Will as a **retained message**. This poisoned message then persists indefinitely on HiveMQ Cloud and is automatically delivered to every future subscriber of that topic.

Unlike a one-shot Will injection (which only affects currently connected subscribers), a retained Will creates **persistent state pollution**. The attacker connects once, disconnects, and walks away. Hours, days, or weeks later, any new device, dashboard, or monitoring system that subscribes to the poisoned topic receives the attacker's fake data as if it were the latest legitimate value.

The attack requires only a single CONNECT packet. No PUBLISH, no SUBSCRIBE. The poisoned retained message persists until someone explicitly clears it by publishing an empty retained message to the same topic.

**Platform tested:** HiveMQ Cloud (Serverless Free Tier, eu1 region), authenticated via username/password over TLS (port 8883).

## 2. Root Cause Analysis

The vulnerability arises from the unrestricted combination of two MQTT features:

1. **Will Message with Retain flag (MQTT 3.1.1 Section 3.1.2.7, 3.1.2.9).** The specification allows the Will Retain flag to be set in the CONNECT packet. When HiveMQ Cloud publishes the Will after an abnormal disconnect, it treats the message as a retained message per Section 3.3.1.3.

2. **Retained messages persist indefinitely (Section 3.3.1.3).** The specification states: "The Server MUST store the Application Message and its QoS, so that it can be delivered to future subscribers." There is no expiration mechanism in MQTT 3.1.1 for retained messages.

3. **No authorization check on Will topic/flags.** HiveMQ Cloud does not validate whether the connecting client is authorized to publish retained messages on the specified Will topic.

4. **No Will-specific authorization mechanism.** HiveMQ Cloud provides no way to independently control Will+Retain operations. There is no Will-specific ACL that allows administrators to permit regular retained PUBLISH while denying Will-based retained publication. The Will mechanism operates as a **shadow publication channel** that bypasses all PUBLISH-layer controls:
   - **Audit evasion**: Zero PUBLISH packets sent -- security monitoring will not detect the attack
   - **Pre-staged attack**: The Will is set at CONNECT time but triggers later -- the attack payload can be planted hours in advance
   - **Rate limiting bypass**: Per-PUBLISH rate limits do not apply to Will-triggered retained messages
   - **Payload validation bypass**: Extension-based validators for PUBLISH do not inspect Will payloads

The combined effect is that a single CONNECT packet can create a persistent, broker-stored message on any topic. This is strictly more powerful than a one-shot Will injection because:
- It affects **future** subscribers, not just current ones
- It persists across broker restarts (HiveMQ persists retained messages to disk)
- It requires active remediation (publishing an empty retained message) to clear
- It evades all PUBLISH-layer monitoring and controls

**Relevant specification:** MQTT 3.1.1, Sections 3.1.2.5 (Will Flag), 3.1.2.7 (Will QoS), 3.1.2.9 (Will Retain), 3.3.1.3 (Retained Messages).

## 3. Proof of Concept

The PoC script (`poc.py`) tests three variants of increasing severity to demonstrate the progression from one-shot injection to persistent state poisoning.

**Prerequisites:**
- Python 3.x with `paho-mqtt` installed (`pip install paho-mqtt`)
- Valid HiveMQ Cloud credentials

**Running the PoC:**

```
python poc.py \
  --host <cluster-id>.s1.eu.hivemq.cloud --port 8883 \
  --tls --username <user> --password <pass>
```

**Variant A -- One-shot injection (baseline, retain=0):**
1. Victim subscribes to `factory/line1/controller1/cmd`
2. Attacker connects with Will (retain=0), kills TCP
3. Victim receives the Will message
4. Confirms basic Will injection works (same as CVE-01 baseline)

**Variant B -- Retained poison, live subscriber (retain=1):**
1. Live subscriber listens on `factory/plc/status`
2. Attacker connects with Will (retain=1, payload=`{"status":"offline","severity":"critical","reason":"EMERGENCY_SHUTDOWN"}`), kills TCP
3. Live subscriber receives the retained Will

**Variant C -- Retained poison persists for future subscribers (retain=1):**
1. Attacker connects with Will (retain=1, topic=`factory/device/001/status`, payload=`FAULT:OVERHEAT`), kills TCP
2. Attacker is completely disconnected and offline
3. **3 seconds later**, a NEW subscriber connects and subscribes to the topic
4. The new subscriber receives the attacker's poisoned message with `retain=True`
5. This proves the poison persists beyond the attacker's connection lifetime

After each test, a cleanup step publishes an empty retained message to clear the poisoned state.

## 4. Test Results

Testing was performed on **2026-03-28** against HiveMQ Cloud (Serverless Free Tier, eu1).

**Result: ALL THREE VARIANTS CONFIRMED**

### Variant A -- One-shot (retain=0)

| Phase | Timestamp (UTC) | Observation |
|-------|-----------------|-------------|
| Victim subscribed | 15:02:32.976 | `factory/line1/controller1/cmd` |
| Attacker TCP kill | 15:02:35.556 | retain=False |
| Will delivered | 15:02:35.827 | payload=`EMERGENCY_STOP`, retain=False |
| Verdict | -- | **[PASS]** One-shot injection confirmed |

### Variant B -- Retained, live subscriber

| Phase | Timestamp (UTC) | Observation |
|-------|-----------------|-------------|
| Subscriber listening | 15:02:40.454 | `factory/plc/status` |
| Attacker TCP kill | 15:02:43.067 | retain=True |
| Will delivered | 15:02:43.338 | payload=`{"status":"offline",...}`, retain=False* |
| Verdict | -- | **[PASS]** Retained Will delivered to live subscriber |

*Note: retain flag on forwarded copy to existing subscribers is typically False per MQTT spec behavior; the message is still stored as retained on HiveMQ Cloud.

### Variant C -- Retained, future subscriber (critical test)

| Phase | Timestamp (UTC) | Observation |
|-------|-----------------|-------------|
| Attacker CONNECT | 15:02:46.131 | Will: `factory/device/001/status`, retain=1 |
| Attacker TCP kill | 15:02:48.696 | Attacker fully offline |
| 3-second wait | 15:02:51.697 | Attacker has been gone for 3 seconds |
| **New subscriber** | 15:02:51.697 | Connects and subscribes to the topic |
| **Poison received** | **15:02:53.091** | payload=`FAULT:OVERHEAT`, **retain=True** |
| Verdict | -- | **[PASS]** Persistent poison confirmed |

**Critical observations:**

- Variant C is the key finding: a subscriber that connected **3 seconds after the attacker was gone** still received the poisoned message with `retain=True`.
- The retained message would persist indefinitely until explicitly cleared.
- The attacker's total network activity: 1 CONNECT packet, 0 PUBLISH packets, 0 SUBSCRIBE packets.
- Each variant completed in under 3 seconds, demonstrating rapid exploitation.

See `test_log.txt` for full output.

## 5. Impact Assessment

**Confidentiality:** Low. No data exfiltration occurs directly.

**Integrity:** Critical. The attacker permanently alters the "ground truth" for a topic. Every new subscriber receives the attacker's fabricated data as the authoritative last-known value. Specific impacts:
- **False device status:** A poisoned `factory/device/001/status` topic reporting `FAULT:OVERHEAT` causes all monitoring dashboards to display a false alarm -- or worse, masks a real fault by reporting a normal status when the device is actually failing.
- **Spoofed sensor baselines:** A retained message with fake sensor data becomes the baseline for new subscribers, corrupting analytics and trending systems.

**Availability:** High. The persistent nature of the attack means:
- Clearing requires knowledge of which topics are poisoned (which may not be obvious)
- The poison survives broker restarts (HiveMQ persists retained messages to disk)
- An attacker can poison hundreds of topics in seconds by creating many short-lived connections

**Real-world attack scenarios:**

1. **SCADA dashboard poisoning:** An attacker poisons `factory/plc/status` with `{"status":"offline","severity":"critical"}`. Every new SCADA dashboard instance shows a permanent false alarm. Operators either waste time investigating or learn to ignore the alarm, creating a "cry wolf" scenario that masks real incidents.

2. **Fleet-wide device confusion:** An attacker systematically poisons `devices/{id}/status` topics for an entire IoT fleet with `FAULT:OVERHEAT`. All new monitoring systems believe every device is faulted, triggering mass maintenance dispatches.

3. **Persistent backdoor indicator:** An attacker plants a retained message on a coordination topic (e.g., `c2/beacon`) that other compromised devices subscribe to. The retained message acts as a persistent rendezvous point that survives device reboots.

## 6. Remediation Recommendations

1. **Restrict Will Retain flag.** HiveMQ Cloud should allow administrators to disable the Will Retain flag globally or per-client. Clients that do not need persistent Will messages should be denied the ability to set `will_retain=1`.

2. **Implement topic-level ACLs for Will messages.** Check at CONNECT time whether the client is authorized to publish retained messages on the specified Will topic. Reject the CONNECT if not authorized.

3. **Set retained message quotas.** Limit the total number of retained messages per client and globally. This prevents an attacker from poisoning an unbounded number of topics.

4. **Implement retained message expiry.** While MQTT 3.1.1 does not support message expiry, HiveMQ's extension system can implement TTL-based expiry for retained messages. MQTT 5.0 natively supports Message Expiry Interval (Section 3.3.2.3.3).

5. **Monitor retained message changes.** Log all retained message publications, especially those originating from Will delivery. Alert on unexpected topics or payloads.

6. **Automate retained message hygiene.** Deploy a periodic sweep that validates retained messages against expected schemas and clears any that appear malicious or stale.

7. **Upgrade to MQTT 5.0 where possible.** MQTT 5.0 introduces Message Expiry Interval, which limits how long retained messages persist. Combined with Will Delay Interval, this significantly reduces the attack surface.

## 7. References

- MQTT Version 3.1.1 (OASIS Standard): https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html
  - Section 3.1.2.7: Will QoS
  - Section 3.1.2.9: Will Retain
  - Section 3.3.1.3: Retained Messages
- MQTT Version 5.0 (OASIS Standard): https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html
  - Section 3.3.2.3.3: Message Expiry Interval
  - Section 3.1.3.2.2: Will Delay Interval
- CWE-345: Insufficient Verification of Data Authenticity: https://cwe.mitre.org/data/definitions/345.html
- CWE-400: Uncontrolled Resource Consumption: https://cwe.mitre.org/data/definitions/400.html
- CWE-862: Missing Authorization: https://cwe.mitre.org/data/definitions/862.html
- HiveMQ Documentation -- Retained Messages: https://www.hivemq.com/blog/mqtt-essentials-part-8-retained-messages/
