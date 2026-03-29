# Will Message Injection via Abnormal Disconnect

## 1. Vulnerability Description

An authenticated MQTT client can inject arbitrary messages into any topic without ever sending a PUBLISH packet. The attacker exploits the Last Will and Testament (LWT) mechanism: during CONNECT, it registers a malicious Will message targeting an arbitrary topic and payload, then deliberately kills the TCP connection without sending a DISCONNECT packet. HiveMQ Cloud interprets this as an abnormal disconnection and publishes the Will message on the attacker's behalf.

HiveMQ Cloud effectively acts as a **proxy publisher** for the attacker. The attacker's entire network footprint is a single CONNECT packet. No PUBLISH, no SUBSCRIBE -- yet the victim receives attacker-controlled data on a topic the attacker never directly published to.

This is especially dangerous in ICS/SCADA and IoT environments where topic-based message routing is the sole trust boundary. A single rogue device can inject false commands (e.g., `EMERGENCY_STOP`) into control topics, potentially causing physical process disruption.

**Platform tested:** HiveMQ Cloud (Serverless Free Tier, eu1 region), authenticated via username/password over TLS (port 8883).

## 2. Root Cause Analysis

The MQTT 3.1.1 specification (OASIS, Section 3.1.2.5) defines the Will Message as a message HiveMQ Cloud MUST publish on the client's behalf when it detects an abnormal disconnection. The specification does not mandate that brokers validate whether the connecting client is authorized to publish on the Will topic at CONNECT time.

The root cause is threefold:

1. **No Will topic authorization at CONNECT time.** HiveMQ Cloud accepts the CONNECT packet and stores the Will message without checking whether the client has publish permission on the specified Will topic. On HiveMQ Cloud Free Tier, no topic-level ACL exists at all -- any authenticated user can target any topic.

2. **No Will-specific authorization mechanism.** Even on HiveMQ paid tiers with topic ACLs, there is no Will-specific ACL or extension point that allows administrators to independently control Will message settings. There is no way to allow a client to PUBLISH on a topic while denying it the ability to set a Will on that same topic. The Will mechanism operates as a **shadow publication channel** that bypasses all PUBLISH-layer controls:
   - **Rate limiting**: Per-PUBLISH rate limits do not apply to Will-triggered messages
   - **Payload validation**: Extension-based payload validators for PUBLISH do not inspect Will payloads set at CONNECT time
   - **Audit logging**: Security monitoring that tracks PUBLISH events will not detect Will-based injection, since the attacker sends zero PUBLISH packets
   - **Pattern detection**: Behavioral analytics looking for abnormal PUBLISH patterns will miss Will-based attacks entirely

3. **Disconnect detection as a trigger.** HiveMQ Cloud's keepalive timeout mechanism (MQTT 3.1.1 Section 3.1.2.10) guarantees Will delivery after 1.5x the keepalive interval when no DISCONNECT is received. By setting a short keepalive (5 seconds), the attacker ensures rapid Will delivery (~7.5 seconds or less).

**Relevant specification:** MQTT 3.1.1, Sections 3.1.2.5 (Will Flag), 3.1.2.8 (Will QoS), 3.1.2.9 (Will Retain), 3.1.3.2 (Will Topic), 3.1.3.3 (Will Message).

## 3. Proof of Concept

The PoC script (`poc.py`) demonstrates the full attack chain in four steps using the `paho-mqtt` Python library.

**Prerequisites:**
- Python 3.x with `paho-mqtt` installed (`pip install paho-mqtt`)
- Valid HiveMQ Cloud credentials (username/password)

**Running the PoC:**

```
python poc.py \
  --host <cluster-id>.s1.eu.hivemq.cloud --port 8883 \
  --tls --username <user> --password <pass>
```

**Attack phases:**

- **Step 1 -- Victim setup:** A victim client (`victim-plc-controller-01`) connects to HiveMQ Cloud and subscribes to `factory/line1/controller1/cmd` at QoS 1. This simulates a PLC or controller listening for commands.

- **Step 2 -- Attacker CONNECT with malicious Will:** The attacker client (`attacker-rogue-device-01`) connects with a Will message set to topic `factory/line1/controller1/cmd` and payload `EMERGENCY_STOP`. The keepalive is set to 5 seconds. The attacker sends zero PUBLISH packets.

- **Step 3 -- Abnormal TCP termination:** The attacker forcefully closes the TCP socket using `SO_LINGER` with a zero timeout (sending TCP RST). No MQTT DISCONNECT packet is sent. This triggers HiveMQ Cloud's "abnormal disconnect" detection.

- **Step 4 -- Will delivery:** HiveMQ Cloud detects the missing keepalive and publishes the Will message to all subscribers of the target topic. The victim receives the attacker-crafted `EMERGENCY_STOP` payload.

## 4. Test Results

Testing was performed on **2026-03-28** against HiveMQ Cloud (Serverless Free Tier, eu1).

**Result: VULNERABILITY CONFIRMED**

Key evidence from the test execution:

| Phase | Timestamp (UTC) | Observation |
|-------|-----------------|-------------|
| Victim CONNACK | 15:01:41.138 | rc=0, connected successfully |
| Victim subscribed | 15:01:42.314 | Topic: `factory/line1/controller1/cmd`, QoS 1 |
| Attacker CONNACK | 15:01:43.403 | rc=0, Will registered, 0 PUBLISH packets sent |
| TCP RST sent | 15:01:43.407 | Abnormal disconnect, no DISCONNECT packet |
| **Will delivered** | **15:01:43.681** | Victim received `EMERGENCY_STOP` on target topic |

**Critical observations:**

- The Will was delivered approximately **0.27 seconds** after the TCP kill -- much faster than the expected 1.5x keepalive (7.5s). HiveMQ detected the broken connection almost immediately.
- The attacker sent exactly **1 CONNECT packet** and **0 PUBLISH packets**.
- The delivered message matched the attacker's Will exactly: topic `factory/line1/controller1/cmd`, payload `EMERGENCY_STOP`, QoS 1, retain=False.
- HiveMQ Cloud acted as a proxy publisher, delivering attacker-controlled content to the victim.

See `test_log.txt` for full output.

## 5. Impact Assessment

**Confidentiality:** Low direct impact. The attacker does not read data, but can inject misleading information that may cause operators to disclose system state during incident response.

**Integrity:** High. The attacker can inject arbitrary payloads into any topic. In ICS/SCADA environments, this means:
- False emergency stop commands to PLCs
- Spoofed sensor readings (temperature, pressure, flow rates)
- Fake device status updates triggering unnecessary maintenance

**Availability:** Medium to High. Injected shutdown commands or false alarms can halt production lines, trigger safety interlocks, or cause cascading failures in automated systems.

**Real-world attack scenarios:**

1. **Industrial sabotage:** An attacker with low-privilege credentials (e.g., a compromised sensor device) injects `EMERGENCY_STOP` into a PLC command topic, halting a production line.
2. **False alarm flooding:** Repeated Will injections with short keepalives create a stream of fake alerts, overwhelming monitoring dashboards and desensitizing operators.
3. **Supply chain attack:** A compromised IoT device in a smart building sets Will messages on HVAC control topics, causing climate control disruption.

**CVSS considerations:** Network-accessible, low complexity, low privileges required, no user interaction needed, high integrity impact.

## 6. Remediation Recommendations

1. **Implement topic-level ACLs for Will messages.** HiveMQ Cloud should validate at CONNECT time whether the client is authorized to publish on the specified Will topic. If not, reject the CONNECT with an appropriate return code.

2. **Restrict Will topics per client.** HiveMQ's extension system supports custom authorization. Deploy an extension that enforces a whitelist of allowed Will topics per client identity (e.g., each device can only set a Will on its own status topic: `devices/{client-id}/status`).

3. **Rate-limit Will publications.** Implement broker-side rate limiting on Will message delivery to prevent rapid-fire injection via repeated connect/kill cycles.

4. **Monitor abnormal disconnect patterns.** Log and alert on clients that repeatedly connect with short keepalives and disconnect abnormally. This pattern is a strong indicator of Will injection attacks.

5. **Upgrade to MQTT 5.0 where possible.** MQTT 5.0 introduces Will Delay Interval (Section 3.1.3.2.2) which adds a configurable delay before Will publication, giving operators time to detect and respond to suspicious patterns.

6. **HiveMQ Cloud specific:** On the Free Tier, topic ACLs are not available. Consider upgrading to a paid tier that supports fine-grained authorization policies, or deploy HiveMQ self-managed with the Enterprise Security Extension.

## 7. References

- MQTT Version 3.1.1 (OASIS Standard): https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html
  - Section 3.1.2.5: Will Flag
  - Section 3.1.2.10: Keep Alive
  - Section 3.14: DISCONNECT
- MQTT Version 5.0 (OASIS Standard): https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html
  - Section 3.1.3.2.2: Will Delay Interval
- CWE-345: Insufficient Verification of Data Authenticity: https://cwe.mitre.org/data/definitions/345.html
- CWE-862: Missing Authorization: https://cwe.mitre.org/data/definitions/862.html
- HiveMQ Documentation -- Last Will and Testament: https://www.hivemq.com/blog/mqtt-essentials-part-9-last-will-and-testament/
