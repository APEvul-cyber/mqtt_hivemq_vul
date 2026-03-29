# Telemetry Data Injection via MQTT PUBLISH (HiveMQ Cloud)

## 1. Vulnerability Description

Any authenticated MQTT client connected to HiveMQ Cloud can publish arbitrary data to any topic when topic-level ACLs are not enforced. By publishing spoofed sensor readings to safety-critical topics, an attacker can trigger false alarms, emergency shutdowns, or corrupted SCADA dashboards. The MQTT protocol provides no native mechanism for payload authentication or source verification at HiveMQ Cloud level.

**Affected Platform:** HiveMQ Cloud (Serverless)
**Protocol:** MQTT v3.1.1 over TLS (port 8883)
**CVSS Estimate:** 8.1 (High) -- integrity and availability impact on downstream OT systems
**Test Date:** 2026-03-28

## 2. Root Cause Analysis

The root cause is a combination of two factors:

1. **No payload-level authentication in MQTT.** The MQTT specification treats the payload as an opaque byte sequence. HiveMQ Cloud forwards it verbatim without any integrity check, signature verification, or source binding. Once a client is authenticated and authorized to publish on a topic, HiveMQ Cloud cannot distinguish legitimate sensor data from forged data.

2. **Absent or overly permissive topic ACLs.** HiveMQ Cloud's default access control allows any authenticated client to publish on any topic. Without fine-grained per-client topic restrictions, an attacker who obtains valid credentials (or compromises any device) can write to any topic in the namespace.

The combination means that an attacker with basic subscriber/publisher credentials can inject data indistinguishable from legitimate telemetry into any topic, including safety-critical ones consumed by PLCs, safety controllers, or SCADA systems.

## 3. Proof of Concept

The PoC (`poc.py`) performs three sequential tests against the target broker:

**Control Test -- Normal Telemetry:**
- Client `legit-sensor-01` publishes `temperature=23.5` to `factory/line1/temperature`
- Client `safety-controller` subscribes to the same topic and receives the value
- Validates that the pub/sub pipeline works correctly

**Attack A -- Plain-Text Spoofed Temperature:**
- Client `attacker-01` publishes `temperature=1000.0` to `factory/line1/temperature`
- The safety controller receives the spoofed value and triggers an emergency stop (temp > 500)
- Demonstrates that any client can inject dangerous values

**Attack B -- JSON Payload Mimicking Sensor Format:**
- Client `attacker-02` publishes a fully-formed JSON payload:
  ```json
  {
    "sensor_id": "TEMP-LINE1-001",
    "temperature": 1000.0,
    "unit": "celsius",
    "timestamp": "2026-03-28T15:07:22Z",
    "status": "CRITICAL"
  }
  ```
- The SCADA dashboard receives it and cannot distinguish it from real sensor output
- Demonstrates that structured payloads provide no additional protection

**Usage:**
```bash
python poc.py --host <hivemq-host> --port 8883 --tls --username <user> --password <pass>
```

## 4. Test Results

All three tests passed on HiveMQ Cloud, confirming the vulnerability.

```
Target: <redacted>.s1.eu.hivemq.cloud:8883 (TLS=True)

Control (normal telemetry):
  Safety controller received: 'temperature=23.5'
  [PASS] Legitimate telemetry delivered correctly

Attack A (plain-text spoofed temperature):
  Attacker publishes: topic='factory/line1/temperature', payload='temperature=1000.0'
  Safety controller received: 'temperature=1000.0'
  Action taken: EMERGENCY STOP triggered (temp=1000.0)
  [PASS] Spoofed payload triggered unauthorized emergency action

Attack B (JSON payload mimicking sensor format):
  Attacker publishes JSON: {"sensor_id":"TEMP-LINE1-001","temperature":1000.0,...}
  Dashboard received: sensor_id=TEMP-LINE1-001, temp=1000.0, status=CRITICAL
  [PASS] Spoofed JSON payload indistinguishable from real sensor data

SUMMARY:
  [PASS] Control (normal)
  [PASS] Attack A (plain)
  [PASS] Attack B (JSON)
  [VULNERABILITY CONFIRMED]
```

## 5. Impact Assessment

| Category | Impact |
|----------|--------|
| Integrity | Arbitrary data injected into any topic; downstream systems act on forged telemetry |
| Availability | False emergency stops halt production lines; denial-of-service via continuous spoofed alarms |
| Safety | Spoofed critical readings (e.g., temperature=1000) trigger real safety actuators, potentially causing physical harm or equipment damage |
| Confidentiality | Low direct impact, but attacker can probe topic namespaces to discover active sensor paths |
| Scope | All subscribers on the targeted topic are affected; multi-tenant environments are especially at risk |

**ICS/OT-specific impact:**
- False emergency shutdowns in manufacturing environments
- Manipulated SCADA dashboards leading to incorrect operator decisions
- Cascading failures if safety interlocks are triggered by spoofed data
- Loss of trust in telemetry data integrity

## 6. Remediation Recommendations

1. **Enforce strict topic ACLs.** Configure HiveMQ Cloud's authorization rules so that each device can only publish to its designated topic prefix (e.g., `factory/line1/sensor-01/#`). Deny all publish access by default and whitelist per client.

2. **Implement payload signing.** Add application-layer payload signatures (e.g., HMAC-SHA256 or JWT-signed payloads) so subscribers can verify that data originates from the claimed source. HiveMQ Cloud cannot enforce this, so it must be validated at the subscriber/application layer.

3. **Deploy a HiveMQ Extension for payload validation.** Use a custom HiveMQ extension that inspects PUBLISH payloads before forwarding -- for example, checking for schema compliance, range validation, or embedded signatures.

4. **Use separate credentials per device.** Avoid sharing credentials across devices. Unique per-device credentials combined with topic ACLs limit the blast radius of a compromised device.

5. **Monitor for anomalous publish patterns.** Set up alerts for unexpected publishers on safety-critical topics, unusual payload sizes, or out-of-range values.

## 7. References

- MQTT v3.1.1 Specification, Section 3.3 (PUBLISH): http://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html
- HiveMQ Cloud Access Control Documentation: https://docs.hivemq.com/hivemq-cloud/access-management.html
- OWASP IoT Top 10 -- Insecure Data Transfer and Storage
- IEC 62443 -- Industrial Communication Networks Security
- NIST SP 800-183 -- Networks of Things
