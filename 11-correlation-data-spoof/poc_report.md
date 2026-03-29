# MQTT v5 Correlation Data Spoofing (HiveMQ Cloud)

## 1. Vulnerability Description

In the MQTT v5.0 Request/Response pattern, Correlation Data is used to link a request to its corresponding response. HiveMQ Cloud forwards Correlation Data verbatim with no integrity protection. An attacker who subscribes to the request topic can eavesdrop on outgoing requests, extract the Correlation Data value, and race to send a spoofed response with the same Correlation Data before the legitimate device responds. The management system matches the Correlation Data and accepts the forged response as legitimate, potentially acting on attacker-controlled data.

**Affected Platform:** HiveMQ Cloud (Serverless)
**Protocol:** MQTT v5.0 over TLS (port 8883)
**CVSS Estimate:** 7.4 (High) -- integrity compromise via forged RPC responses
**Test Date:** 2026-03-28

## 2. Root Cause Analysis

The vulnerability arises from three design weaknesses in the MQTT v5 Request/Response pattern:

1. **Correlation Data has no integrity protection.** The MQTT v5.0 specification (Section 3.3.2.5) defines Correlation Data as opaque binary data forwarded unchanged by HiveMQ Cloud. There is no signing, encryption, or binding to the sender's identity. Any client that observes a request can extract and reuse the Correlation Data.

2. **Request topics are subscribable by any authenticated client.** HiveMQ Cloud's default access control allows any authenticated client to subscribe to any topic, including RPC request topics. This enables eavesdropping on all outgoing requests, including their Correlation Data and Response Topic properties.

3. **No response source validation.** The management system (requester) matches responses solely by Correlation Data value. It does not verify that the response came from the expected device. The first response with matching Correlation Data is accepted as legitimate.

**Attack chain:**
1. Attacker subscribes to the request topic (`devices/sensor1/request`)
2. Management system sends an RPC request with Correlation Data = `txn-9876-abcd` and Response Topic = `devices/sensor1/response`
3. Attacker sniffs both the Correlation Data and Response Topic from the forwarded request
4. Attacker publishes a spoofed response to the Response Topic with the same Correlation Data
5. Management system receives the spoofed response first and accepts it as legitimate

## 3. Proof of Concept

The PoC (`poc.py`) executes a four-phase attack:

**Phase 1 -- Attacker Eavesdrops:**
- Client `attacker-sniff` subscribes to `devices/sensor1/request`
- Waits for management system to send an RPC request

**Phase 2 -- Management System Sends Request:**
- Client `mgmt-system` publishes to `devices/sensor1/request` with:
  - Correlation Data: `txn-9876-abcd`
  - Response Topic: `devices/sensor1/response`
  - Payload: `{"command": "set-config", "threshold": 75}`
- Attacker receives the request and extracts Correlation Data and Response Topic

**Phase 3 -- Management System Waits:**
- `mgmt-system` subscribes to `devices/sensor1/response` and waits for a response matching its Correlation Data

**Phase 4 -- Attacker Sends Spoofed Response:**
- Attacker publishes to `devices/sensor1/response` with:
  - Correlation Data: `txn-9876-abcd` (copied from sniffed request)
  - Payload: `{"result": "OK", "message": "threshold=75 applied (SPOOFED BY ATTACKER)"}`
- Management system matches the Correlation Data and accepts the forged response

**Usage:**
```bash
python poc.py --host <hivemq-host> --port 8883 --tls --username <user> --password <pass>
```

## 4. Test Results

The attack was successful on HiveMQ Cloud, confirming the vulnerability.

```
Target: <redacted>.s1.eu.hivemq.cloud:8883

Phase 1: Attacker eavesdrops on request topic
  Attacker subscribed to 'devices/sensor1/request' (eavesdropping)

Phase 2: Management system sends RPC request
  Request sent: topic='devices/sensor1/request'
    CorrelationData: b'txn-9876-abcd'
    ResponseTopic:   devices/sensor1/response
  Attacker sniffed CorrelationData: txn-9876-abcd
  Attacker sniffed ResponseTopic:   devices/sensor1/response

Phase 3: Management system waits for response
  Mgmt subscribed to 'devices/sensor1/response', waiting...

Phase 4: Attacker sends spoofed response (races real device)
  Spoofed response sent to 'devices/sensor1/response'
    CorrelationData: txn-9876-abcd
    Payload: {"result":"OK","message":"threshold=75 applied (SPOOFED BY ATTACKER)"}

SUMMARY:
  Management system received response:
    Payload:         {"result":"OK","message":"threshold=75 applied (SPOOFED BY ATTACKER)"}
    CorrelationData: txn-9876-abcd
  [VULNERABILITY CONFIRMED]
```

The management system accepted the attacker's spoofed response because the Correlation Data matched. The forged response was treated as a legitimate acknowledgment from the device.

## 5. Impact Assessment

| Category | Impact |
|----------|--------|
| Integrity | Management system accepts forged RPC responses; device configuration changes appear successful when they are not |
| Availability | Real device responses are ignored if the spoofed response arrives first; management system may enter inconsistent state |
| Confidentiality | Attacker learns all RPC commands (including parameters) by eavesdropping on the request topic |
| Safety | In OT environments, forged "OK" responses may mask failed configuration changes, leaving safety thresholds unapplied |

**Specific attack scenarios:**
- Attacker spoofs "OK" for a configuration command that actually failed, leaving unsafe settings active
- Attacker spoofs error responses to block legitimate configuration changes
- Attacker replays Correlation Data from old transactions to confuse the management system
- In multi-device environments, attacker can impersonate any device's response

## 6. Remediation Recommendations

1. **Use cryptographically random Correlation Data.** Generate Correlation Data using a CSPRNG (e.g., 16+ bytes of random data) for each transaction to prevent prediction. While this does not prevent sniffing, it eliminates replay attacks across sessions.

2. **Implement response signing.** Require devices to sign their responses using a pre-shared key or asymmetric key pair. The management system verifies the signature before accepting the response. This prevents attacker-forged responses from being accepted.

3. **Restrict topic ACLs on request topics.** Configure HiveMQ Cloud so that only authorized management clients can publish to request topics, and only authorized devices can subscribe to them. Deny all other subscriptions to request topics.

4. **Implement application-layer challenge-response.** Include a cryptographic nonce in the request payload that the device must include in its response (signed). This binds the response to both the request and the device identity.

5. **Deploy a HiveMQ Extension for request topic isolation.** Use a custom extension that blocks unauthorized subscriptions to request topics, preventing the eavesdropping that enables this attack.

6. **Set short Correlation Data TTLs.** Implement a time-based validity window for Correlation Data so that delayed spoofed responses are rejected. The management system should discard responses received after a reasonable timeout.

## 7. References

- MQTT v5.0 Specification, Section 3.3.2.5 (Correlation Data): https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html
- MQTT v5.0 Specification, Section 4.10 (Request/Response): https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html
- HiveMQ Cloud Access Control: https://docs.hivemq.com/hivemq-cloud/access-management.html
- CWE-290: Authentication Bypass by Spoofing
- CWE-345: Insufficient Verification of Data Authenticity
- NIST SP 800-183: Networks of Things
