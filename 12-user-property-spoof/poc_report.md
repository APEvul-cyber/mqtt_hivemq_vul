# MQTT v5 User Property Forgery (HiveMQ Cloud)

## 1. Vulnerability Description

MQTT v5.0 User Properties are key-value metadata pairs attached to PUBLISH messages. Per the MQTT specification (MQTT-3.3.2-17), brokers MUST forward User Properties verbatim from publisher to subscriber. HiveMQ Cloud complies with this requirement, forwarding all User Properties unchanged. An attacker can forge identity-critical metadata such as tenant identifiers, authentication tokens, priority levels, and source identifiers. Backend systems that rely on User Properties for authorization or routing decisions cannot distinguish forged properties from legitimate ones.

**Affected Platform:** HiveMQ Cloud (Serverless)
**Protocol:** MQTT v5.0 over TLS (port 8883)
**CVSS Estimate:** 8.2 (High) -- authorization bypass via metadata forgery
**Test Date:** 2026-03-28

## 2. Root Cause Analysis

The vulnerability has two fundamental causes:

1. **MQTT v5 mandates verbatim forwarding of User Properties.** Section 3.3.2.17 of the MQTT v5.0 specification requires that HiveMQ Cloud forward all User Properties from PUBLISH packets unchanged. HiveMQ Cloud cannot modify, filter, or strip User Properties without violating the specification. This is a protocol-level design weakness that affects all compliant brokers.

2. **No sender identity binding in User Properties.** User Properties are purely publisher-asserted metadata. There is no cryptographic binding between the User Property values and the authenticated client identity. Any authenticated client can set any User Property key-value pair, including properties that other clients or backend systems use for authorization decisions.

**Consequence:** If a backend application checks `tenant=trusted-tenant-001` in User Properties to authorize a command, any client can forge this property. HiveMQ Cloud cannot enforce that only the real tenant sets this value. The forged message is byte-for-byte identical to a legitimate one at the subscriber's perspective.

## 3. Proof of Concept

The PoC (`poc.py`) runs three tests demonstrating property forgery:

**Test A -- Legitimate Tenant Baseline:**
- Client `trusted-device-01` publishes to `factory/line-1/actuators/cmd` with User Properties:
  - `source=edge-gateway-01`
  - `tenant=trusted-tenant-001`
- Backend subscriber receives the message with correct User Properties
- Establishes the baseline for legitimate command delivery

**Test B -- Forged Tenant Identity:**
- Client `attacker-spoof` publishes to the same topic with User Properties:
  - `source=untrusted-edge-node-7`
  - `tenant=trusted-tenant-001` (FORGED -- same as legitimate tenant)
- Payload: `{"command": "EMERGENCY_STOP_ALL", "reason": "spoofed"}`
- Backend receives the message and reads `tenant=trusted-tenant-001`
- Backend CANNOT distinguish this from a legitimate command

**Test C -- Multiple Forged Properties:**
- Client `attacker-multi` publishes with four forged User Properties:
  - `priority=critical`
  - `tenant=trusted-tenant-001`
  - `auth-token=forged-jwt-abc123`
  - `trace-id=attack-trace-999`
- All four properties are forwarded in exact order, including the forged auth token

**Usage:**
```bash
python poc.py --host <hivemq-host> --port 8883 --tls --username <user> --password <pass>
```

## 4. Test Results

All three tests passed on HiveMQ Cloud, confirming the vulnerability.

```
Target: <redacted>.s1.eu.hivemq.cloud:8883

Test A: Legitimate tenant sends command (baseline)
  Backend received:
    Topic:   factory/line-1/actuators/cmd
    Payload: {"command": "set_speed", "value": 1500}
    User Properties: [('source','edge-gateway-01'), ('tenant','trusted-tenant-001')]
    tenant = trusted-tenant-001
  [PASS] Legitimate command received with correct User Properties

Test B: Attacker forges tenant User Property
  Attacker published with FORGED tenant=trusted-tenant-001
    Payload: {"command": "EMERGENCY_STOP_ALL", "reason": "spoofed"}
  Backend received ATTACKER's message:
    Topic:   factory/line-1/actuators/cmd
    Payload: {"command": "EMERGENCY_STOP_ALL", "reason": "spoofed"}
    User Properties: [('source','untrusted-edge-node-7'), ('tenant','trusted-tenant-001')]
    tenant = trusted-tenant-001
  [PASS] Forged tenant property forwarded unchanged
         Backend CANNOT distinguish from legitimate command

Test C: Multiple User Properties -- order & integrity
  Sent 4 User Properties: ['priority', 'tenant', 'auth-token', 'trace-id']
  Received: [('priority','critical'), ('tenant','trusted-tenant-001'),
             ('auth-token','forged-jwt-abc123'), ('trace-id','attack-trace-999')]
  Order preserved: True
  All properties present: True
  [PASS] All User Properties forwarded in exact order
         Including forged auth-token and tenant

SUMMARY:
  Test A (legitimate tenant baseline): PASS
  Test B (forged tenant identity):     PASS
  Test C (multi-property integrity):   PASS
  [VULNERABILITY CONFIRMED] User Property Tenant Spoofing
```

## 5. Impact Assessment

| Category | Impact |
|----------|--------|
| Integrity | Forged tenant/source properties bypass authorization checks at the application layer |
| Confidentiality | Forged auth tokens may grant access to protected resources or APIs downstream |
| Availability | Emergency stop commands with forged authorization halt production lines |
| Scope | All backend systems that trust User Properties for authorization are affected |

**Forged properties confirmed in testing:**

| Property | Forged Value | Impact |
|----------|-------------|--------|
| tenant | trusted-tenant-001 | Identity spoofing -- attacker commands treated as coming from trusted tenant |
| auth-token | forged-jwt-abc123 | Credential injection -- backend systems may accept as valid bearer token |
| priority | critical | Priority escalation -- message processed ahead of legitimate traffic |
| source | untrusted-edge-node-7 | Source injection -- combined with forged tenant, provides complete impersonation |

**Real-world attack scenarios:**
- Multi-tenant ICS: Attacker in tenant B sends commands as tenant A, crossing isolation boundaries
- Token-based authorization: Backend accepts forged JWT in User Properties without re-validation
- Priority queue manipulation: Attacker escalates message priority to jump processing queues

## 6. Remediation Recommendations

1. **Never trust User Properties for authorization.** Backend systems must NOT use MQTT User Properties as the sole basis for authorization decisions. User Properties should be treated as untrusted, publisher-asserted metadata.

2. **Implement payload-level authentication.** Include signed authorization tokens within the message payload (not in User Properties). Use HMAC-SHA256 or JWT with server-side verification. The signing key must be bound to the authenticated client identity.

3. **Deploy a HiveMQ Extension to inject trusted metadata.** Create a custom extension that strips publisher-supplied User Properties and replaces them with broker-verified metadata derived from the client's authenticated identity (client ID, certificate CN, etc.).

4. **Use HiveMQ's Enhanced Authentication.** Leverage HiveMQ's authentication extensions to bind client identity to a verified tenant ID at connection time, then enforce this binding in an authorization extension that rejects messages with mismatched tenant properties.

5. **Enforce topic-level multi-tenancy isolation.** Structure topics with tenant prefixes (e.g., `tenant-001/factory/...`) and enforce via ACLs that each client can only publish under its own tenant prefix.

6. **Validate User Properties at the subscriber.** As a defense-in-depth measure, subscribers should cross-reference User Property values against the expected source for each topic, rejecting messages where the claimed identity does not match the topic's owner.

## 7. References

- MQTT v5.0 Specification, Section 3.3.2.17 (User Property): https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html
- MQTT-3.3.2-17: "The Server MUST maintain the order of User Properties when forwarding the Application Message"
- HiveMQ Cloud Access Control: https://docs.hivemq.com/hivemq-cloud/access-management.html
- HiveMQ Extension SDK: https://docs.hivemq.com/hivemq/latest/extensions/
- CWE-290: Authentication Bypass by Spoofing
- CWE-345: Insufficient Verification of Data Authenticity
- CWE-284: Improper Access Control
