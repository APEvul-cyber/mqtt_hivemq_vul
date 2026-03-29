# Cross-Credential Session Hijack on HiveMQ Cloud

## 1. Summary

An attacker holding credential `device-b` can connect to HiveMQ Cloud using credential
`device-a`'s Client ID with `Clean Start=0`, and the broker hands over `device-a`'s entire
persistent session -- queued QoS 1 messages, active subscriptions, and all session state.
The attacker then permanently destroys the session via `DISCONNECT(Session Expiry Interval=0)`.

The broker performs authentication (username/password verification) and authorization
(topic-level publish/subscribe permissions) correctly, but **does not enforce any binding
between the authenticated credential and the MQTT Client ID used for session resolution**.
As a result, the session layer is completely unprotected by the authentication layer.

This is a platform-level vulnerability. Testing on AWS IoT Core confirms that competing
platforms have implemented Client ID-to-identity binding at the broker level, demonstrating
that this class of attack is preventable with existing MQTT infrastructure.

- **Platform**: HiveMQ Cloud (Starter plan), username/password auth, MQTT v5.0
- **Date Tested**: 2026-03-29

## 2. Root Cause

HiveMQ Cloud uses Client ID as the sole session key. When a client connects with
`Clean Start=0`, the broker locates the existing session by Client ID and resumes it --
**without verifying that the connecting credential is the same one that created the session**.

This means the authentication and session layers are decoupled:

- **Authentication**: Correctly verifies `device-b`'s username and password.
- **Authorization**: Correctly enforces `device-b`'s topic-level permissions.
- **Session binding**: **Missing.** The broker does not check whether `device-b` is allowed
  to resume a session that was created by `device-a`.

This is not a theoretical concern. AWS IoT Core addresses this exact attack vector by
providing `${iot:Connection.Thing.ThingName}` in the `iot:Connect` policy, which binds the
Client ID to the authenticated device identity at connection time. When this binding is
applied, the identical attack is rejected with `Not authorized` at the CONNACK stage (verified
experimentally -- see Section 4). This demonstrates that preventing cross-identity session
hijack is technically feasible at the platform level and does not require protocol changes.

HiveMQ Cloud provides no equivalent mechanism. Administrators cannot restrict which Client IDs
a credential may use, and the platform does not validate session ownership during connection.

## 3. Proof of Concept

**Script**: `poc.py` | **Dependency**: `paho-mqtt`

```
python poc.py --host <cluster>.s1.eu.hivemq.cloud --port 8883 --tls \
              --username device-a --password <pass> \
              --attacker-username device-b --attacker-password <pass>
```

**Phase 1 -- Control (no attack)**

| Step | Action | Expected |
|------|--------|----------|
| 1 | Victim (`device-a`) CONNECT `victim-session-01` (CS=True, SEI=3600) + SUBSCRIBE `sensor/device-a/commands` + DISCONNECT | Session persists |
| 2 | Publisher sends 3 QoS 1 messages to `sensor/device-a/commands` | Messages queued |
| 3 | Victim reconnects (CS=False) | SP=1, 3/3 msgs received |

**Phase 2 -- Attack (cross-credential)**

| Step | Action | Expected |
|------|--------|----------|
| 1 | Victim (`device-a`) CONNECT + SUBSCRIBE + DISCONNECT | Session persists |
| 2 | Publisher sends 3 QoS 1 messages | Messages queued |
| 3 | Attacker (`device-b`) CONNECT as `victim-session-01` (CS=0) | SP=1, session hijacked |
| 3b | Publisher sends NEW probe message | Attacker receives via inherited subscription |
| 4 | Attacker DISCONNECT (SEI=0) | Session destroyed |
| 5 | Victim reconnects | SP=0, 0 msgs -- all state lost |

## 4. Test Results

**Target**: `<redacted>.s1.eu.hivemq.cloud:8883`
**Credentials**: victim=`device-a`, attacker=`device-b` (separate credentials with separate
topic-level permissions)

| Metric | Value |
|--------|-------|
| Control: messages received | 3/3 |
| Attacker: session_present | **1** (session inherited) |
| Attacker: messages stolen | **3/3** |
| Subscription inherited | **Yes** (probe msg received without attacker subscribing) |
| Victim: messages after attack | **0/3** |
| Victim: session_present after | **0** (session destroyed) |

`device-b` hijacked `device-a`'s session solely by specifying the same Client ID. The broker
handed over the entire session -- queued messages and subscriptions -- without checking
credential identity.

### Cross-Platform Reference: AWS IoT Core

To verify that this attack is preventable at the platform level, the same test was conducted
on AWS IoT Core. AWS provides a policy variable `${iot:Connection.Thing.ThingName}` that
binds the MQTT Client ID to the authenticated device identity.

| Configuration | Attacker CONNECT | Messages Stolen | Session Hijacked |
|---------------|-----------------|-----------------|------------------|
| AWS default (`iot:Connect Resource: "*"`) | Success | 3/3 | YES |
| AWS hardened (`${iot:Connection.Thing.ThingName}`) | **Not authorized** | 0/3 | **NO** |
| **HiveMQ Cloud** (no equivalent control exists) | Success | 3/3 | **YES** |

When the AWS binding is applied, the attacker's CONNECT is rejected at the CONNACK stage.
The victim's session remains intact and all queued messages are preserved. This confirms
that cross-identity session hijack is a solvable problem at the broker level.

## 5. Impact

**Severity**: CRITICAL

- **Confidentiality**: 3/3 queued messages stolen by a different credential holder, including
  messages containing API keys and operational commands.
- **Integrity**: Subscription inheritance confirmed -- attacker receives future messages
  published to victim's topic without ever calling SUBSCRIBE.
- **Availability**: Session destroyed via `DISCONNECT(SEI=0)`; victim loses all session state
  and receives `session_present=0` on reconnect.

**Attack prerequisites**:
- Any valid HiveMQ Cloud credential (does NOT need victim's password)
- Knowledge of victim's MQTT Client ID (often predictable: `device-01`, `gateway-north`, etc.)

## 6. Suggested Fix

1. **Validate session ownership at CONNECT** -- when a client connects with `Clean Start=0`
   and a session exists for the requested Client ID, verify that the connecting credential
   matches the credential that created the session. Reject with `Not authorized` if they
   differ.
2. **Provide per-credential Client ID restriction** -- allow administrators to define which
   Client IDs each credential is permitted to use (e.g., credential `device-a` may only use
   Client IDs matching `device-a/*`).
3. **Log cross-credential session resume events** to support security monitoring and incident
   detection.

## 7. References

- MQTT v5.0 Specification, Section 3.1.2.4 -- Client Identifier
- HiveMQ Cloud Documentation -- Authentication and Authorization
- AWS IoT Core Developer Guide -- IoT Policies, `${iot:Connection.Thing.ThingName}`
- CWE-287: Improper Authentication
- CWE-284: Improper Access Control
