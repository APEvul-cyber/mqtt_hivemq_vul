# Resource Exhaustion via Zombie Sessions (HiveMQ Cloud)

## 1. Summary

An attacker creates multiple persistent sessions with `SEI=0xFFFFFFFF` (~136 years),
subscribes each to `#`, and disconnects. These "zombie sessions" passively accumulate
a copy of every QoS 1 message published by any client. The attacker stays disconnected;
resource consumption grows as legitimate clients operate.

HiveMQ Cloud accepts the maximum SEI without a server-side cap. A per-session queue
limit of ~40 messages was observed, providing partial mitigation but not preventing the
attack at scale.

- **Platform**: HiveMQ Cloud (Serverless), username/password, MQTT v5.0
- **Date Tested**: 2026-03-29
- **Status**: VULNERABILITY CONFIRMED (5/5 sessions, 40 msgs each)

## 2. Root Cause

Three features combine into an asymmetric attack: uncapped Session Expiry Interval,
wildcard `#` subscriptions, and offline QoS 1 queuing. Each zombie costs one
CONNECT + SUBSCRIBE + DISCONNECT, but forces the broker to store messages indefinitely.

Any authenticated user can create arbitrary Client IDs, so a single credential set is
sufficient to spawn thousands of zombies.

## 3. Proof of Concept

**Script**: `poc.py` | **Dependency**: `paho-mqtt`

```
python poc.py --host <hivemq-host> --port 8883 --tls \
              --username <u> --password <p> \
              --sessions 5 --messages 100
```

| Phase | Action | Result |
|-------|--------|--------|
| 1 | Create 5 sessions (SEI=MAX, sub=`#`), disconnect | 5/5 created |
| 2 | Publish 100 QoS 1 messages to `sensor/telemetry` | All published |
| 3 | Reconnect each zombie (CS=0), count queued msgs | 40 msgs/session |
| 4 | Cleanup (CS=True, SEI=0) | All sessions destroyed |

## 4. Test Results

**Target**: <redacted>.s1.eu.hivemq.cloud:8883

| Metric | Value |
|--------|-------|
| Zombie sessions created | 5/5 |
| Sessions with SP=1 | 5/5 |
| Messages published | 100 |
| Queued per session | **40** (consistent across all 5) |
| Total messages queued | 200 |
| Estimated memory | ~43.0 KB |

**Key observation**: All 5 sessions queued exactly 40 messages, suggesting a per-session
queue depth limit of ~40 on HiveMQ Cloud Serverless. This caps per-session damage but
does not prevent linear scaling via additional zombie sessions.

## 5. Impact

**Severity**: MEDIUM

| Scenario | Sessions | Queued/session | Payload | Total |
|----------|----------|----------------|---------|-------|
| PoC test | 5 | 40 | 220B | 43 KB |
| Small | 100 | 40 | 1 KB | 4 MB |
| Medium | 1,000 | 40 | 1 KB | 40 MB |
| Large | 10,000 | 40 | 1 KB | 400 MB |

- **Availability**: Queue operations degrade message processing for all tenants on
  shared infrastructure. At scale, triggers performance degradation.
- **Financial**: Storage and message processing incur billing; attacker creates cost
  without staying connected.
- **Stealth**: Zombie sessions are indistinguishable from dormant clients.

**Prerequisites**: Valid credentials + ability to subscribe to `#`.

## 6. Suggested Fix

1. **Cap Session Expiry Interval** server-side (e.g., 86400s).
2. **Deny wildcard subscriptions** for non-admin users via ACL.
3. **Limit sessions per user** to cap zombie creation.
4. **Monitor** persistent session count and queued message volume.

## 7. References

- MQTT v5.0 Specification, Section 3.1.2.11.2 -- Session Expiry Interval
- HiveMQ Documentation -- Session Expiry Configuration
- CWE-400: Uncontrolled Resource Consumption
