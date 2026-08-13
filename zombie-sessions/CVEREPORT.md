# HiveMQ Cloud: zombie sessions with max Session Expiry exhaust the broker

**Affected:** HiveMQ Cloud (Serverless), MQTT v5.  
**CWE:** CWE-770

CONNECT with Session Expiry Interval `0xFFFFFFFF` (~136 years), subscribe `#` (or a wide filter) at QoS 1, disconnect. The session stays. Every later QoS 1 publish is queued for that session while the attacker is offline.

HiveMQ Cloud accepted the max SEI. A per-session queue cap (~40 messages on the tested plan) limits one session; it does not stop many sessions.

**Impact:** storage/queue growth and fan-out cost scale with attacker session count × cluster traffic. Offline attacker keeps a copy of traffic.

## Reproduce

See `poc.py`.

1. Open N sessions, SEI=max, subscribe `#` QoS 1, disconnect.
2. Publish QoS 1 from a legit client.
3. Sessions remain; queues fill (observed 5/5 sessions, ~40 msgs each).

**Actual:** max SEI accepted; zombies accumulate.  
**Expected:** cap SEI, cap sessions per user, cap total queued bytes, default-deny `#` for untrusted users.

## Fix

Server-side SEI cap. Per-user session and queue quotas. Do not allow unrestricted `#` on shared plans.

## References

- MQTT v5.0 §3.1.2.11.2 (Session Expiry Interval)
- https://github.com/APEvul-cyber/mqtt_hivemq_vul/tree/main/zombie-sessions
