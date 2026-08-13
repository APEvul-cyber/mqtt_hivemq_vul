# HiveMQ Cloud: Will message is an unauthorized publish channel

**Affected:** HiveMQ Cloud (Serverless / Starter), MQTT 3.1.1 / v5, TLS 8883.  
**CWE:** CWE-862

CONNECT can register a Will topic and payload. After an abnormal TCP drop (no DISCONNECT), the broker publishes that Will. HiveMQ Cloud does not check publish permission on the Will topic at CONNECT time. On the tested plan there is no topic ACL at all.

The attacker never sends PUBLISH. Rate limits, PUBLISH validators, and PUBLISH audit miss it. Keepalive can be set short so the Will fires in seconds.

MQTT requires the broker to publish a Will on abnormal disconnect. It does not require the broker to skip authorization. Treat Will as a PUBLISH for ACL, quota, and logging.

**Impact:** any authenticated client can inject attacker-controlled data (including retained state if Will Retain is set) onto any topic.

## Reproduce

See `poc.py`.

1. Victim subscribes to a control topic.
2. Attacker CONNECT with Will Flag, that topic, crafted payload, short keepalive.
3. Attacker drops TCP (no DISCONNECT).
4. After ~1.5× keepalive the subscriber receives the Will.

**Actual:** broker publishes the Will.  
**Expected:** reject CONNECT (or drop the Will) if the client cannot PUBLISH to that topic.

## Fix

Authorize the Will topic/QoS/retain at CONNECT. Apply the same ACL, rate limit, payload policy, and audit as PUBLISH. Offer a Will-specific deny.

## References

- MQTT 3.1.1 §3.1.2.5, §3.1.3.2–3.1.3.3
- MQTT v5.0 §3.1.2.5
- https://github.com/APEvul-cyber/mqtt_hivemq_vul/tree/main/will-message-injection
