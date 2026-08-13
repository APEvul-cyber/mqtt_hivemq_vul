# HiveMQ Cloud: retained Will plants persistent topic state

**Affected:** HiveMQ Cloud (Serverless / Starter), MQTT 3.1.1 / v5.  
**CWE:** CWE-862

Will + Will Retain=1: after an abnormal disconnect the broker stores the Will as a retained message. Every later subscriber gets the attacker payload as “last known value”. MQTT 3.1.1 retained messages do not expire.

No PUBLISH is sent. Clearing it requires an empty retained publish on the same topic.

**Impact:** one CONNECT poisons a topic for every current and future subscriber until someone clears it.

## Reproduce

See `poc.py`.

1. Attacker CONNECT with Will topic T, payload P, Will Retain=1; drop TCP.
2. New subscriber to T immediately receives P with retain.

**Actual:** retained Will stored.  
**Expected:** deny Will Retain unless the client may publish retain on T; optionally forbid Will Retain by policy.

## Fix

Authorize Will Retain at CONNECT. Separate retain ACL from normal PUBLISH. Audit Will-originated retains.

## References

- MQTT 3.1.1 §3.1.2.9, §3.3.1.3
- https://github.com/APEvul-cyber/mqtt_hivemq_vul/tree/main/will-retain-persistence
