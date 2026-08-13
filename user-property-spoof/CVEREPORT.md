# HiveMQ Cloud: MQTT v5 User Properties are attacker-controlled identity

**Affected:** HiveMQ Cloud (Serverless), MQTT v5.  
**CWE:** CWE-345

User Properties are forwarded unchanged. A publisher can set `tenant=trusted-…`, `source=gateway-01`, `role=admin`. Subscribers that authorize on those keys accept the forgery.

The spec says forward them. Shared brokers that do not strip or overwrite identity keys make the property a spoofed header.

**Impact:** tenant/source/role checks that read User Properties are bypassed.

## Reproduce

See `poc.py`. Publish with forged `tenant` / `source`; subscriber sees the attacker values.

**Actual:** forwarded as-is.  
**Expected:** strip or overwrite reserved identity keys; inject broker-authenticated identity.

## Fix

Reserved User Property names set only by the broker from the authenticated user. Document that client User Properties are untrusted.

## References

- MQTT v5.0 §3.3.2.3.17
- https://github.com/APEvul-cyber/mqtt_hivemq_vul/tree/main/user-property-spoof
