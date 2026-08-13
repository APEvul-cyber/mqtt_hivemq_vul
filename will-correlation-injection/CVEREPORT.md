# HiveMQ Cloud: Will can carry forged Correlation Data and Response Topic

**Affected:** HiveMQ Cloud (Serverless), MQTT v5.  
**CWE:** CWE-345

Will Properties may include Correlation Data and Response Topic. When the Will fires (abnormal drop or DISCONNECT 0x04), those properties are on the published Will. Backends that key jobs on Correlation Data attach the Will to the wrong transaction. Response Topic can redirect follow-up traffic.

No PUBLISH is sent. There is no Will-property ACL.

**Impact:** job cancel / wrong state / reply redirect via a Will, not a normal publish.

## Reproduce

See `poc.py` (raw CONNECT with Will Properties). DISCONNECT 0x04; subscriber sees attacker Correlation Data and Response Topic on the Will.

**Actual:** properties forwarded on the Will.  
**Expected:** authorize Will properties; bind Correlation Data to the authenticated user.

## Fix

Will-property ACL. Strip or overwrite Correlation Data / Response Topic on Wills unless explicitly allowed.

## References

- MQTT v5.0 §3.1.3.2.5, §3.1.3.2.6
- https://github.com/APEvul-cyber/mqtt_hivemq_vul/tree/main/will-correlation-injection
