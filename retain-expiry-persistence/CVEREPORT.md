# HiveMQ Cloud: retained PUBLISH with max Message Expiry persists attacker data

**Affected:** HiveMQ Cloud (Serverless), MQTT v5.  
**CWE:** CWE-862

PUBLISH retain=1 and Message Expiry Interval=`0xFFFFFFFF`. The broker stores it and delivers it to every current and future subscriber until expiry. Free tier capped to 259200 s (3 days). The attacker can republish before expiry.

No separate retain ACL. Any client that can PUBLISH can plant retain.

**Impact:** persistent command/telemetry poison for the cap window; trivial to refresh.

## Reproduce

See `poc.py`. Publish retained max-expiry payload; a subscriber that connects later still receives it.

**Actual:** retained for the accepted expiry (3 days on free).  
**Expected:** retain ACL separate from PUBLISH; lower default expiry; admin purge.

## Fix

Separate retain permission. Cap Message Expiry for retained messages. Expose delete/list of retained messages to the owner.

## References

- MQTT v5.0 §3.3.1.3, §3.3.2.3.3
- https://github.com/APEvul-cyber/mqtt_hivemq_vul/tree/main/retain-expiry-persistence
