# HiveMQ Cloud: Will + retain + max Message Expiry plants long-lived state

**Affected:** HiveMQ Cloud (Serverless), MQTT v5.  
**CWE:** CWE-862

Will Retain=1 and Will Message Expiry Interval=`0xFFFFFFFF`. After disconnect the broker publishes a retained Will that lasts for the accepted expiry (up to the plan cap). Waiting does not clear it; only an empty retained publish does.

**Impact:** one CONNECT leaves a false retained value for the full expiry window.

## Reproduce

See `poc.py`. CONNECT with Will retain + max expiry, drop TCP, new subscriber still gets the Will.

**Actual:** retained Will persists.  
**Expected:** authorize Will retain/expiry; cap Will expiry independently.

## Fix

Same Will ACL as PUBLISH. Cap Will Message Expiry. Allow admins to disable Will Retain.

## References

- MQTT v5.0 §3.1.2.5, §3.3.2.3.3
- https://github.com/APEvul-cyber/mqtt_hivemq_vul/tree/main/will-expiry-persistence
