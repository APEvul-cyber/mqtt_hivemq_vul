# HiveMQ Cloud: DISCONNECT reason 0x04 fires Will on demand

**Affected:** HiveMQ Cloud (Serverless), MQTT v5.  
**CWE:** CWE-862

MQTT v5 DISCONNECT reason 0x04 (“Disconnect with Will Message”) tells the broker to publish the Will after a graceful disconnect. No TCP kill, no keepalive wait.

HiveMQ implements the spec. Combined with no Will ACL, this is a reliable, repeatable inject: CONNECT (Will) → DISCONNECT 0x04 → payload delivered.

**Impact:** attacker-controlled publish without a PUBLISH packet, on a timer the attacker chooses.

## Reproduce

See `poc.py`. Set Will, send DISCONNECT 0x04, subscriber receives the Will immediately.

**Actual:** Will published.  
**Expected:** 0x04 still subject to Will-topic ACL; optionally disable 0x04 for untrusted users.

## Fix

Authorize Will at CONNECT. Treat 0x04 as a PUBLISH for ACL, quota, and audit.

## References

- MQTT v5.0 §3.14.2.1 reason 0x04
- https://github.com/APEvul-cyber/mqtt_hivemq_vul/tree/main/disconnect-will-trigger
