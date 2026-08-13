# Content-Type is attacker-controlled

HiveMQ forwards Content-Type as-is. Subscribers that route on it can be pointed at the wrong handler.

## Reproduce

`poc.py`. Command Content-Type on a status topic is delivered unchanged.

**Expected:** per-topic allowlist, or treat Content-Type as untrusted.

https://github.com/APEvul-cyber/mqtt_hivemq_vul/tree/main/content-type-spoof
