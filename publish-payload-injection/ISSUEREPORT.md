# Default-deny topic ACL on shared HiveMQ Cloud

Any authenticated user can PUBLISH to any topic. Payload is not authenticated.

## Reproduce

`poc.py` writes attacker JSON to a shared topic; subscribers receive it.

**Expected:** per-client publish ACL by default, not an empty allow.

https://github.com/APEvul-cyber/mqtt_hivemq_vul/tree/main/publish-payload-injection
