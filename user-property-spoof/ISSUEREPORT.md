# Do not trust client MQTT v5 User Properties as identity

`tenant` / `source` / `role` set by the publisher are forwarded unchanged.

## Reproduce

`poc.py`. Forged User Properties arrive at the subscriber.

**Expected:** broker-injected identity; strip reserved keys from clients.

https://github.com/APEvul-cyber/mqtt_hivemq_vul/tree/main/user-property-spoof
