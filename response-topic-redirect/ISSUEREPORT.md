# ACL-check MQTT v5 Response Topic

Response Topic is forwarded as-is. A device that replies there sends data to an attacker-chosen topic.

## Reproduce

`poc.py`. Request with attacker Response Topic; reply lands on the attacker topic.

**Expected:** reject Response Topic outside the publisher’s subscribe ACL, or bind replies to identity.

https://github.com/APEvul-cyber/mqtt_hivemq_vul/tree/main/response-topic-redirect
