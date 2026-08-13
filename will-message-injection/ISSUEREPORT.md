# Authorize Will topics the same way as PUBLISH

CONNECT Will is published by the broker after an abnormal disconnect. HiveMQ Cloud does not check whether the client may publish to that topic.

That is a second publish path. PUBLISH ACL, rate limits, and audit do not see it.

## Reproduce

`poc.py`: CONNECT with Will, drop TCP, subscriber gets the payload.

**Expected:** Not authorized if the user cannot PUBLISH to the Will topic.

https://github.com/APEvul-cyber/mqtt_hivemq_vul/tree/main/will-message-injection
