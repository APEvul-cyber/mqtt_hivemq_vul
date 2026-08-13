# HiveMQ Cloud: MQTT v5 Response Topic is an unauthenticated redirect

**Affected:** HiveMQ Cloud (Serverless), MQTT v5.  
**CWE:** CWE-441

PUBLISH may carry Response Topic. The broker forwards it unchanged. A responder that publishes its reply to that topic is a confused deputy.

If the attacker can publish to a request topic, they set Response Topic to a topic they read. The device/app sends configuration or command results to the attacker.

MQTT v5 requires forwarding the property. It does not require the broker to skip ACL on the Response Topic or to bind it to the requester.

**Impact:** request/response apps leak replies or send them to an attacker-chosen topic.

## Reproduce

See `poc.py`. Attacker PUBLISH to the request topic with Response Topic = attacker topic; responder reply is delivered there.

**Actual:** property forwarded; reply follows it.  
**Expected:** reject Response Topic the publisher cannot subscribe to; or require responders to ignore client-supplied Response Topic unless allowlisted.

## Fix

ACL-check Response Topic at publish time. Document that apps must not blindly reply to client Response Topic.

## References

- MQTT v5.0 §3.3.2.3.5 / §4.10
- https://github.com/APEvul-cyber/mqtt_hivemq_vul/tree/main/response-topic-redirect
