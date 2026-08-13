# Separate ACL and cap for retained messages

Retain + max Message Expiry plants a payload for every later subscriber (3 days on free tier; refreshable).

## Reproduce

`poc.py`. Late subscriber receives the retained command.

**Expected:** retain-specific ACL and a short expiry cap.

https://github.com/APEvul-cyber/mqtt_hivemq_vul/tree/main/retain-expiry-persistence
