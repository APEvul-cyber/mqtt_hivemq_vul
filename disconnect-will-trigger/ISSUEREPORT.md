# DISCONNECT 0x04 must use the same ACL as PUBLISH

Reason 0x04 publishes the Will after a clean disconnect. With no Will ACL this is an on-demand inject.

## Reproduce

`poc.py`. DISCONNECT 0x04 → subscriber gets the Will.

**Expected:** deny if the client cannot PUBLISH to the Will topic.

https://github.com/APEvul-cyber/mqtt_hivemq_vul/tree/main/disconnect-will-trigger
