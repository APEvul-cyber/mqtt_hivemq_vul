# Retained Will is a persistent write without PUBLISH

Will Retain=1 plus an abnormal disconnect stores attacker data as the retained message. New subscribers get it automatically.

## Reproduce

`poc.py`. After the Will fires, a late subscriber receives the retained payload.

**Expected:** reject Will Retain if the client cannot publish retain on that topic.

https://github.com/APEvul-cyber/mqtt_hivemq_vul/tree/main/will-retain-persistence
