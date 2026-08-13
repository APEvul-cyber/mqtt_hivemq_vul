# Restrict Correlation Data / Response Topic on Wills

A Will can carry forged Correlation Data and Response Topic. Job systems that match on those fields mis-attribute the event.

## Reproduce

`poc.py`. Will fires with attacker Correlation Data and Response Topic.

**Expected:** Will-property ACL or strip those properties on Wills.

https://github.com/APEvul-cyber/mqtt_hivemq_vul/tree/main/will-correlation-injection
