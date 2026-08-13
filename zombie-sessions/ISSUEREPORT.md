# Cap Session Expiry and zombie offline queues

SEI=`0xFFFFFFFF` plus subscribe `#` then disconnect leaves sessions that queue every QoS 1 publish. The tested plan accepted max SEI.

## Reproduce

`poc.py`. Five zombies, ~40 queued messages each.

**Expected:** low SEI cap and per-user session/queue limits.

https://github.com/APEvul-cyber/mqtt_hivemq_vul/tree/main/zombie-sessions
