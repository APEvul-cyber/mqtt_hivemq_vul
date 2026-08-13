# Session resume ignores which user owns the Client ID

HiveMQ Cloud keys persistent sessions by Client ID only.

User B can connect as user A's Client ID (`Clean Start=0`), take queued messages and subscriptions, then destroy the session (`DISCONNECT` SEI=0).

Auth and topic ACL still run. Session ownership does not.

AWS IoT can bind Client ID to identity. There is no HiveMQ Cloud equivalent.

## Reproduce

`poc.py` with two usernames. Attacker CONNACK has `session_present=1`.

**Expected:** reject the CONNECT when the user is not the session owner.

https://github.com/APEvul-cyber/mqtt_hivemq_vul/tree/main/clientid-session-binding
