# Clean Start=1 must not wipe another user's session

Session lookup is Client ID only. Any login that reuses a victim Client ID with Clean Start=1 deletes subscriptions and the offline queue.

## Reproduce

`poc.py`. Victim has a persistent session; attacker CONNECT same Client ID + Clean Start=1; victim comes back with `session_present=0`.

**Expected:** only the session owner can destroy it.

https://github.com/APEvul-cyber/mqtt_hivemq_vul/tree/main/clean-session-destroy
