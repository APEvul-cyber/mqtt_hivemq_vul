# HiveMQ Cloud: Clean Session=1 destroys another user's session

**Affected:** HiveMQ Cloud (Serverless / Starter), MQTT 3.1.1 / v5.  
**CWE:** CWE-284

Session state is keyed by Client ID only. CONNECT with the victim Client ID and Clean Session / Clean Start = 1 makes the broker discard that session: subscriptions and queued QoS 1/2 messages are gone.

The attacker needs a valid login and the Client ID. One CONNECT is enough. No PUBLISH or SUBSCRIBE.

MQTT says Clean Start=1 discards the previous session. It does not say a different authenticated user may do that. Same root as Client ID session takeover (`clientid-session-binding`).

**Impact:** targeted loss of queued commands and subscriptions (DoS / data loss).

## Reproduce

See `poc.py`.

1. Victim CONNECT `Clean Start=1` then reconnect `Clean Start=0`, subscribe, disconnect (session stored).
2. Queue QoS 1 traffic to that session.
3. Attacker CONNECT same Client ID, `Clean Start=1`, disconnect.
4. Victim reconnects `Clean Start=0`: `session_present=0`, queue empty.

**Actual:** session wiped.  
**Expected:** reject or ignore Clean Start from a user who does not own the Client ID.

## Fix

Bind session ownership to the authenticated user. Reject Clean Start / resume when the user does not match. Let admins pin Client IDs to accounts.

## References

- MQTT 3.1.1 §3.1.2.4, §3.1.3.1
- MQTT v5.0 §3.1.2.4
- https://github.com/APEvul-cyber/mqtt_hivemq_vul/tree/main/clean-session-destroy
