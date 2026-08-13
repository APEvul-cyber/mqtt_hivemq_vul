# HiveMQ Cloud: MQTT session not bound to the authenticated user

**Affected:** HiveMQ Cloud (Starter / Serverless), MQTT v5, username/password.  
**CWE:** CWE-284

The broker authenticates username/password, then looks up the persistent session by Client ID only. It does not check that the connecting user is the user that created the session.

A second valid user can `CONNECT` with the victim Client ID and `Clean Start=0`, receive queued QoS 1 messages and existing subscriptions, then `DISCONNECT` with Session Expiry Interval 0 and delete the session.

MQTT requires a unique Client ID. It does not require the broker to ignore identity. AWS IoT can bind Client ID to the thing (`iot:Connect` + `${iot:Connection.Thing.ThingName}`). HiveMQ Cloud has no equivalent.

**Impact:** any account on the cluster that knows or guesses a Client ID can read queued messages, inherit subscriptions, and wipe the session.

## Reproduce

Two users (`device-a`, `device-b`), TLS 8883. See `poc.py`.

1. `device-a` connects as `victim-session-01`, `Clean Start=1`, SEI>0, subscribes, disconnects.
2. Publish QoS 1 messages to that subscription while offline.
3. `device-b` connects as `victim-session-01`, `Clean Start=0`.
4. Attacker sees `session_present=1` and the queued messages.
5. Attacker disconnects with SEI=0. Victim reconnects with `session_present=0`.

**Actual:** session handed to `device-b`.  
**Expected:** `Not authorized` (or equivalent) when the user does not own the Client ID.

## Fix

On `Clean Start=0`, resume a session only if the authenticated user matches the session owner. Let admins pin each user to a Client ID pattern.

## References

- MQTT v5.0 §3.1.2.4, §3.1.3.1
- AWS IoT policy variable `${iot:Connection.Thing.ThingName}`
- https://github.com/APEvul-cyber/mqtt_hivemq_vul/tree/main/clientid-session-binding
