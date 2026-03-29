# Persistent Session Destruction via Clean Session Flag

## 1. Vulnerability Description

An attacker who knows or guesses a victim's MQTT Client ID can destroy the victim's persistent session by connecting to HiveMQ Cloud with the same Client ID and the Clean Session flag set to 1. The MQTT 3.1.1 specification mandates that HiveMQ Cloud discard any existing session state when a client connects with Clean Session=1 -- including all stored subscriptions and queued QoS 1/2 messages.

The attack requires only a single CONNECT packet. The attacker does not need to know the victim's subscriptions, does not send any PUBLISH or SUBSCRIBE packets, and disconnects immediately. The victim, upon reconnecting with Clean Session=0, finds that:

- **Session Present = 0** (no session exists)
- **All subscriptions are gone** (must re-subscribe manually)
- **All queued messages are lost** (QoS 1/2 messages published while offline are permanently destroyed)

This constitutes a targeted denial-of-service and data loss attack. In ICS/SCADA environments where persistent sessions ensure reliable command delivery to offline devices, this attack can cause missed safety commands, lost telemetry, and operational disruption.

**Platform tested:** HiveMQ Cloud (Serverless Free Tier, eu1 region), authenticated via username/password over TLS (port 8883).

## 2. Root Cause Analysis

The root cause lies in the interaction of two MQTT 3.1.1 specification requirements:

1. **Client ID as sole session identifier (Section 3.1.3.1).** The specification states: "The Client Identifier (ClientId) identifies the Client to the Server. Each Client connecting to the Server has a unique ClientId." HiveMQ Cloud uses only the Client ID to locate existing session state -- there is no binding to authentication credentials.

2. **Clean Session=1 destroys existing state (Section 3.1.2.4).** The specification states: "If CleanSession is set to 1, the Client and Server MUST discard any previous Session and start a new one." This is unconditional -- HiveMQ Cloud does not verify whether the connecting client is the same entity that created the original session.

The fundamental flaw is that **session ownership is not tied to client identity**. Any client that presents the same Client ID can claim (and destroy) another client's session. On HiveMQ Cloud Free Tier, where all authenticated users share the same credential namespace, this is trivially exploitable.

**Relevant specification:** MQTT 3.1.1, Sections 3.1.2.4 (Clean Session), 3.1.3.1 (Client Identifier), 3.2.2.1 (Session Present).

## 3. Proof of Concept

The PoC script (`poc.py`) executes two test phases: a control group and an attack group, using the same parameters to provide a scientific comparison.

**Prerequisites:**
- Python 3.x with `paho-mqtt` installed (`pip install paho-mqtt`)
- Valid HiveMQ Cloud credentials

**Running the PoC:**

```
python poc.py \
  --host <cluster-id>.s1.eu.hivemq.cloud --port 8883 \
  --tls --username <user> --password <pass>
```

**Control group (no attacker):**

1. Victim (`plc-main-01`) connects with Clean Session=0, subscribes to `factory/plc/cmd` at QoS 1
2. Victim disconnects gracefully (session persists on broker)
3. Three QoS 1 messages are published while victim is offline
4. Victim reconnects with Clean Session=0 -> expects Session Present=1 and all queued messages

**Attack group:**

1. Same setup as control -- victim connects, subscribes, disconnects
2. Three QoS 1 messages are published while victim is offline
3. **Attacker** connects with Client ID `plc-main-01` and Clean Session=1 -> broker destroys session
4. Attacker disconnects immediately
5. Victim reconnects with Clean Session=0 -> Session Present=0, no subscriptions, no messages

## 4. Test Results

Testing was performed on **2026-03-28** against HiveMQ Cloud (Serverless Free Tier, eu1).

**Result: VULNERABILITY CONFIRMED**

### Control Group (baseline -- no attacker)

| Phase | Observation |
|-------|-------------|
| Victim subscribes | `factory/plc/cmd`, QoS 1 |
| Victim disconnects | Session retained by broker |
| 3 QoS 1 messages published | While victim is offline |
| Victim reconnects | **Session Present = 1** |
| Messages received | **3/3** delivered |
| Verdict | **[PASS]** Persistent sessions work correctly |

### Attack Group

| Phase | Timestamp (UTC) | Observation |
|-------|-----------------|-------------|
| Victim subscribes | 15:02:04.133 | `factory/plc/cmd`, QoS 1 |
| Victim disconnects | 15:02:05.134 | Session retained by broker |
| 3 messages published | 15:02:05 - 15:02:08 | While victim is offline |
| **Attacker CONNECT** | **15:02:08.037** | Client ID=`plc-main-01`, Clean Session=1 |
| Attacker CONNACK | 15:02:10.351 | rc=0, Session Present=0 |
| Attacker disconnects | 15:02:11.352 | Immediately after connecting |
| Victim reconnects | 15:02:11.352 | Clean Session=0 |
| Session Present | -- | **0** (session destroyed) |
| Messages received | -- | **0/3** (all lost) |
| Verdict | -- | **[VULNERABILITY CONFIRMED]** |

**Critical observations:**

- The control group proves that HiveMQ Cloud correctly implements persistent sessions and QoS 1 message queueing under normal conditions.
- The attacker's single CONNECT packet destroyed all session state: subscriptions, queued messages, and the session itself.
- The attacker sent **0 PUBLISH packets** and **0 SUBSCRIBE packets**. Only 1 CONNECT + 1 DISCONNECT.
- After the attack, the victim's Session Present flag was 0, confirming total session destruction.

See `test_log.txt` for full output.

## 5. Impact Assessment

**Confidentiality:** Low. The attacker does not gain access to the queued messages -- they are simply destroyed.

**Integrity:** High. The victim's subscription state is silently altered. The victim may believe it is still subscribed and receiving all messages, when in fact it has lost all subscriptions and must re-subscribe from scratch. During the gap between reconnection and re-subscription, messages are silently dropped.

**Availability:** High. This is a direct denial-of-service attack on the victim's MQTT session:
- All queued QoS 1/2 messages are permanently lost
- The victim must detect the missing session and re-subscribe
- Repeated attacks can prevent the victim from ever accumulating queued messages

**Real-world attack scenarios:**

1. **Command loss in ICS/SCADA:** A PLC with Client ID `plc-main-01` goes offline for maintenance. Critical commands (safety interlocks, setpoint changes) are queued by HiveMQ Cloud. An attacker destroys the session -- the PLC never receives the safety commands.

2. **Targeted device isolation:** An attacker repeatedly destroys a specific device's session, preventing it from maintaining subscriptions. The device effectively becomes deaf to all MQTT traffic.

3. **Client ID enumeration + mass destruction:** If Client IDs follow predictable patterns (e.g., `sensor-001` through `sensor-100`), an attacker can systematically destroy all device sessions in a fleet.

4. **Silent data loss:** Unlike a network outage (which the victim can detect), session destruction is invisible. The victim reconnects, sees Session Present=0, and may not realize that messages were lost.

## 6. Remediation Recommendations

1. **Bind session ownership to authenticated identity.** HiveMQ Cloud should verify that a client connecting with Clean Session=1 is the same authenticated entity that created the original session. If a different user attempts to claim the same Client ID, the CONNECT should be rejected.

2. **Enforce unique Client IDs per credential.** Configure HiveMQ Cloud to reject connections where the Client ID is already associated with a different set of credentials. HiveMQ Enterprise supports client ID policies via extensions.

3. **Use unpredictable Client IDs.** Instead of human-readable patterns like `plc-main-01`, use UUIDs or cryptographic hashes that are impractical to guess.

4. **Monitor Client ID conflicts.** Log and alert when a Client ID is used by multiple distinct authentication credentials. This is a strong indicator of either misconfiguration or an active attack.

5. **Implement session takeover protection.** HiveMQ supports the "client session takeover" event in its extension system. Deploy an extension that denies session takeover when the connecting client's credentials do not match the session owner.

6. **Consider MQTT 5.0 Session Expiry Interval.** MQTT 5.0 allows setting a Session Expiry Interval, which limits how long session state is retained. While this does not prevent the attack, it reduces the window of vulnerability.

## 7. References

- MQTT Version 3.1.1 (OASIS Standard): https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html
  - Section 3.1.2.4: Clean Session
  - Section 3.1.3.1: Client Identifier
  - Section 3.2.2.1: Session Present
- MQTT Version 5.0 (OASIS Standard): https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html
  - Section 3.1.2.11.2: Session Expiry Interval
- CWE-384: Session Fixation: https://cwe.mitre.org/data/definitions/384.html
- CWE-613: Insufficient Session Expiration: https://cwe.mitre.org/data/definitions/613.html
- CWE-770: Allocation of Resources Without Limits or Throttling: https://cwe.mitre.org/data/definitions/770.html
