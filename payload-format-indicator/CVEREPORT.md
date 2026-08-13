# HiveMQ Cloud: MQTT v5 Payload Format Indicator is not validated

**Affected:** HiveMQ Cloud (Serverless), MQTT v5.  
**CWE:** CWE-20

MQTT v5.0 §3.3.2.3.2: if Payload Format Indicator is 1, the payload MUST be valid UTF-8. The server MUST check this (CONNACK/PUBACK 0x99 if not).

HiveMQ Cloud accepts `PFI=1` plus illegal UTF-8, returns success, and forwards the property unchanged. A subscriber that trusts PFI and decodes as UTF-8 can error or disconnect (0x99).

**Impact:** a publisher can deliver a lie (`PFI=1`) plus broken bytes. This is a spec violation at the broker, not an application bug.

## Reproduce

Raw MQTT v5 PUBLISH (client libraries often refuse this). See `poc.py`.

1. Subscribe.
2. Publish `PFI=1` and a valid UTF-8 body — delivered (control).
3. Publish `PFI=1` and `0xC3 0x28` (invalid UTF-8).

**Actual:** PUBACK success; subscribers get the bytes with PFI=1.  
**Expected:** reject with 0x99; do not forward.

## Fix

When PFI=1, reject non-UTF-8 payloads. Do not set PFI=1 on the forwarded message if the body is not UTF-8.

## References

- MQTT v5.0 §3.3.2.3.2
- https://github.com/APEvul-cyber/mqtt_hivemq_vul/tree/main/payload-format-indicator
