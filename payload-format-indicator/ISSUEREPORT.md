# MQTT v5: Payload Format Indicator=1 is not UTF-8 checked

Spec: PFI=1 means the payload MUST be UTF-8; the server MUST validate it.

HiveMQ Cloud accepts invalid UTF-8 with PFI=1 and forwards it. PUBACK is success.

## Reproduce

`poc.py` sends a raw PUBLISH (`PFI=1` + `0xC3 0x28`).

**Expected:** 0x99, not forwarded.

https://github.com/APEvul-cyber/mqtt_hivemq_vul/tree/main/payload-format-indicator
