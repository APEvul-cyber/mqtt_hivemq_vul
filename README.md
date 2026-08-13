# mqtt_hivemq_vul

PoC and reports for HiveMQ Cloud. Only findings that are implementation or access-control bugs are kept. MQTT Will / retain / v5 property forwarding that matches the spec is not listed.

| Dir | Issue |
|---|---|
| `clientid-session-binding` | Session resume is keyed by Client ID only; another credential can take the session |
| `payload-format-indicator` | MQTT v5 `Payload Format Indicator=1` is not UTF-8 checked |