# HiveMQ Cloud: MQTT v5 Correlation Data is not bound to the sender

**Affected:** HiveMQ Cloud (Serverless), MQTT v5.  
**CWE:** CWE-345

Correlation Data is opaque bytes forwarded unchanged. A client that can subscribe to the request topic copies the value and wins a race: publish a fake response with the same Correlation Data to the Response Topic. The requester accepts it as the matching reply.

**Impact:** forged RPC/command responses if the app treats Correlation Data as a capability.

## Reproduce

See `poc.py`. Observe request Correlation Data; publish a spoofed response with the same bytes before the real device.

**Actual:** requester matches the spoof.  
**Expected:** topic ACL so request topics are not world-readable; apps must authenticate the responder, not only match Correlation Data.

## Fix

Default-deny subscribe on request topics. Optional broker-injected sender identity property. Document that Correlation Data is not a MAC.

## References

- MQTT v5.0 §3.3.2.3.6 / §4.10
- https://github.com/APEvul-cyber/mqtt_hivemq_vul/tree/main/correlation-data-spoof
