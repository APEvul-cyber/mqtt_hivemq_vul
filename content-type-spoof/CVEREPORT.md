# HiveMQ Cloud: MQTT v5 Content-Type is an unauthenticated dispatch key

**Affected:** HiveMQ Cloud (Serverless), MQTT v5.  
**CWE:** CWE-345

Content-Type is forwarded unchanged. A publisher on a telemetry topic can set `application/vnd.factory.plc-command+json` (or any string). Downstream routers that switch on Content-Type run the wrong pipeline.

**Impact:** parser/handler confusion; command payload delivered on a status topic.

## Reproduce

See `poc.py`. PUBLISH on `factory/plc/status` with a command Content-Type; subscriber receives the forged type.

**Actual:** forwarded.  
**Expected:** constrain Content-Type per topic/client, or document it as untrusted.

## Fix

Optional allowlist per topic. Apps must not dispatch privileged handlers from client Content-Type alone.

## References

- MQTT v5.0 §3.3.2.3.9
- https://github.com/APEvul-cyber/mqtt_hivemq_vul/tree/main/content-type-spoof
