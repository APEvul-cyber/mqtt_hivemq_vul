# HiveMQ Cloud: authenticated PUBLISH has no topic ACL or payload authenticity

**Affected:** HiveMQ Cloud (Serverless), MQTT 3.1.1 / v5.  
**CWE:** CWE-862

Any logged-in client can PUBLISH to any topic. The broker forwards the payload as-is. MQTT has no payload signature. The tested plan has no per-client topic ACL.

That is how an open MQTT namespace works. Attackers use it: one stolen or issued credential writes fake telemetry or commands on safety topics.

**Impact:** integrity of every topic in the cluster is that of the weakest credential.

## Reproduce

See `poc.py`. Authenticated client publishes crafted JSON to a control/telemetry topic; subscribers accept it as live data.

**Actual:** delivered.  
**Expected:** default-deny topic ACL; optional broker-side payload/source binding for shared namespaces.

## Fix

Default deny. Per-client topic ACL. Do not ship shared-user plans without it. Document that MQTT auth ≠ payload authenticity.

## References

- MQTT 3.1.1 §3.3
- https://github.com/APEvul-cyber/mqtt_hivemq_vul/tree/main/publish-payload-injection
