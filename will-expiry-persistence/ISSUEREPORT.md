# Cap and authorize retained Will expiry

Will Retain + Message Expiry=`0xFFFFFFFF` leaves a long-lived retained poison after disconnect.

## Reproduce

`poc.py`. Late subscriber still receives the Will.

**Expected:** Will retain/expiry under ACL and a short server cap.

https://github.com/APEvul-cyber/mqtt_hivemq_vul/tree/main/will-expiry-persistence
