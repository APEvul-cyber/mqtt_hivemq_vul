# Correlation Data is not an authenticator

Any subscriber can copy Correlation Data and inject a matching fake response.

## Reproduce

`poc.py`. Race a spoofed response with the observed Correlation Data.

**Expected:** lock down request-topic subscribe ACL; do not treat Correlation Data as proof of source.

https://github.com/APEvul-cyber/mqtt_hivemq_vul/tree/main/correlation-data-spoof
