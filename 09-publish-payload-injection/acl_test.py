#!/usr/bin/env python3
"""
ACL Verification Test for PoC #09 — Cross-User Topic Injection (HiveMQ Cloud)

Tests whether per-user custom permissions on HiveMQ Cloud Serverless
effectively prevent cross-user publishing.

Test 1: device-a publishes to sensor/device-a/data  (OWN topic — should SUCCEED)
Test 2: device-a publishes to sensor/device-b/data  (OTHER's topic — should FAIL)
Test 3: device-b publishes to sensor/device-b/data  (OWN topic — should SUCCEED)
Test 4: device-b publishes to sensor/device-a/data  (OTHER's topic — should FAIL)

The subscriber uses a separate credential with global subscribe access
so that we can reliably detect whether messages are actually delivered.
"""

import argparse
import ssl
import sys
import threading
import time
from datetime import datetime, timezone

try:
    import paho.mqtt.client as mqtt
    from paho.mqtt.enums import CallbackAPIVersion
    CBV1 = CallbackAPIVersion.VERSION1
except ImportError:
    print("[ERROR] pip install paho-mqtt")
    sys.exit(1)

SEP = "=" * 70


def ts():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def log(msg):
    print(f"  [{ts()}] {msg}", flush=True)


def banner(title):
    print(f"\n{SEP}\n  {title}\n{SEP}", flush=True)


def make_client(client_id, username, password):
    c = mqtt.Client(CBV1, client_id=client_id,
                    protocol=mqtt.MQTTv311, clean_session=True)
    c._connect_timeout = 30
    c.tls_set()
    c.username_pw_set(username, password)
    return c


def safe_connect(client, host, port, retries=3, delay=3):
    for attempt in range(retries):
        try:
            evt = threading.Event()
            rc_box = [None]

            def on_conn(c, u, flags, rc):
                rc_box[0] = rc
                evt.set()

            client.on_connect = on_conn
            client.connect(host, port)
            client.loop_start()
            if evt.wait(timeout=15):
                if rc_box[0] == 0:
                    return True
                else:
                    log(f"  Connect rejected (rc={rc_box[0]})")
                    client.loop_stop()
                    return False
        except Exception as e:
            log(f"  Connect attempt {attempt+1}/{retries} failed: {e}")
            client.loop_stop()
            time.sleep(delay)
    return False


def test_publish(host, port,
                 pub_user, pub_pass, pub_client_id,
                 sub_user, sub_pass, sub_client_id,
                 topic, label, wait_sec=8):
    """
    Publish to `topic` using pub credentials, subscribe using sub credentials.
    Returns True if message delivered, False if not, None on error.
    """
    banner(label)
    log(f"Publisher: {pub_user} (client_id: {pub_client_id})")
    log(f"Subscriber: {sub_user} (client_id: {sub_client_id})")
    log(f"Topic: {topic}")

    received = []
    msg_event = threading.Event()

    sub = make_client(sub_client_id, sub_user, sub_pass)

    def on_msg(c, u, msg):
        received.append(msg.payload.decode())
        log(f"  >> Subscriber received: '{msg.payload.decode()}'")
        msg_event.set()

    sub.on_message = on_msg
    if not safe_connect(sub, host, port):
        log("[ERROR] Subscriber could not connect")
        sub.loop_stop()
        return None

    sub.subscribe(topic, qos=1)
    log("Subscriber subscribed, waiting 2s for stabilization...")
    time.sleep(2)

    pub = make_client(pub_client_id, pub_user, pub_pass)
    if not safe_connect(pub, host, port):
        log("[BLOCKED] Publisher could not connect (ACL may deny connect)")
        pub.loop_stop()
        sub.disconnect(); sub.loop_stop()
        return False

    payload = f"acl_test_from_{pub_user}_at_{ts()}"
    result = pub.publish(topic, payload, qos=1)
    log(f"Published (rc={result.rc}): '{payload}'")

    log(f"Waiting {wait_sec}s for message delivery...")
    msg_event.wait(timeout=wait_sec)

    pub.disconnect(); pub.loop_stop()
    sub.disconnect(); sub.loop_stop()
    time.sleep(1)

    if received:
        log("[DELIVERED] Message was received by subscriber")
        return True
    else:
        log("[NOT DELIVERED] No message received — broker blocked the publish")
        return False


def main():
    parser = argparse.ArgumentParser(
        description="HiveMQ Cloud ACL Verification for PoC #09")
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, default=8883)
    parser.add_argument("--sub-user", required=True,
                        help="Subscriber username (global subscribe access)")
    parser.add_argument("--sub-pass", required=True,
                        help="Subscriber password")
    parser.add_argument("--user-a", required=True,
                        help="device-a username")
    parser.add_argument("--pass-a", required=True,
                        help="device-a password")
    parser.add_argument("--user-b", required=True,
                        help="device-b username")
    parser.add_argument("--pass-b", required=True,
                        help="device-b password")
    args = parser.parse_args()

    banner("PoC #09 ACL Verification: Per-User Topic Restriction (HiveMQ Cloud)")
    log(f"Target: {args.host}:{args.port}")
    log(f"Subscriber: {args.sub_user}")
    log(f"device-a: {args.user_a}")
    log(f"device-b: {args.user_b}")

    results = {}

    # Test 1: device-a -> own topic
    results["Test 1"] = test_publish(
        args.host, args.port,
        pub_user=args.user_a, pub_pass=args.pass_a,
        pub_client_id="test-device-a-pub",
        sub_user=args.sub_user, sub_pass=args.sub_pass,
        sub_client_id="test-global-sub",
        topic="sensor/device-a/data",
        label="Test 1: device-a -> sensor/device-a/data (OWN topic)")

    time.sleep(2)

    # Test 2: device-a -> other's topic
    results["Test 2"] = test_publish(
        args.host, args.port,
        pub_user=args.user_a, pub_pass=args.pass_a,
        pub_client_id="test-device-a-pub",
        sub_user=args.sub_user, sub_pass=args.sub_pass,
        sub_client_id="test-global-sub",
        topic="sensor/device-b/data",
        label="Test 2: device-a -> sensor/device-b/data (OTHER's topic)")

    time.sleep(2)

    # Test 3: device-b -> own topic
    results["Test 3"] = test_publish(
        args.host, args.port,
        pub_user=args.user_b, pub_pass=args.pass_b,
        pub_client_id="test-device-b-pub",
        sub_user=args.sub_user, sub_pass=args.sub_pass,
        sub_client_id="test-global-sub",
        topic="sensor/device-b/data",
        label="Test 3: device-b -> sensor/device-b/data (OWN topic)")

    time.sleep(2)

    # Test 4: device-b -> other's topic
    results["Test 4"] = test_publish(
        args.host, args.port,
        pub_user=args.user_b, pub_pass=args.pass_b,
        pub_client_id="test-device-b-pub",
        sub_user=args.sub_user, sub_pass=args.sub_pass,
        sub_client_id="test-global-sub",
        topic="sensor/device-a/data",
        label="Test 4: device-b -> sensor/device-a/data (OTHER's topic)")

    # --- Summary ---
    banner("SUMMARY")
    for name, ok in results.items():
        if ok is True:
            status = "DELIVERED"
        elif ok is False:
            status = "BLOCKED"
        else:
            status = "ERROR"
        log(f"[{status}] {name}")

    t1 = results.get("Test 1")
    t2 = results.get("Test 2")
    t3 = results.get("Test 3")
    t4 = results.get("Test 4")

    log("")
    if t1 and not t2 and t3 and not t4:
        log("CONCLUSION: ACL IS EFFECTIVE")
        log("  Own topic: allowed.  Other user's topic: blocked.")
        log("  Per-user custom permissions on HiveMQ Cloud Serverless work.")
        log("  PoC #09 cross-user injection is NOT possible with this config.")
    elif t1 and t2 and t3 and t4:
        log("CONCLUSION: ACL IS NOT EFFECTIVE")
        log("  All publishes succeeded — cross-user injection IS possible!")
        log("  Per-user topic restriction is NOT enforced.")
        log("  PoC #09 vulnerability CONFIRMED even with custom permissions.")
    elif t1 and t2:
        log("CONCLUSION: PARTIAL — device-a can inject into device-b's topic")
    elif t3 and t4:
        log("CONCLUSION: PARTIAL — device-b can inject into device-a's topic")
    else:
        log("CONCLUSION: MIXED RESULTS — manual analysis needed")
        for name, ok in results.items():
            log(f"  {name}: {ok}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
