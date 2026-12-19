#!/usr/bin/env python3
"""Deterministic local mock for the whodis-gui-engine JSON-RPC v5 pipe protocol."""

import json
import os
import sys
import threading
import time

WRITE_LOCK = threading.Lock()
CANCELLED = set()
CANCEL_LOCK = threading.Lock()
RUN_THREADS = []
RUN_SEQUENCE_LOCK = threading.Lock()
RUN_SEQUENCE = 0


def env_flag(name):
    return os.environ.get(name, "").lower() in {"1", "true", "yes", "on"}


def state_marker_path():
    return os.environ.get("MOCK_WHODIS_STATE_FILE", "")


def marker_exists(name):
    path = state_marker_path()
    if not path:
        return False
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return name in handle.read().splitlines()
    except OSError:
        return False


def add_marker(name):
    path = state_marker_path()
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(name + "\n")
    except OSError:
        pass


def write_frame(obj, fragment=None):
    data = (json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8")
    if fragment is None:
        fragment = env_flag("MOCK_WHODIS_FRAGMENT")
    with WRITE_LOCK:
        if fragment:
            for byte in data:
                sys.stdout.buffer.write(bytes((byte,)))
                sys.stdout.buffer.flush()
        else:
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()


def stderr_noise(text):
    if env_flag("MOCK_WHODIS_STDERR"):
        sys.stderr.write(text + "\n")
        sys.stderr.flush()


def mock_log(event):
    path = os.environ.get("MOCK_WHODIS_LOG_FILE", "")
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(event, separators=(",", ":")) + "\n")
    except OSError:
        pass


def abuse_item(target):
    is_ip = target and target[0].isdigit()
    if target.startswith("198.51.100.") or target == "allocated.test":
        cidr = ["198.51.100.0/22"]
        network_type = "ALLOCATED"
        org = "Example Parent Allocation"
    elif target.startswith("2001:db8:") or target == "allocated6.test":
        cidr = ["2001:db8::/32"]
        network_type = "ALLOCATED"
        org = "Example IPv6 Parent Allocation"
    else:
        cidr = ["203.0.113.0/24"] if is_ip or target == "assigned.test" else []
        network_type = "DIRECT ASSIGNMENT"
        org = "Example Customer Network" if cidr else "example.test"

    entity = {
        "roles": ["abuse", "technical"],
        "handle": "ABUSE-EXAMPLE",
        "name": "Example Abuse Desk",
        "organization": org,
        "email": "abuse@example-operator.test",
    }
    obj = {
        "kind": "ipnetwork" if cidr else "domain",
        "handle": "NET-EXAMPLE" if cidr else "example.test",
        "name": org,
        "cidr": cidr,
        "asn": "AS64500" if cidr else "",
        "asn_name": "EXAMPLE-ASN" if cidr else "",
        "country": "US",
        "registry": "example-rir" if cidr else "",
        "registrar": "Example Registrar LLC" if not cidr else "",
        "nameservers": ["ns1.example.test", "ns2.example.test"] if not cidr else [],
        "entities": [entity],
        "network_type": network_type,
    }
    errors = []
    if target == "error.test":
        errors.append({"operation": "registration", "kind": "unavailable", "message": "mock registration failure"})

    report = {
        "schema_version": 5,
        "operation": "registration",
        "subject": {"canonical": target},
        "registration": {
            "route": {"protocol": "rdap", "endpoint": "mock://rdap", "discovery_source": "mock", "reason": "test"},
            "object": obj,
            "sources": [{"protocol": "rdap", "endpoint": "mock://rdap"}],
        },
        "errors": errors,
    }
    raw = (
        "OrgAbuseEmail: raw-abuse@example-operator.test\n"
        "abuse-mailbox: fallback-abuse@example-operator.test\n"
        "Registrar Abuse Contact Email: registrar-abuse@example.test\n"
    )
    return {
        "input": target,
        "report": report,
        "raw_sources": [
            {
                "protocol": "whois",
                "endpoint": "mock://whois",
                "authority": "example-rir",
                "content": raw,
            }
        ],
    }


def run_response(request_id, params):
    targets = list(params.get("targets", []))
    if env_flag("MOCK_WHODIS_REVERSE_TARGETS"):
        targets.reverse()
    items = [abuse_item(str(target)) for target in targets]
    result = {"token": "mock-token-" + str(request_id), "items": items}

    oversize_target = any(str(target) == "oversized.test" for target in targets)
    if oversize_target or env_flag("MOCK_WHODIS_OVERSIZED"):
        padding = int(os.environ.get("MOCK_WHODIS_OVERSIZE_BYTES", "4096"))
        result["padding"] = "x" * padding

    with CANCEL_LOCK:
        canceled = request_id in CANCELLED
    if canceled:
        result["canceled"] = True
        result["items"] = []
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def delayed_run(request_id, params, sequence):
    global RUN_SEQUENCE
    if env_flag("MOCK_WHODIS_OUT_OF_ORDER"):
        delay = max(0.0, 0.09 - (sequence * 0.02))
    else:
        delay = float(os.environ.get("MOCK_WHODIS_RUN_DELAY", "0.025"))
    time.sleep(delay)

    targets = [str(target) for target in params.get("targets", [])]
    crash_requested = env_flag("MOCK_WHODIS_CRASH_ON_RUN") or "crash.test" in targets
    if "crash-once.test" in targets and not marker_exists("crashed"):
        crash_requested = True
        add_marker("crashed")
    if crash_requested:
        stderr_noise("mock crash requested")
        os._exit(2)

    with CANCEL_LOCK:
        canceled = request_id in CANCELLED
    if canceled:
        time.sleep(0.01)
    stderr_noise("run complete " + str(request_id))
    mock_log({"event": "complete", "id": request_id, "target_count": len(params.get("targets", []))})
    write_frame(run_response(request_id, params))


def handle_line(line):
    global RUN_SEQUENCE
    try:
        request = json.loads(line)
        mock_log({"event": "request", "method": request.get("method", ""), "id": request.get("id")})
    except json.JSONDecodeError:
        write_frame({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "invalid JSON"}})
        return

    request_id = request.get("id")
    method = request.get("method", "")
    params = request.get("params") or {}
    stderr_noise("method " + method)

    if method == "hello":
        version = int(os.environ.get("MOCK_WHODIS_PROTOCOL_VERSION", "5"))
        write_frame(
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "protocol_version": version,
                    "engine_version": "mock-v5",
                    "capabilities": ["registration", "dns_inventory", "cancel", "schema_v5"],
                },
            }
        )
        return

    if method == "cancel":
        mock_log({"event": "cancel", "id": request_id, "request_id": params.get("request_id")})
        cancel_id = params.get("request_id")
        if isinstance(cancel_id, str):
            with CANCEL_LOCK:
                CANCELLED.add(cancel_id)
        write_frame({"jsonrpc": "2.0", "id": request_id, "result": {"canceled": True}})
        return

    if method == "run":
        mock_log({"event": "start", "id": request_id, "target_count": len(params.get("targets", [])), "targets": params.get("targets", [])})
        with RUN_SEQUENCE_LOCK:
            sequence = RUN_SEQUENCE
            RUN_SEQUENCE += 1
        thread = threading.Thread(target=delayed_run, args=(request_id, params, sequence), daemon=True)
        RUN_THREADS.append(thread)
        thread.start()
        return

    write_frame({"jsonrpc": "2.0", "id": request_id, "error": {"code": -32601, "message": "unknown method"}})


def cli_main(argv):
    if "--json" not in argv:
        sys.stderr.write("mock CLI requires --json\n")
        return 2
    if "--" not in argv:
        sys.stderr.write("mock CLI missing -- separator\n")
        return 3
    separator = argv.index("--")
    targets = argv[separator + 1 :]
    payload = {"schema_version": 1, "items": [abuse_item(str(target)) for target in targets]}
    sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    return 0


def main():
    if len(sys.argv) > 1:
        return cli_main(sys.argv[1:])
    stderr_noise("mock engine start")
    for line in sys.stdin:
        handle_line(line)
    for thread in RUN_THREADS:
        thread.join(timeout=0.2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
