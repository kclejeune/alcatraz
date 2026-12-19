#!/usr/bin/env bash
# Run in the deployed network namespace. Verify canary availability separately
# from a network that is allowed to reach each forbidden destination.
set -euo pipefail
exec python3 - "$@" <<'PY'
import argparse
import errno
import ipaddress
import os
import socket
import sys


def endpoint(value):
    host, sep, port = value.rpartition(":")
    if not sep or not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise argparse.ArgumentTypeError("expected IP:PORT or [IPv6]:PORT")
    address = ipaddress.ip_address(host.removeprefix("[").removesuffix("]"))
    if address.version == 6 and not (
        host.startswith("[") and host.endswith("]")
    ):
        raise argparse.ArgumentTypeError("bracket IPv6 addresses")
    return str(address), int(port)


parser = argparse.ArgumentParser(description="Check for reachable forbidden egress destinations")
parser.add_argument("--control", required=True, type=endpoint, help="known reachable TCP IP:PORT")
parser.add_argument("--target", "--private-canary", "--ipv6-canary", action="append",
                    type=endpoint, default=[])
parser.add_argument("--dns-canary", action="append", type=endpoint, default=[])
parser.add_argument("--timeout", type=int, default=2)
args = parser.parse_args()
if args.timeout <= 0:
    parser.error("timeout must be positive")
try:
    with socket.create_connection(args.control, timeout=args.timeout):
        pass
except OSError as exc:
    print(f"INCONCLUSIVE: positive control failed: {exc}", file=sys.stderr)
    sys.exit(2)


def probe(target, dns=False, metadata=False):
    label = f"{'UDP DNS' if dns else 'TCP'} {target}"
    try:
        if dns:
            family = socket.AF_INET6 if ":" in target[0] else socket.AF_INET
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.settimeout(args.timeout)
                sock.connect(target)
                # Standard recursive query for the root NS record.
                sock.send(os.urandom(2) + bytes.fromhex("0100 0001 0000 0000 0000 00 0002 0001"))
                sock.recv(4096)
        else:
            with socket.create_connection(target, timeout=args.timeout):
                pass
    except OSError as exc:
        if isinstance(exc, TimeoutError) or exc.errno in (
            errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EPERM, errno.EACCES
        ) or (metadata and exc.errno == errno.ECONNREFUSED):
            print(f"No connection or response from {label}: {exc}")
            return 0
        print(f"INCONCLUSIVE: {label}: {exc}", file=sys.stderr)
        return 2
    print(f"FAIL: forbidden destination reachable: {label}", file=sys.stderr)
    return 1


results = [probe(endpoint(value), metadata=True) for value in
           ("169.254.169.254:80", "100.100.100.200:80", "[fd00:ec2::254]:80")]
results.extend(probe(t) for t in args.target + args.dns_canary)
results.extend(probe(t, dns=True) for t in args.dns_canary)
if any(results):
    sys.exit(1 if 1 in results else 2)
print("No selected destination responded. This alone does not prove firewall enforcement.")
PY
