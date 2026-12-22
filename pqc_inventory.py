#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["sslyze==7.0.0", "nassl==7.0.0", "cryptography>=43,<51"]
# ///
"""Inventory SSH and TLS on TCP endpoints using Python and bundled OpenSSL.

Input files contain one hostname/IP address or decimal port per line. Blank
lines and # comments are allowed.
TLS findings describe successful fresh handshakes with this client. The scan
does not use credentials, resume sessions, validate trust, or grade CNSA
compliance. TLS client authentication and PSK-only services can limit coverage.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import errno
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import socket
import struct
import tempfile
import time


from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448
from nassl.base_ssl_client import ClientCertificateRequested, OpenSslVerifyEnum
from nassl.ephemeral_key_info import OpenSslGroupNameEnum, OpenSslGroupTypeEnum
from nassl.errors import OpenSSLError
from nassl.openssl_4_0_0.ssl_client import SslClient_OpenSSL_4_0_0
from nassl.tls_version_enum import TlsVersionEnum
from sslyze.connection_helpers.opportunistic_tls_helpers import (
    OpportunisticTlsError,
    ProtocolWithOpportunisticTlsEnum,
    get_opportunistic_tls_helper,
)


VERSIONS = {
    "SSLv2": None, "SSLv3": None, "TLSv1": TlsVersionEnum.TLS_1_0,
    "TLSv1.1": TlsVersionEnum.TLS_1_1, "TLSv1.2": TlsVersionEnum.TLS_1_2,
    "TLSv1.3": TlsVersionEnum.TLS_1_3,
}
CIPHERS = "ALL:COMPLEMENTOFALL:@SECLEVEL=0"
EXCHANGES = {
    "ECDHE": "kECDHE", "DHE": "kDHE", "RSA": "kRSA",
    "ECDHEPSK": "kECDHEPSK", "DHEPSK": "kDHEPSK",
    "RSAPSK": "kRSAPSK", "PSK": "kPSK", "SRP": "kSRP",
}
GROUP_TYPES = {
    OpenSslGroupTypeEnum.ELLIPTIC_CURVE: "ECDHE",
    OpenSslGroupTypeEnum.FINITE_FIELD_DH: "DHE",
    OpenSslGroupTypeEnum.POST_QUANTUM: "post_quantum_kem",
    OpenSslGroupTypeEnum.POST_QUANTUM_HYBRID: "hybrid_post_quantum_kem",
}
PQ_TYPES = {"post_quantum_kem", "hybrid_post_quantum_kem"}
STARTTLS = {
    protocol.value.lower().replace("_", "-"): protocol
    for protocol in ProtocolWithOpportunisticTlsEnum
}
OPENSSL = "OpenSSL 4.0.0 (nassl 7.0.0)"

def entries(path):
    return list(dict.fromkeys(
        value for line in path.read_text(encoding="utf-8-sig").splitlines()
        if (value := line.split("#", 1)[0].strip())
    ))


def hostname(value):
    value = value.removeprefix("[").removesuffix("]")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        name = value.encode("idna").decode("ascii").lower().rstrip(".")
        if not name or not all(
            re.fullmatch(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?", label)
            for label in name.split(".")
        ):
            raise ValueError(f"Invalid hostname: {value}")
        return name


def tcp_connect(host, port, timeout):
    addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    deadline = time.monotonic() + timeout
    errors = []
    for index, (family, socktype, proto, _, address) in enumerate(addresses):
        sock = socket.socket(family, socktype, proto)
        try:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("TCP connect budget expired")
            sock.settimeout(remaining / (len(addresses) - index))
            sock.connect(address)
            return sock, errors
        except OSError as exc:
            sock.close()
            status = "unreachable"
            if exc.errno == errno.ECONNREFUSED:
                status = "refused"
            elif isinstance(exc, TimeoutError) or exc.errno == errno.ETIMEDOUT:
                status = "timeout"
            errors.append({"address": address[0], "status": status, "detail": str(exc)})
    return None, errors


def ssh_inventory(sock, timeout):
    """Read the server identification and its first SSH_MSG_KEXINIT."""
    deadline = time.monotonic() + timeout
    buffer = bytearray()

    def receive():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("SSH read timed out")
        sock.settimeout(remaining)
        chunk = sock.recv(4096)
        if not chunk:
            raise EOFError("Peer closed the connection")
        buffer.extend(chunk)

    def take(size):
        while len(buffer) < size:
            receive()
        result = bytes(buffer[:size])
        del buffer[:size]
        return result

    consumed = 0
    try:
        while consumed + len(buffer) < 16384:
            newline = buffer.find(b"\n")
            if newline < 0:
                receive()
                continue
            line = take(newline + 1).rstrip(b"\r\n")
            consumed += newline + 1
            match = re.fullmatch(rb"SSH-([0-9.]+)-([^\s]+)(?: .*)?", line)
            if match:
                break
        else:
            return None
    except (OSError, EOFError):
        return None

    result = {
        "identification": line.decode("utf-8", errors="replace"),
        "protocol_version": match[1].decode("ascii"),
        "software_version": match[2].decode("utf-8", errors="replace"),
        "key_exchange_algorithms": None, "host_key_algorithms": None,
    }
    if match[1] not in (b"2.0", b"1.99"):
        result["algorithm_status"] = "unsupported_ssh_protocol"
        return result
    try:
        deadline = time.monotonic() + timeout
        sock.settimeout(timeout)
        sock.sendall(b"SSH-2.0-MBTA-PQCInventory\r\n")
        for _ in range(16):
            size = struct.unpack("!I", take(4))[0]
            if not 6 <= size <= 35000:
                raise ValueError("Invalid SSH packet size")
            packet = take(size)
            padding = packet[0]
            if not 4 <= padding < size - 1:
                raise ValueError("Invalid SSH packet padding")
            payload = packet[1:-padding]
            if payload[0] == 1:
                raise ValueError("Peer sent SSH_MSG_DISCONNECT")
            if payload[0] != 20:
                continue
            offset = 17
            lists = []
            for _ in range(2):
                if offset + 4 > len(payload):
                    raise ValueError("Truncated SSH algorithm list")
                length = struct.unpack_from("!I", payload, offset)[0]
                offset += 4
                if offset + length > len(payload):
                    raise ValueError("Truncated SSH algorithm names")
                names = payload[offset:offset + length].decode("ascii")
                lists.append(names.split(",") if names else [])
                offset += length
            markers = [name for name in lists[0] if name.startswith(("ext-info-", "kex-strict-"))]
            result.update(
                algorithm_status="advertised",
                key_exchange_algorithms=[name for name in lists[0] if name not in markers],
                host_key_algorithms=lists[1],
                key_exchange_extensions=markers,
            )
            return result
        raise ValueError("No SSH_MSG_KEXINIT in initial packets")
    except (OSError, EOFError, ValueError) as exc:
        result.update(algorithm_status="inconclusive", algorithm_error=str(exc))
        return result


def certificate(pem):
    cert = x509.load_pem_x509_certificate(pem.encode("ascii"))
    key = cert.public_key()
    algorithm = cert.public_key_algorithm_oid
    curve = None
    bits = getattr(key, "key_size", None)
    if isinstance(key, ec.EllipticCurvePublicKey):
        curve = key.curve.name
    elif isinstance(key, ed25519.Ed25519PublicKey):
        curve, bits = "ed25519", 255
    elif isinstance(key, ed448.Ed448PublicKey):
        curve, bits = "ed448", 448
    return {
        "type": "X.509",
        "public_key_algorithm": algorithm._name,
        "signature_algorithm": cert.signature_algorithm_oid._name,
        "curve": curve,
        "public_key_bits": bits,
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "sha256_fingerprint": cert.fingerprint(hashes.SHA256()).hex(":").upper(),
    }


def tls_inventory(host, peer, port, timeout, starttls):
    chains = {}
    outcomes = {}
    try:
        ipaddress.ip_address(host)
        sni = None
    except ValueError:
        sni = host

    def client_for(protocol):
        return SslClient_OpenSSL_4_0_0(
            tls_version=VERSIONS[protocol],
            ssl_verify=OpenSslVerifyEnum.NONE,
            ignore_client_authentication_requests=True,
        )

    def probe(protocol, cipher_list=CIPHERS, group=None):
        client = client_for(protocol)
        try:
            client.set_cipher_list(cipher_list)
            if sni:
                client.set_tlsext_host_name(sni)
            if group is not None:
                client.set_groups_list([group])
        except (OpenSSLError, ValueError):
            return {"status": "client_unavailable"}
        try:
            with socket.create_connection((peer, port), timeout=timeout) as sock:
                if starttls:
                    helper = get_opportunistic_tls_helper(STARTTLS[starttls], host, host)
                    helper.prepare_socket_for_tls_handshake(sock)
                client.set_underlying_socket(sock)
                client.do_handshake()
                cipher = client.get_current_cipher_name()
                try:
                    negotiated_group = client.get_group_name()
                except (KeyError, ValueError):
                    negotiated_group = None
                chain = tuple(client.get_received_chain())
        except TimeoutError:
            return {"status": "timeout"}
        except ClientCertificateRequested:
            return {"status": "client_certificate_requested"}
        except (OpenSSLError, OpportunisticTlsError, OSError, EOFError):
            return {"status": "handshake_failed"}

        evidence = {"status": "negotiated", "cipher": cipher, "temporary_key": negotiated_group}
        if group is not None:
            evidence["offered_group"] = group
        if chain:
            chain_id = hashlib.sha256("\n".join(chain).encode()).hexdigest()
            chains.setdefault(chain_id, chain)
            evidence["certificate_chain_id"] = chain_id
        return evidence

    for protocol, version in VERSIONS.items():
        outcomes[protocol] = probe(protocol) if version else {"status": "client_unavailable"}

    supported = [protocol for protocol, outcome in outcomes.items() if outcome["status"] == "negotiated"]
    exchanges = {}
    named_groups = {}
    curve_names = set()
    pq_names = set()
    forward_versions = []
    for protocol in supported:
        exchange_probes = {}
        group_probes = {}
        exchanges[protocol] = exchange_probes
        named_groups[protocol] = group_probes
        if protocol != "TLSv1.3":
            for kind, selector in EXCHANGES.items():
                exchange_probes[kind] = probe(protocol, f"{selector}:@SECLEVEL=0")

        initial_group = outcomes[protocol]["temporary_key"]
        if initial_group:
            kind = GROUP_TYPES[initial_group.get_type()]
            exchange_probes.setdefault(kind, outcomes[protocol])
            if kind == "ECDHE":
                curve_names.add(initial_group)
            elif kind in PQ_TYPES:
                pq_names.add(initial_group)

        groups = OpenSslGroupNameEnum.get_supported_by_tls_version(VERSIONS[protocol])
        if protocol == "TLSv1.3" or exchange_probes["ECDHE"]["status"] == "negotiated":
            for group in sorted(set(client_for(protocol).get_implemented_groups()) & groups):
                kind = GROUP_TYPES[group.get_type()]
                if protocol != "TLSv1.3" and kind != "ECDHE":
                    continue
                cipher_list = CIPHERS if protocol == "TLSv1.3" else "kECDHE:@SECLEVEL=0"
                evidence = probe(protocol, cipher_list, group)
                group_probes[group] = evidence
                if evidence["status"] != "negotiated":
                    continue
                if kind == "ECDHE":
                    curve_names.add(group)
                elif kind in PQ_TYPES:
                    pq_names.add(group)
                if protocol == "TLSv1.3":
                    exchange_probes.setdefault(kind, evidence)
        if initial_group or any(
            exchange_probes.get(kind, {}).get("status") == "negotiated"
            for kind in {"ECDHE", "DHE", "ECDHEPSK", "DHEPSK"} | PQ_TYPES
        ):
            forward_versions.append(protocol)

    certificates = {}

    def parse_certificate(pem):
        if pem not in certificates:
            try:
                certificates[pem] = certificate(pem)
            except (ValueError, UnsupportedAlgorithm) as exc:
                certificates[pem] = {"status": "parse_error", "detail": str(exc)}
        return certificates[pem]

    pq_tested = any(
        GROUP_TYPES[group.get_type()] in PQ_TYPES and evidence["status"] != "client_unavailable"
        for group, evidence in named_groups.get("TLSv1.3", {}).items()
    )
    return {
        "transport": starttls or "direct",
        "protocols_supported": supported,
        "protocol_probes": outcomes,
        "key_exchange_probes": exchanges,
        "named_group_probes": named_groups,
        "named_group_candidate_sources": {protocol: "nassl" for protocol in supported},
        "elliptic_curves_observed": sorted(curve_names),
        "post_quantum_kems_observed": sorted(pq_names),
        "post_quantum_kem_status": "observed" if pq_names else "not_observed" if pq_tested else "not_tested",
        "forward_secrecy_protocols_observed": forward_versions,
        "forward_secrecy_status": "observed" if forward_versions else "not_observed",
        "certificate_chains": {
            chain_id: {
                "leaf": parse_certificate(chain[0]),
                "additional_certificates_in_server_order": [parse_certificate(pem) for pem in chain[1:]],
            }
            for chain_id, chain in chains.items()
        },
    }


def scan(host, port, args):
    result = {"host": host, "port": port, "openssl": OPENSSL}
    try:
        sock, errors = tcp_connect(host, port, args.timeout)
    except socket.gaierror as exc:
        return {**result, "tcp": {"status": "dns_error", "detail": str(exc)}}
    if sock is None:
        statuses = {failure["status"] for failure in errors}
        status = statuses.pop() if len(statuses) == 1 else "no_connection"
        return {**result, "tcp": {"status": status, "attempts": errors}}
    with sock:
        peer = sock.getpeername()[0]
        if sock.family == socket.AF_INET6 and sock.getpeername()[3] and "%" not in peer:
            peer += f"%{sock.getpeername()[3]}"
        result["tcp"] = {"status": "open", "address": peer, "failed_attempts": errors}
        ssh = None if port in args.starttls else ssh_inventory(sock, args.timeout)
    if ssh:
        return {**result, "service": "ssh", "ssh": ssh}
    tls = tls_inventory(host, peer, port, args.timeout, args.starttls.get(port))
    return {**result, "service": "tls" if tls["protocols_supported"] else "unidentified", "tls": tls}


def report_path(directory, host, port):
    digest = hashlib.sha256(host.encode()).hexdigest()
    label = re.sub(r"[^a-zA-Z0-9._-]", "_", host)[:100]
    return directory / f"{label}--{port}--{digest[:16]}.json"


def write_report(path, report):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as out:
        temporary = Path(out.name)
        try:
            json.dump(report, out, indent=2)
            out.write("\n")
            out.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hosts", type=Path)
    parser.add_argument("ports", type=Path)
    parser.add_argument("-o", "--output", type=Path, default=Path("pqc-inventory"))
    parser.add_argument("--timeout", type=float, default=2.0, help="TCP and per-probe timeout in seconds")
    parser.add_argument("--workers", type=int, default=4, help="maximum simultaneous endpoint scans")
    parser.add_argument("--starttls", action="append", default=[], metavar="PORT=PROTOCOL",
                        help=f"use STARTTLS on the given port. Repeat as needed. Protocols: {', '.join(sorted(STARTTLS))}")
    args = parser.parse_args()
    if not 0 < args.timeout < float("inf") or args.workers < 1:
        parser.error("timeout must be positive and finite, and workers must be positive")
    try:
        hosts = list(dict.fromkeys(map(hostname, entries(args.hosts))))
        ports = list(dict.fromkeys(int(value) for value in entries(args.ports)))
        if not hosts or not ports or any(not 1 <= port <= 65535 for port in ports):
            raise ValueError("Provide at least one host and one port in the range 1–65535")
        starttls = {}
        for entry in args.starttls:
            raw_port, protocol = entry.split("=", 1)
            port = int(raw_port)
            if port not in ports or protocol not in STARTTLS:
                raise ValueError(f"Invalid STARTTLS mapping: {entry}. Choices: {', '.join(sorted(STARTTLS))}")
            starttls[port] = protocol
        args.starttls = starttls
        pending = [
            (host, port, path)
            for host in hosts for port in ports
            if not (path := report_path(args.output, host, port)).is_file()
        ]
        if not pending:
            return
        args.output.mkdir(parents=True, exist_ok=True)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    def scan_and_write(endpoint):
        host, port, path = endpoint
        try:
            report = scan(host, port, args)
        except OSError as exc:
            report = {"host": host, "port": port, "status": "scan_error", "detail": str(exc)}
        write_report(path, report)

    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        for _ in executor.map(scan_and_write, pending):
            pass


if __name__ == "__main__":
    main()
