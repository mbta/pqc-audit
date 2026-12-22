#!/usr/bin/env python3
"""Summarize PQC inventory JSON as ssh.csv and tls.csv.

Each row describes one responding SSH or TLS endpoint.
"""

import argparse
import csv
import json
from pathlib import Path
import re
import sys


COMMON = ("host", "port")
TLS_VERSION_FLAGS = {
    "supports_tls10": "TLSv1",
    "supports_tls11": "TLSv1.1",
    "supports_tls13": "TLSv1.3",
}
P256 = {"p256", "nistp256", "secp256r1", "prime256v1"}
P384 = {"p384", "nistp384", "secp384r1"}
FIELDS = {
    "ssh": COMMON + ("software_version", "algorithm_status", "advertised_kex",
                     "advertised_host_keys", "advertised_pq_kex",
                     "advertises_post_quantum_kex", "advertises_sha1_kex",
                     "advertises_ssh_rsa", "advertises_ssh_dss",
                     "advertises_p256_kex", "advertises_x25519_kex", "advertises_non_p384_curve_kex"),
    "tls": COMMON + ("transport", "versions", "default_handshakes", "negotiated_ciphers",
                     "negotiated_key_exchanges", "negotiated_groups", "elliptic_curves", "pq_groups",
                     "pq_probe_status", "leaf_certificates", *TLS_VERSION_FLAGS,
                     "supports_post_quantum_kex", "supports_mlkem1024", "supports_forward_secrecy",
                     "observed_aes256_gcm_sha384", "observed_p256_kex", "observed_x25519_kex",
                     "observed_non_p384_curve_kex"),
}


def joined(values):
    return " | ".join(sorted(set(values)))


def token(value):
    return re.sub(r"[^a-z0-9]", "", (value or "").lower())


def summarize_ssh(ssh):
    kex = set(ssh.get("key_exchange_algorithms") or ())
    keys = set(ssh.get("host_key_algorithms") or ())
    pq = {name for name in kex if any(marker in token(name) for marker in ("mlkem", "sntrup", "kyber"))}
    curves = {
        token(name.split("-", 2)[2]) for name in kex if name.startswith("ecdh-sha2-")
    }
    curves.update(token(name.split("-", 1)[0]) for name in kex
                  if name.startswith(("curve25519-", "curve448-")))
    captured_kex = ssh.get("key_exchange_algorithms") is not None
    return {
        "advertises_p256_kex": bool(curves & P256) if captured_kex else None,
        "advertises_x25519_kex": "curve25519" in curves if captured_kex else None,
        "advertises_non_p384_curve_kex": bool(curves - P384) if captured_kex else None,
        "advertises_post_quantum_kex": bool(pq),
        "advertises_sha1_kex": any("sha1" in token(name) for name in kex)
        if ssh.get("key_exchange_algorithms") is not None else None,
        "advertises_ssh_rsa": "ssh-rsa" in keys if ssh.get("host_key_algorithms") is not None else None,
        "advertises_ssh_dss": "ssh-dss" in keys if ssh.get("host_key_algorithms") is not None else None,
        "software_version": ssh.get("software_version"), "algorithm_status": ssh.get("algorithm_status"),
        "advertised_kex": joined(kex), "advertised_host_keys": joined(keys),
        "advertised_pq_kex": joined(pq),
    }


def tls_support(observed, status):
    if observed or status == "negotiated":
        return True
    if status == "handshake_failed":
        return False
    return None


def summarize_tls(tls):
    versions = set(tls.get("protocols_supported") or ())
    defaults = tls.get("protocol_probes", {})
    group_probes = tls.get("named_group_probes", {})
    exchange_probes = tls.get("key_exchange_probes", {})
    ciphers = set()
    groups = set()
    defaults_text = []
    for version in versions:
        default = defaults.get(version, {})
        if default.get("status") == "negotiated":
            defaults_text.append(f"{version}: {default.get('cipher') or '?'} / {default.get('temporary_key') or '?'}")
        for probe in (default, *group_probes.get(version, {}).values(), *exchange_probes.get(version, {}).values()):
            if probe.get("status") == "negotiated":
                if probe.get("cipher"):
                    ciphers.add(probe["cipher"])
                if probe.get("temporary_key"):
                    groups.add(probe["temporary_key"])
    curves = {token(curve) for curve in tls.get("elliptic_curves_observed") or ()}
    pq = set(tls.get("post_quantum_kems_observed") or ())
    pq_probes = {
        token(group): probe.get("status")
        for group, probe in group_probes.get("TLSv1.3", {}).items()
        if "mlkem" in token(group) or "kyber" in token(group)
    }
    exchanges = {
        name for probes in exchange_probes.values()
        for name, probe in probes.items() if probe.get("status") == "negotiated"
    }
    leaf_labels = []
    for chain in tls.get("certificate_chains", {}).values():
        leaf = chain.get("leaf", {})
        algorithm = leaf.get("public_key_algorithm")
        if not algorithm:
            continue
        bits = leaf.get("public_key_bits")
        curve = leaf.get("curve")
        signature = leaf.get("signature_algorithm")
        leaf_labels.append(" / ".join(str(value) for value in (algorithm, bits, curve, signature) if value))
    return {
        **{
            field: tls_support(version in versions, defaults.get(version, {}).get("status"))
            for field, version in TLS_VERSION_FLAGS.items()
        },
        "supports_post_quantum_kex": bool(pq) or "negotiated" in pq_probes.values(),
        "supports_forward_secrecy": bool(tls.get("forward_secrecy_protocols_observed"))
        or tls.get("forward_secrecy_status") == "observed",
        "supports_mlkem1024": tls_support(
            any(token(group) == "mlkem1024" for group in pq | groups), pq_probes.get("mlkem1024")
        ),
        "observed_p256_kex": bool(curves & P256) if curves else None,
        "observed_x25519_kex": "x25519" in curves if curves else None,
        "observed_non_p384_curve_kex": bool(curves - P384) if curves else None,
        "observed_aes256_gcm_sha384": any(token(cipher).endswith("aes256gcmsha384") for cipher in ciphers),
        "transport": tls.get("transport", "direct"), "versions": joined(versions),
        "default_handshakes": joined(defaults_text), "negotiated_ciphers": joined(ciphers),
        "negotiated_key_exchanges": joined(exchanges), "negotiated_groups": joined(groups),
        "elliptic_curves": joined(tls.get("elliptic_curves_observed") or ()),
        "pq_groups": joined(pq), "pq_probe_status": tls.get("post_quantum_kem_status"),
        "leaf_certificates": joined(leaf_labels),
    }


def csv_value(value):
    if isinstance(value, str) and (value.startswith(("\t", "\r", "\n")) or value.lstrip().startswith(("=", "+", "-", "@"))):
        return "'" + value
    return value


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Example
  python3 pqc_inventory_csv.py ./pqc-inventory --output ./reports

Reading the CSVs
  True means the scan found the value. False means it did not find the value
  in the available evidence. A blank means the scan had insufficient evidence.
  SSH flags use the server's advertised algorithms. TLS flags use handshakes.
  Filter supports_tls11 for legacy TLS or supports_post_quantum_kex for PQ support.
  The general post-quantum flags and the forward secrecy flag default to False.
  supports_mlkem1024 refers to the standalone TLS group specified by CNSA 2.0.
  The non_p384_curve_kex flags cover classical key exchange outside P-384.
""",
    )
    parser.add_argument("directory", type=Path, help="directory containing inventory JSON reports")
    parser.add_argument("-o", "--output", type=Path, help="CSV directory. Defaults to the input directory.")
    args = parser.parse_args()
    if not args.directory.is_dir():
        parser.error(f"Inventory directory does not exist: {args.directory}")
    output = args.output if args.output is not None else args.directory
    rows = {"ssh": [], "tls": []}
    summarizers = {"ssh": summarize_ssh, "tls": summarize_tls}
    paths = sorted(args.directory.glob("*.json"))
    if not paths:
        print(f"No JSON reports found in {args.directory}. Writing CSV headers.", file=sys.stderr)
    for path in paths:
        try:
            report = json.loads(path.read_text(encoding="utf-8"))
            service = report.get("service")
            if service not in rows or report.get("tcp", {}).get("status") != "open":
                continue
            rows[service].append({"host": report["host"], "port": int(report["port"]),
                                  **summarizers[service](report[service])})
        except (OSError, TypeError, ValueError, AttributeError, KeyError) as exc:
            print(f"Skipping {path}: {exc}", file=sys.stderr)
    try:
        output.mkdir(parents=True, exist_ok=True)
        for service, results in rows.items():
            path = output / f"{service}.csv"
            with path.open("w", encoding="utf-8", newline="") as file:
                writer = csv.DictWriter(file, fieldnames=FIELDS[service])
                writer.writeheader()
                for row in sorted(results, key=lambda r: (r["host"], r["port"])):
                    writer.writerow({field: csv_value(value) for field, value in row.items()})
            print(f"Wrote {len(results)} {service.upper()} endpoint(s) to {path}")
    except OSError as exc:
        parser.exit(1, f"Could not write CSV reports. {exc}\n")


if __name__ == "__main__":
    main()
