#!/usr/bin/env python3
"""TLS Certificate & Protocol Audit CLI for Zero-Trust Remote Access Endpoints.

Inspects an HTTPS endpoint for:
  - Certificate validity window and days remaining until expiration
  - Negotiated TLS protocol version (flags deprecated TLS 1.0 / 1.1 / SSLv3)
  - Negotiated cipher suite strength (flags weak/legacy ciphers)

Includes an offline ``--demo`` mode using sanitized mock data so anyone can
evaluate the tool without network access or live infrastructure.
"""

from __future__ import annotations

import argparse
import json
import re
import socket
import ssl
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlparse

STRONG_PROTOCOLS = {"TLSv1.2", "TLSv1.3"}
WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}
WEAK_CIPHER_TOKENS = (
    "NULL",
    "EXPORT",
    "EXP",
    "ADH",
    "AECDH",
    "ANON",
    "RC4",
    "RC2",
    "3DES",
    "DES",
    "MD5",
    "IDEA",
    "SEED",
)


@dataclass(frozen=True)
class CertificateSnapshot:
    """Normalized TLS handshake and certificate metadata for evaluation."""

    host: str
    port: int
    subject: str
    issuer: str
    not_before: datetime
    not_after: datetime
    protocol_version: str
    cipher_name: str
    cipher_bits: int


@dataclass(frozen=True)
class AuditResult:
    """Structured audit verdict for a single endpoint."""

    host: str
    port: int
    status: str  # "PASS", "WARN", or "FAIL"
    subject: str
    issuer: str
    not_after: str
    days_remaining: int
    protocol_version: str
    cipher_name: str
    cipher_bits: int
    findings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def parse_target(raw_target: str, default_port: int = 443) -> tuple[str, int]:
    """Extract (hostname, port) from a bare hostname, host:port, or HTTPS URL."""
    target = raw_target.strip()
    if not target:
        raise ValueError("Target hostname cannot be empty.")

    if "://" in target:
        parsed = urlparse(target)
        host = parsed.hostname
        port = parsed.port or default_port
    elif target.startswith("["):
        # Bracketed IPv6 literal, e.g. [::1]:443
        parsed = urlparse(f"https://{target}")
        host = parsed.hostname
        port = parsed.port or default_port
    elif target.count(":") == 1:
        host_part, port_part = target.split(":", 1)
        host = host_part.strip()
        port = int(port_part)
    else:
        host = target
        port = default_port

    if not host:
        raise ValueError(f"Could not parse hostname from target: {raw_target!r}")
    if not (1 <= port <= 65535):
        raise ValueError(f"Port must be between 1 and 65535, got: {port}")

    return host, port


def is_weak_cipher(cipher_name: str, cipher_bits: int) -> bool:
    """Return True if the negotiated cipher suite or key length is considered weak."""
    upper = cipher_name.upper()
    if cipher_bits < 128:
        return True
    tokens = re.split(r"[^A-Z0-9]+", upper)
    for token in WEAK_CIPHER_TOKENS:
        if token in tokens or (token == "3DES" and "3DES" in upper): # nosec B105
            return True
    return False


def evaluate_snapshot(
    snapshot: CertificateSnapshot,
    *,
    warn_days: int = 30,
    now: datetime | None = None,
) -> AuditResult:
    """Evaluate a CertificateSnapshot and return a PASS/WARN/FAIL AuditResult."""
    current_time = now.astimezone(timezone.utc) if now else datetime.now(timezone.utc)
    not_before = snapshot.not_before.astimezone(timezone.utc)
    not_after = snapshot.not_after.astimezone(timezone.utc)

    delta = not_after - current_time
    # Floor to whole days remaining (negative once past expiration).
    days_remaining = delta.days

    findings: list[str] = []
    status = "PASS"

    def escalate(level: str, message: str) -> None:
        nonlocal status
        findings.append(message)
        if level == "FAIL":
            status = "FAIL"
        elif level == "WARN" and status == "PASS":
            status = "WARN"

    if current_time < not_before:
        escalate(
            "FAIL",
            f"Certificate is not yet valid (valid from {not_before.isoformat()}).",
        )

    if not_after <= current_time:
        escalate(
            "FAIL",
            f"Certificate has EXPIRED ({abs(days_remaining)} day(s) ago).",
        )
    elif days_remaining <= warn_days:
        escalate(
            "WARN",
            f"Certificate expires soon ({days_remaining} day(s) remaining; threshold: {warn_days}).",
        )

    if snapshot.protocol_version in WEAK_PROTOCOLS or (
        snapshot.protocol_version not in STRONG_PROTOCOLS
    ):
        escalate(
            "FAIL",
            f"Weak or unrecognized TLS protocol negotiated: {snapshot.protocol_version}.",
        )

    if is_weak_cipher(snapshot.cipher_name, snapshot.cipher_bits):
        escalate(
            "FAIL",
            f"Weak cipher suite negotiated: {snapshot.cipher_name} ({snapshot.cipher_bits}-bit).",
        )

    if not findings:
        findings.append("Certificate validity, TLS protocol, and cipher suite meet baseline.")

    return AuditResult(
        host=snapshot.host,
        port=snapshot.port,
        status=status,
        subject=snapshot.subject,
        issuer=snapshot.issuer,
        not_after=not_after.strftime("%Y-%m-%dT%H:%M:%SZ"),
        days_remaining=days_remaining,
        protocol_version=snapshot.protocol_version,
        cipher_name=snapshot.cipher_name,
        cipher_bits=snapshot.cipher_bits,
        findings=findings,
    )


def _format_x509_name(raw_name: tuple[tuple[tuple[str, str], ...], ...] | None) -> str:
    """Format a peer certificate subject/issuer tuple into a readable CN/O string."""
    if not raw_name:
        return "unknown"
    attrs: dict[str, str] = {}
    for rdn in raw_name:
        for key, value in rdn:
            attrs[key] = value
    return attrs.get("commonName") or attrs.get("organizationName") or "unknown"


def _parse_cert_timestamp(value: str) -> datetime:
    """Parse OpenSSL certificate timestamps (e.g. 'Dec 19 02:20:57 2026 GMT')."""
    return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)


def fetch_certificate_snapshot(
    host: str,
    port: int = 443,
    timeout: float = 5.0,
) -> CertificateSnapshot:
    """Connect to host:port using strict TLS verification and extract metadata."""
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2

    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls_sock:
            cert = tls_sock.getpeercert()
            if not cert:
                raise ValueError(f"No certificate presented by {host}:{port}")
            protocol = tls_sock.version() or "unknown"
            cipher_info = tls_sock.cipher()
            cipher_name = cipher_info[0] if cipher_info else "unknown"
            cipher_bits = int(cipher_info[2]) if cipher_info and len(cipher_info) > 2 else 0

    not_before_raw = cert.get("notBefore")
    not_after_raw = cert.get("notAfter")
    if not isinstance(not_before_raw, str) or not isinstance(not_after_raw, str):
        raise ValueError(f"Certificate from {host}:{port} is missing validity dates.")

    return CertificateSnapshot(
        host=host,
        port=port,
        subject=_format_x509_name(cert.get("subject")),  # type: ignore[arg-type]
        issuer=_format_x509_name(cert.get("issuer")),  # type: ignore[arg-type]
        not_before=_parse_cert_timestamp(not_before_raw),
        not_after=_parse_cert_timestamp(not_after_raw),
        protocol_version=protocol,
        cipher_name=cipher_name,
        cipher_bits=cipher_bits,
    )


def build_demo_snapshots(now: datetime | None = None) -> list[CertificateSnapshot]:
    """Return sanitized mock TLS snapshots covering healthy, warning, expired, and weak cases."""
    base = now.astimezone(timezone.utc) if now else datetime.now(timezone.utc)
    return [
        CertificateSnapshot(
            host="node.example-tailnet.ts.net",
            port=443,
            subject="node.example-tailnet.ts.net",
            issuer="Let's Encrypt (Mock R11)",
            not_before=base - timedelta(days=20),
            not_after=base + timedelta(days=70),
            protocol_version="TLSv1.3",
            cipher_name="TLS_AES_256_GCM_SHA384",
            cipher_bits=256,
        ),
        CertificateSnapshot(
            host="expiring.example-tailnet.ts.net",
            port=443,
            subject="expiring.example-tailnet.ts.net",
            issuer="Let's Encrypt (Mock R11)",
            not_before=base - timedelta(days=78),
            not_after=base + timedelta(days=12),
            protocol_version="TLSv1.2",
            cipher_name="ECDHE-ECDSA-AES128-GCM-SHA256",
            cipher_bits=128,
        ),
        CertificateSnapshot(
            host="expired.example-tailnet.ts.net",
            port=443,
            subject="expired.example-tailnet.ts.net",
            issuer="Let's Encrypt (Mock R11)",
            not_before=base - timedelta(days=105),
            not_after=base - timedelta(days=15),
            protocol_version="TLSv1.2",
            cipher_name="ECDHE-RSA-AES256-GCM-SHA384",
            cipher_bits=256,
        ),
        CertificateSnapshot(
            host="legacy-tls.example-tailnet.ts.net",
            port=443,
            subject="legacy-tls.example-tailnet.ts.net",
            issuer="Internal Legacy CA (Mock)",
            not_before=base - timedelta(days=10),
            not_after=base + timedelta(days=120),
            protocol_version="TLSv1.1",
            cipher_name="TLS_RSA_WITH_3DES_EDE_CBC_SHA",
            cipher_bits=112,
        ),
    ]


def format_report(results: list[AuditResult], *, demo: bool = False) -> str:
    """Render audit results as a concise human-readable report."""
    lines: list[str] = []
    if demo:
        lines.append("=== TLS AUDIT REPORT (OFFLINE DEMO MODE - MOCK DATA) ===")
    else:
        lines.append("=== TLS AUDIT REPORT ===")

    for res in results:
        lines.append("")
        lines.append(f"[{res.status}] {res.host}:{res.port}")
        lines.append(f"  Subject      : {res.subject}")
        lines.append(f"  Issuer       : {res.issuer}")
        lines.append(f"  Expires      : {res.not_after} ({res.days_remaining} day(s) remaining)")
        lines.append(f"  Protocol     : {res.protocol_version}")
        lines.append(f"  Cipher Suite : {res.cipher_name} ({res.cipher_bits}-bit)")
        lines.append("  Findings     :")
        for finding in res.findings:
            lines.append(f"    - {finding}")

    passed = sum(1 for r in results if r.status == "PASS")
    warned = sum(1 for r in results if r.status == "WARN")
    failed = sum(1 for r in results if r.status == "FAIL")
    lines.append("")
    lines.append(f"Summary: {passed} PASS, {warned} WARN, {failed} FAIL")
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Audit TLS certificate validity, expiration, protocol version, and "
            "cipher suite for an HTTPS endpoint."
        )
    )
    parser.add_argument(
        "target",
        nargs="?",
        help="Target hostname, host:port, or HTTPS URL (e.g., node.example-tailnet.ts.net).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=443,
        help="TCP port to connect to when omitted from target (default: 443).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="Socket connection timeout in seconds (default: 5.0).",
    )
    parser.add_argument(
        "--warn-days",
        type=int,
        default=30,
        help="Emit a WARN status if certificate expires within this many days (default: 30).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output structured JSON instead of a formatted text report.",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run offline against mock certificate data (no network access required).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.demo:
        now = datetime.now(timezone.utc)
        snapshots = build_demo_snapshots(now=now)
        results = [
            evaluate_snapshot(snap, warn_days=args.warn_days, now=now) for snap in snapshots
        ]
        if args.json:
            print(json.dumps([r.to_dict() for r in results], indent=2))
        else:
            print(format_report(results, demo=True))
        return 0

    if not args.target:
        parser.error("Provide a target HTTPS endpoint or use --demo for offline mode.")

    try:
        host, port = parse_target(args.target, default_port=args.port)
        snapshot = fetch_certificate_snapshot(host, port=port, timeout=args.timeout)
    except (ValueError, OSError, ssl.SSLError) as exc:
        error_payload = {"target": args.target, "status": "FAIL", "error": str(exc)}
        if args.json:
            print(json.dumps(error_payload, indent=2))
        else:
            print(f"[FAIL] {args.target}: {exc}", file=sys.stderr)
        return 2

    result = evaluate_snapshot(snapshot, warn_days=args.warn_days)
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print(format_report([result], demo=False))

    if result.status == "FAIL":
        return 2
    if result.status == "WARN":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
