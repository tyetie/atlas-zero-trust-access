# Zero-Trust Remote Access Architecture

This repository presents a sanitized, enterprise-style reference architecture for delivering Zero-Trust remote access and browser-based remote support with zero open inbound router ports and zero exposed administrative surfaces. By combining Tailscale Funnel's automated Let's Encrypt ACME TLS management, an encrypted WireGuard administrative mesh, a hardened MeshCentral deployment, and automated security auditing in CI, it replaces brittle port-forwarding patterns with defense-in-depth remote operations.

> **OPSEC Notice:** All hostnames, IP addresses, and user identifiers in this repository are strictly sanitized placeholders (`node.example-tailnet.ts.net`, `10.0.0.X`, `100.x.y.z`, `admin_user`). No live keys, certificates, or environment secrets are stored here.

---

## Architecture Overview

The design enforces two isolated trust paths—separating public-facing, on-demand remote support ingress from private, identity-gated host administration:

```mermaid
flowchart LR
    subgraph RemoteSupport["Remote Support Path (On-Demand Public Ingress)"]
        ExtClient["External Client"]
        FunnelEdge["Tailscale Funnel Edge (Auto Let's Encrypt TLS)"]
        WGTunnel["Encrypted WireGuard Tunnel"]
        LocalHost["Local Host (Zero Open Router Ports)"]
        MeshCentral["MeshCentral Container (10.0.0.X:4430, 2FA + NewAccounts Disabled)"]
        ExtClient -->|"HTTPS :443 (node.example-tailnet.ts.net)"| FunnelEdge
        FunnelEdge -->|"TLS Terminated at Edge"| WGTunnel
        WGTunnel -->|"Outbound-Only NAT Traversal"| LocalHost
        LocalHost -->|"Local Proxy Hop"| MeshCentral
    end

    subgraph AdminPath["Admin Path (Private Mesh Only)"]
        AdminWS["Admin Workstation"]
        WGMesh["Tailscale WireGuard Mesh (100.x.y.z)"]
        SSH["Key-Only SSH (No Public Exposure)"]
        AdminWS -->|"ACL-Verified Peer"| WGMesh
        WGMesh -->|"End-to-End Encrypted"| SSH
    end
```

---

## Security Controls & Design Decisions

| Security Control | Implementation / Reference | Threat Mitigated |
|---|---|---|
| **Zero Port Forwarding** | Edge router stays default-deny inbound; MeshCentral binds strictly to loopback/LAN (`127.0.0.1` or `10.0.0.X:4430`) via [`templates/meshcentral/docker-compose.example.yml`](templates/meshcentral/docker-compose.example.yml) with an on-demand kill switch in [`templates/tailscale/funnel-setup.sh`](templates/tailscale/funnel-setup.sh). | Internet-wide port scanning (Shodan/Censys), origin IP discovery, direct SYN/DDoS floods, and opportunistic exploitation of exposed services. |
| **Automated ACME TLS** | Tailscale Funnel provisions and renews **Let's Encrypt** certificates automatically for `node.example-tailnet.ts.net` without exposing port `80` for HTTP-01 challenges. | Man-in-the-middle (MitM) interception, self-signed certificate warning fatigue, and outages from expired manually-managed certificates. |
| **Identity/2FA & Account Lockdown** | [`templates/meshcentral/config.example.json`](templates/meshcentral/config.example.json) enforces `WANonly: true`, `newAccounts: false`, `force2factor: true`, strict `certUrl` binding, login throttling, and `SameSite=Strict` sessions. | Unauthorized self-registration, credential stuffing, phishing/password reuse attacks, session hijacking, and LAN multicast leakage. |
| **Key-Only SSH over WireGuard** | Administrative SSH (`admin_user`) is bound to the private Tailnet interface (`100.x.y.z`), gated by Tailscale ACLs, with password authentication disabled. | Public SSH brute-force attacks, SSH banner fingerprinting, lateral movement from untrusted networks, and eavesdropping on admin sessions. |
| **TLS Posture Auditing** | [`scripts/tls_audit.py`](scripts/tls_audit.py) checks certificate validity windows, expiration thresholds, negotiated TLS protocol versions, and cipher suite strength (with offline `--demo` and `--json` modes). | Silent certificate expiry, protocol downgrade regressions (TLS 1.0/1.1/SSLv3), and weak/legacy cipher negotiation (RC4, 3DES, NULL, EXPORT). |
| **CI/CD Gating** | [`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs `pytest`, **Bandit**, **ShellCheck**, and **Trivy** (`aquasecurity/trivy-action@v0.36.0`) on every push and pull request to `main`. | Regressions in security tooling logic, Python SAST defects, unsafe shell scripting patterns, committed secrets, and container/config misconfigurations. |

---

## Quick Start

### 1. Run the TLS Audit CLI (Offline Demo Mode)

No network access or live infrastructure is required—test against sanitized mock certificate data (`node.example-tailnet.ts.net`):

```bash
python3 scripts/tls_audit.py --demo
```

For machine-readable JSON output:

```bash
python3 scripts/tls_audit.py --demo --json
```

To audit a live HTTPS endpoint (exit codes: `0` PASS, `1` WARN, `2` FAIL):

```bash
python3 scripts/tls_audit.py node.example-tailnet.ts.net --warn-days 30
```

### 2. Install Dependencies & Run Unit Tests

```bash
pip install -r requirements.txt
pytest -v tests/
```

Optional local parity with CI static checks:

```bash
bandit -r scripts/
shellcheck templates/tailscale/funnel-setup.sh
```

---

## Architecture Documentation

- **[STRIDE Threat Model](architecture/threat-model.md):** Side-by-side STRIDE risk comparison of legacy router port-forwarding versus Tailscale Funnel Zero-Trust ingress, plus MeshCentral session and runtime hardening controls.
- **[Zero-Trust & Automated TLS Design](architecture/zero-trust-tls-design.md):** Detailed design covering zero-open-port topology, WireGuard mesh SSH, automated Let's Encrypt ACME lifecycle, MeshCentral hardening, and kill-switch operations.

## Repository Structure

```text
.
├── .github/workflows/ci.yml                     # pytest, Bandit, ShellCheck & Trivy CI pipeline
├── architecture/
│   ├── threat-model.md                          # STRIDE threat model & hardening matrix
│   └── zero-trust-tls-design.md                 # Zero-Trust, WireGuard & ACME TLS design
├── scripts/
│   └── tls_audit.py                             # TLS cert, protocol & cipher auditor CLI
├── templates/
│   ├── meshcentral/
│   │   ├── config.example.json                  # Hardened MeshCentral configuration template
│   │   └── docker-compose.example.yml           # Least-privilege MeshCentral + MongoDB Compose
│   └── tailscale/
│       └── funnel-setup.sh                      # Funnel enable, verify & kill-switch script
├── tests/
│   └── test_tls_audit.py                        # pytest unit tests for scripts/tls_audit.py
├── .gitignore
└── requirements.txt
```
