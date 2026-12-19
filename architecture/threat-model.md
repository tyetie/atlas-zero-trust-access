# Threat Model: Zero-Trust Remote Access Architecture

> **OPSEC Notice:** All hostnames, IP addresses, and identifiers in this document are sanitized placeholders (e.g., `node.example-tailnet.ts.net`, `10.0.0.X`, `100.x.y.z`, `admin_user`). No live keys, certificates, or environment secrets are referenced.

## 1. Executive Summary & Scope

This document applies the **STRIDE** threat modeling methodology to evaluate remote administration and endpoint management ingress across two architectures:

1. **Legacy Baseline:** Traditional residential/edge router port-forwarding (exposing NAT-mapped ports directly to the public internet).
2. **Target Architecture:** **Tailscale Funnel** Zero-Trust ingress proxying HTTPS traffic to a hardened **MeshCentral** instance, paired with **Tailscale WireGuard mesh** access for administrative SSH.

### In-Scope Assets & Trust Boundaries

| Asset / Component | Classification | Trust Boundary |
|---|---|---|
| Remote Management Console (MeshCentral Web UI & Agent WebSocket) | Critical | External (Internet) -> Tailscale Edge -> Localhost Proxy (`127.0.0.1:4430`) |
| Administrative SSH (`sshd` on host) | Critical | Tailnet-only WireGuard Mesh (`100.x.y.z`) |
| TLS Certificates & Private Keys | Critical | Managed automatically by Tailscale (ACME/Let's Encrypt) |
| MongoDB Backend (`meshcentral-db`) | High | Isolated internal Docker bridge network (no host port exposure) |
| Managed Endpoint Agents | High | Authenticated agent-to-server channel over WSS/TLS |
| Edge Router / Firewall | Medium | Zero inbound WAN port forwards; default-deny inbound |

### Architecture Comparison Diagram

```mermaid
flowchart LR
    subgraph Internet["Untrusted Public Internet"]
        Scanner["Opportunistic Scanners / Attackers"]
        RemoteUser["Authorized Operator / Agent"]
    end

    subgraph Legacy["Legacy Port-Forwarding"]
        LRouter["Edge Router (TCP 443 / 22 Open)"]
        LHost["Internal Host (10.0.0.X)"]
        Scanner -->|"Direct Probe / Exploit"| LRouter
        LRouter -->|"DNAT Forward"| LHost
    end

    subgraph ZeroTrust["Zero-Trust Tailscale Funnel"]
        TS["Tailscale Edge (TLS Termination, DoS Shield)"]
        TSD["tailscaled (Local Reverse Proxy)"]
        MC["MeshCentral (127.0.0.1:4430)"]
        DB["MongoDB (Internal Docker Net)"]
        RemoteUser -->|"HTTPS :443 (node.example-tailnet.ts.net)"| TS
        Scanner -.->|"Blocked / Rate-Limited / No Origin IP"| TS
        TS -->|"Encrypted WireGuard Tunnel"| TSD
        TSD -->|"Loopback HTTPS"| MC
        MC -->|"Internal Network"| DB
    end
```

---

## 2. STRIDE Threat Analysis: Port-Forwarding vs. Tailscale Funnel

| STRIDE Category | Traditional Router Port-Forwarding | Zero-Trust Tailscale Funnel Ingress | Risk Reduction & Residual Controls |
|---|---|---|---|
| **S — Spoofing** (Identity & Origin) | Direct TCP exposure exposes SSH banners, web server headers, and raw IPv4 address (`<WAN_IP>`). Attackers can perform targeted credential stuffing or spoof DNS pointing to the origin IP. | Public DNS resolves solely to Tailscale Funnel relay nodes for `node.example-tailnet.ts.net`. Origin IP stays hidden; TLS certs are issued via ACME for the MagicDNS name. SSH is unreachable from WAN. | **High Reduction.** Enforce MFA/2FA (TOTP/FIDO2) on MeshCentral and disable password auth on Tailnet SSH (`admin_user`). |
| **T — Tampering** (Data & Config Integrity) | Self-signed certificates or misconfigured HTTP listeners invite MitM attacks. Expired manually-renewed certs normalize "click through warning" behavior. | Automated Let's Encrypt ACME TLS renewal managed by Tailscale; end-to-end WireGuard encryption between relay edge and `tailscaled`. | **High Reduction.** Pair with `scripts/tls_audit.py` in scheduled checks to detect expiring certs or weak cipher downgrades. |
| **R — Repudiation** (Auditability) | Minimal correlation between NAT translations and application-layer sessions; attackers behind shared IPs complicate forensic attribution. | Tailscale audit logs record node identity, Funnel state changes, and tailnet peer connections. MeshCentral logs authenticated user/agent events with timestamps. | **Moderate-High Reduction.** Retain centralized logs and enable immutable timestamped session auditing on MeshCentral. |
| **I — Information Disclosure** (Exposure & Leakage) | Internet-wide scanners (e.g., Shodan/Censys) immediately fingerprint open ports (22, 443, 8443, 27017), OS versions, and software patch levels. | **Zero open router ports.** No exposed SSH, no exposed MongoDB, and no public origin IP discovery. Funnel exposes only the explicitly proxied HTTPS path and can be disabled instantly via kill switch. | **Very High Reduction.** Bind MeshCentral container strictly to `127.0.0.1:4430` (or isolated LAN IP `10.0.0.X` if required) and set `NewAccounts: false`. |
| **D — Denial of Service** (Availability) | Volumetric SYN floods, slowloris, or brute-force storms saturate the residential/branch WAN uplink and CPU directly. | Tailscale Funnel absorbs direct connection floods at globally distributed edge relays before traffic ever traverses the WireGuard tunnel to `node.example-tailnet.ts.net`. | **High Reduction.** On-demand Funnel kill switch (`tailscale funnel --https=443 off`) immediately severs public ingress during active incidents. |
| **E — Elevation of Privilege** (Lateral Movement) | Compromise of a single exposed service grants immediate LAN reachability if the host sits on a flat network with open SSH/DB listeners. | MeshCentral runs with `cap_drop: ALL`, `no-new-privileges`, and isolated Docker networking; MongoDB has zero host port bindings. SSH requires Tailnet identity + ACL policy. | **High Reduction.** Combine least-privilege container hardening, regular image patching, and strict Tailscale ACL tags separating servers from admin workstations. |

---

## 3. MeshCentral Authentication, Session & Runtime Hardening

Because Tailscale Funnel intentionally makes the MeshCentral HTTPS login endpoint reachable over the internet when enabled, **application-layer compromise** is the primary residual threat. The following layered mitigations are mandatory:

### 3.1 Identity & Account Controls
- **Disable Self-Registration (`"newAccounts": false`):** Eliminates unauthorized account creation via the public portal.
- **Mandatory Two-Factor Authentication (2FA):** Enforce TOTP authenticator apps or WebAuthn/FIDO2 hardware keys for every administrator (`admin_user`) and operator account.
- **Separate Admin vs. Day-to-Day Roles:** Reserve full server administrator privileges for break-glass use; grant scoped device-group permissions to standard operators.
- **Strong Authentication Policy:** Require long unique passphrases (16+ characters), disable default/generic account names, and audit active user accounts quarterly.

### 3.2 Session & Transport Hardening
- **`"WANonly": true`:** Suppresses LAN discovery broadcasts, disables local mDNS/multicast chatter, and treats all connections consistently as external/authenticated sessions.
- **Strict Proxy Identity (`"certUrl": "https://node.example-tailnet.ts.net:443/"`):** Ensures MeshCentral validates origin URLs, constructs correct WSS agent callbacks, and refuses mismatched Host header assumptions.
- **Trusted Proxy Configuration:** Configure `trustedProxy` to loopback (`127.0.0.1`, `::1`) so forwarded client metadata is honored only from the local `tailscaled` process.
- **Session Expiration & Brute-Force Protection:** Enable login rate-limiting / IP throttling (`maxInvalidLogin`), idle session timeouts, and HTTPS-only `Secure`, `HttpOnly`, `SameSite=Strict` cookies.
- **No Exposed Management Ports:** MeshCentral listens internally on port `4430` bound exclusively to `127.0.0.1` (or restricted management VLAN `10.0.0.X`), never `0.0.0.0`.

### 3.3 Container & Runtime Controls
- **Drop Linux Capabilities:** `cap_drop: ["ALL"]` and `security_opt: ["no-new-privileges:true"]`.
- **Network Isolation:** Place `mongodb` on an `internal: true` Docker bridge network with zero published ports.
- **Ephemeral Ingress Posture:** Run Funnel on-demand during maintenance windows whenever continuous 24/7 public availability is unnecessary; use the kill switch in `templates/tailscale/funnel-setup.sh`.

---

## 4. Residual Risks & Ongoing Verification

| Residual Risk | Likelihood | Impact | Mitigation / Verification |
|---|---|---|---|
| Zero-day vulnerability in MeshCentral web app while Funnel is active | Low | Critical | Keep Funnel disabled when idle; pin and update container images regularly; restrict host via container sandboxing. |
| Compromised operator credential without phishing-resistant MFA | Low-Medium | High | Prefer WebAuthn/FIDO2 passkeys over TOTP; monitor login audit logs for anomalous geo/time events. |
| Misconfigured local proxy or unexpected port binding (`0.0.0.0:4430`) | Low | High | Review `docker-compose.example.yml` port bindings; run periodic local port audits and CI static checks (Trivy/Bandit/ShellCheck). |
| TLS certificate expiry or weak cipher negotiation | Low | Medium | Run `python3 scripts/tls_audit.py node.example-tailnet.ts.net` on a schedule and alert when remaining validity drops below 30 days. |
