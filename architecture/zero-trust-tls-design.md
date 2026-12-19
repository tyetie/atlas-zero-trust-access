# Zero-Trust Remote Access & Automated TLS Design

> **OPSEC Notice:** All hostnames, IP addresses, and account names below are generic placeholders (`node.example-tailnet.ts.net`, `10.0.0.X`, `100.x.y.z`, `admin_user`).

## 1. Design Goals

This reference architecture delivers secure, browser-based remote endpoint management and administrative SSH **without opening a single inbound port on the edge router**:

1. **Zero Open Router Ports:** Edge firewall remains strictly default-deny inbound (no NAT/DNAT port forwarding for SSH, HTTPS, or database services).
2. **Identity-Aware Mesh Admin Plane:** Host administration (SSH) traverses only the encrypted **WireGuard** Tailscale mesh (`100.x.y.z`), gated by Tailscale ACLs and identity verification.
3. **Automated Public-Trusted TLS:** Public HTTPS ingress for MeshCentral uses **Tailscale Funnel**, which automatically provisions and renews **Let's Encrypt** ACME certificates for the MagicDNS domain (`node.example-tailnet.ts.net`).
4. **Application-Layer Hardening:** MeshCentral is configured with `WANonly: true`, `newAccounts: false`, strict `certUrl` binding, enforced 2FA, and least-privilege container isolation.
5. **On-Demand Exposure Control:** Operators can enable or immediately revoke public Funnel ingress with a single command.

---

## 2. Logical Architecture

```mermaid
flowchart TB
    subgraph External["Public Internet"]
        Operator["Remote Operator Browser"]
        Agent["Remote Managed Endpoint (MeshAgent)"]
    end

    subgraph ControlPlane["Tailscale Zero-Trust Control & Relay Plane"]
        ACME["Let's Encrypt ACME (Auto-Renewed TLS Cert)"]
        FunnelEdge["Tailscale Funnel Relay (HTTPS :443)"]
        ACL["Tailscale ACLs & SSO Identity Provider"]
    end

    subgraph PrivateMesh["Tailnet WireGuard Mesh (100.x.y.z)"]
        AdminLaptop["Authorized Admin Workstation (100.x.y.a)"]
    end

    subgraph Host["Protected Server Host (LAN 10.0.0.X / Router: 0 Open Ports)"]
        Tailscaled["tailscaled Daemon"]
        SSH["SSH Daemon (Tailnet Interface Only)"]
        subgraph Docker["Docker Host Engine"]
            MC["MeshCentral Container (127.0.0.1:4430)"]
            Mongo["MongoDB Container (Internal Network Only)"]
        end
    end

    Operator -->|"TLS 1.2/1.3 HTTPS :443"| FunnelEdge
    Agent -->|"WSS :443 (Agent Control Channel)"| FunnelEdge
    ACME -.->|"Automated Cert Issuance"| FunnelEdge
    FunnelEdge -->|"WireGuard Encrypted Tunnel"| Tailscaled
    Tailscaled -->|"Loopback Proxy -> :4430"| MC
    MC -->|"Internal Bridge (27017)"| Mongo

    AdminLaptop -->|"WireGuard Mesh SSH (:22)"| Tailscaled
    ACL -.->|"Authorizes Peer"| AdminLaptop
    Tailscaled -->|"Local SSH Access"| SSH
```

### Separation of Control Planes

| Access Path | Protocol / Port | Exposure Scope | Authentication |
|---|---|---|---|
| **Admin SSH** | SSH over WireGuard (`100.x.y.z:22`) | Private Tailnet only | Tailscale identity + ACL + SSH key (password auth disabled) |
| **MeshCentral Web UI & Agents** | HTTPS/WSS (`node.example-tailnet.ts.net:443`) | Public internet *only while Funnel is enabled* | MeshCentral username + passphrase + mandatory 2FA (TOTP/FIDO2) |
| **Local Reverse Proxy Hop** | HTTP/HTTPS (`127.0.0.1:4430`) | Host loopback only | Trusted loopback proxy (`trustedProxy`) |
| **Database Backend** | MongoDB (`27017`) | Internal Docker bridge (`meshnet-internal`) | Authenticated DB credentials; zero host port mappings |

---

## 3. Zero Open Ports & WireGuard Mesh Encryption

Traditional remote access requires configuring DNAT rules on an edge router (e.g., forwarding WAN TCP `443` or `22` to `10.0.0.X`). In this architecture:

- All connections initiated by `tailscaled` are **outbound** (UDP/41641 or HTTPS DERP fallback), traversing NAT cleanly without UPnP or manual port forwarding.
- Direct peer-to-peer admin SSH traffic between an operator's device and `100.x.y.z` is encrypted end-to-end with **WireGuard** (ChaCha20-Poly1305 AEAD, Curve25519 key exchange, ephemeral rotating session keys).
- The host's edge firewall (`ufw`/`nftables`) allows inbound SSH **only** on the `tailscale0` interface, dropping SSH attempts from `10.0.0.X` WAN-side routes or unexpected subnets.

---

## 4. Automated Let's Encrypt ACME TLS via Tailscale Funnel

Managing TLS certificates manually on self-hosted services often leads to expired certs, exposed HTTP-01 challenge ports, or overly broad wildcard DNS API tokens.

Tailscale Funnel eliminates these failure modes:

1. **MagicDNS Identity:** The node receives a deterministic FQDN: `node.example-tailnet.ts.net`.
2. **Automated ACME Provisioning:** Tailscale handles domain validation, **Let's Encrypt** certificate issuance, storage, and automatic renewal before expiration—without opening TCP port `80` on the router.
3. **Edge TLS Termination & Tunneling:** Public clients negotiate **TLS 1.2/1.3** with the Funnel relay presenting the valid Let's Encrypt certificate. Traffic is then wrapped in WireGuard to the local `tailscaled` daemon, which proxies it to `127.0.0.1:4430`.
4. **TLS Hygiene Auditing:** The included CLI utility (`scripts/tls_audit.py`) validates:
   - Certificate chain validity and hostname match
   - Remaining days until expiration (configurable warning threshold, default 30 days)
   - Negotiated TLS protocol version (flags deprecated TLS 1.0/1.1)
   - Negotiated cipher suite strength (flags weak/legacy algorithms such as RC4, 3DES, NULL, EXPORT, or CBC-only legacy suites)

---

## 5. MeshCentral Hardening Architecture

MeshCentral acts as the single externally proxied application and is configured defensively:

- **`"WANonly": true`:** Operates strictly in WAN mode. Disables local LAN discovery broadcasts and enforces consistent external security boundaries.
- **`"newAccounts": false`:** Prevents anonymous visitors on `node.example-tailnet.ts.net` from registering accounts. New accounts must be provisioned explicitly by `admin_user`.
- **`"certUrl": "https://node.example-tailnet.ts.net:443/"`:** Tells MeshCentral its authoritative external TLS endpoint so reverse-proxy certificate checks, cookies, and agent installer URLs match the Funnel domain.
- **2FA Enforcement:** Enable mandatory two-factor authentication (TOTP or FIDO2/WebAuthn) via account security policies before enabling Funnel for production use.
- **Port Binding & Least Privilege:** In `templates/meshcentral/docker-compose.example.yml`, port `4430` is bound strictly to `127.0.0.1:4430` (never `0.0.0.0`). Both containers drop unnecessary capabilities (`cap_drop: ALL`) and set `no-new-privileges:true`.

> [!NOTE]
> For detailed setup, verification, and emergency kill-switch procedures, refer to [`templates/tailscale/funnel-setup.sh`](../templates/tailscale/funnel-setup.sh).

---

## 6. Operational Lifecycle & Kill Switch

1. **Bootstrap:** Deploy MongoDB + MeshCentral using the sanitized templates in `templates/meshcentral/`.
2. **Pre-Exposure Hardening:** Create `admin_user`, disable `newAccounts`, verify `WANonly: true`, and enroll 2FA **while the service is still loopback/LAN-only**.
3. **Enable Ingress:** Run `templates/tailscale/funnel-setup.sh enable` (or the documented `tailscale funnel` command).
4. **Continuous Verification:** Execute `python3 scripts/tls_audit.py node.example-tailnet.ts.net` to confirm TLS 1.2/1.3, strong ciphers, and healthy certificate expiration.
5. **Kill Switch / Teardown:** Run `templates/tailscale/funnel-setup.sh disable` to instantly remove the public Funnel listener while preserving private Tailnet WireGuard access (`100.x.y.z`).
