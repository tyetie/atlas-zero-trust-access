#!/usr/bin/env bash
# ==============================================================================
# Tailscale Funnel Reference Script for MeshCentral (Zero-Trust Ingress)
# ==============================================================================
# OPSEC NOTICE:
#   Uses strictly placeholder values (node.example-tailnet.ts.net, 127.0.0.1,
#   100.x.y.z). Review and configure variables before running on a real host.
#
# PURPOSE:
#   - Enable Tailscale Funnel to proxy public HTTPS (:443) with automated
#     Let's Encrypt ACME TLS to a local MeshCentral instance (127.0.0.1:4430).
#   - Verify Funnel status and local backend reachability.
#   - Provide an instant on-demand kill switch to disable public ingress while
#     preserving private WireGuard Tailnet SSH access (100.x.y.z).
#
# USAGE:
#   ./funnel-setup.sh enable   # Enable background Funnel HTTPS -> local backend
#   ./funnel-setup.sh status   # Display current Funnel & Serve status
#   ./funnel-setup.sh disable  # On-demand kill switch (revoke public ingress)
#   ./funnel-setup.sh help     # Show usage information
#
# PREREQUISITES:
#   1. Tailscale installed, authenticated, and MagicDNS + HTTPS Certs enabled
#      in the Tailscale admin console.
#   2. Tailscale ACL policy grants `funnel` nodeAttrs to this host.
#   3. MeshCentral running locally with WANonly=true, newAccounts=false,
#      certUrl=https://node.example-tailnet.ts.net:443/, and 2FA enforced.
# ==============================================================================

set -euo pipefail

# Configurable defaults (override via environment variables if needed).
readonly FUNNEL_HTTPS_PORT="${FUNNEL_HTTPS_PORT:-443}"
readonly LOCAL_TARGET_HOST="${LOCAL_TARGET_HOST:-127.0.0.1}"
readonly LOCAL_TARGET_PORT="${LOCAL_TARGET_PORT:-4430}"
readonly LOCAL_TARGET_URL="http://${LOCAL_TARGET_HOST}:${LOCAL_TARGET_PORT}"
readonly EXPECTED_FQDN="${EXPECTED_FQDN:-node.example-tailnet.ts.net}"

log() {
  printf '[%s] %s\n' "$(date -u +'%Y-%m-%dT%H:%M:%SZ')" "$*"
}

die() {
  printf '[ERROR] %s\n' "$*" >&2
  exit 1
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "Required command not found: $1"
}

check_backend() {
  log "Checking local MeshCentral listener at ${LOCAL_TARGET_HOST}:${LOCAL_TARGET_PORT}..."
  if command -v curl >/dev/null 2>&1; then
    if ! curl -fsS --max-time 3 -o /dev/null "${LOCAL_TARGET_URL}"; then
      die "Local backend at ${LOCAL_TARGET_URL} is unreachable. Start MeshCentral before enabling Funnel."
    fi
    log "Local backend responded successfully."
  else
    log "curl not installed; skipping HTTP probe (verify local service manually)."
  fi
}

enable_funnel() {
  require_cmd tailscale
  check_backend

  log "Enabling Tailscale Funnel on HTTPS port ${FUNNEL_HTTPS_PORT} -> ${LOCAL_TARGET_URL} ..."
  log "Expected MagicDNS FQDN: ${EXPECTED_FQDN} (automated Let's Encrypt ACME TLS)"
  # Runs persistently in the background via tailscaled.
  # Swap '--bg' out if you want a foreground ephemeral session during maintenance.
  tailscale funnel --bg --https="${FUNNEL_HTTPS_PORT}" "${LOCAL_TARGET_URL}"

  log "Funnel enabled. Verifying active configuration..."
  show_status
}

show_status() {
  require_cmd tailscale
  log "Tailscale Funnel status:"
  tailscale funnel status

  log "Tailscale Serve status:"
  tailscale serve status || true
}

disable_funnel() {
  require_cmd tailscale
  log "KILL SWITCH: Disabling Tailscale Funnel on HTTPS port ${FUNNEL_HTTPS_PORT}..."
  tailscale funnel --https="${FUNNEL_HTTPS_PORT}" off

  log "Public Funnel ingress revoked. Private Tailnet WireGuard access (100.x.y.z) remains intact."
  tailscale funnel status
}

usage() {
  cat <<EOF
Usage: $(basename "$0") <enable|status|disable|help>

Commands:
  enable   Verify local backend and expose HTTPS :${FUNNEL_HTTPS_PORT} via Tailscale Funnel
  status   Show current Tailscale Funnel and Serve configuration
  disable  Kill switch: immediately turn off public Funnel HTTPS ingress
  help     Display this help text

Environment overrides:
  FUNNEL_HTTPS_PORT   Public Funnel HTTPS port (default: 443)
  LOCAL_TARGET_HOST   Loopback/LAN MeshCentral host (default: 127.0.0.1)
  LOCAL_TARGET_PORT   Local MeshCentral port (default: 4430)
  EXPECTED_FQDN       Expected MagicDNS hostname (default: node.example-tailnet.ts.net)
EOF
}

main() {
  local action="${1:-help}"

  case "${action}" in
    enable)
      enable_funnel
      ;;
    status)
      show_status
      ;;
    disable|off|kill)
      disable_funnel
      ;;
    help|-h|--help)
      usage
      ;;
    *)
      usage >&2
      die "Unknown command: ${action}"
      ;;
  esac
}

main "$@"
