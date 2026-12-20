#!/usr/bin/env bash
# Bounded lab lifecycle for the #173-#176 host proofs.
#
# Idempotent setup/teardown of the exact disposable Docker resources the host
# proofs use, so a run cannot leak containers or networks (review R4). Exact
# names are fixed here; nothing else on the host is touched.
#
#   ./lab-lifecycle.sh setup      # create networks + 5 containers (no-op if up)
#   ./lab-lifecycle.sh teardown   # remove the 5 containers + 2 networks
#
# Env overrides:
#   LAB_DIR      scratch dir holding the toxiproxy binary   (default D:\AgentTemp\173-176-lab)
#   HARNESS_DIR  this scripts/host-proof dir, bind-mounted   (default: script's own dir)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_DIR="${LAB_DIR:-/d/AgentTemp/173-176-lab}"
HARNESS_DIR="${HARNESS_DIR:-$SCRIPT_DIR}"

CONTAINERS="toxi-lab-173 toxiproxy-lab-173 netem-router-173 netem-client-173 netem-server-173"
NETWORKS="netem-a-173 netem-b-173"

up() { docker ps --format '{{.Names}}' | grep -qx "$1"; }

setup() {
  mkdir -p "$LAB_DIR"
  # Fixed subnets so the router/client/server static IPs are valid.
  docker network inspect netem-a-173 >/dev/null 2>&1 || \
    docker network create --subnet 10.10.10.0/24 netem-a-173 >/dev/null
  docker network inspect netem-b-173 >/dev/null 2>&1 || \
    docker network create --subnet 10.10.20.0/24 netem-b-173 >/dev/null
  # Toxiproxy upstream server (plain listener on 8474).
  if ! up toxiproxy-lab-173; then
    docker run -d --name toxiproxy-lab-173 -v "$LAB_DIR:/lab" -p 8474:8474 alpine:3.20 \
      sh -c 'chmod +x /lab/toxiproxy-server-linux-amd64 && exec /lab/toxiproxy-server-linux-amd64 -host 0.0.0.0 -port 8474' >/dev/null
  fi
  # Toxiproxy gateway (control plane on 9090, published 18474).
  if ! up toxi-lab-173; then
    docker run -d --name toxi-lab-173 -v "$LAB_DIR:/lab" -v "$HARNESS_DIR:/harness" -p 18474:9090 python:3.12-alpine \
      sh -c 'chmod +x /lab/toxiproxy-server-linux-amd64 && /lab/toxiproxy-server-linux-amd64 -host 127.0.0.1 -port 8474 & sleep 1 && exec python /harness/toxiproxy_gateway.py' >/dev/null
  fi
  # netem router (control plane on 9091, published 19091; two NICs). NET_ADMIN
  # is required for tc qdisc + sysctl; the second NIC carries the service-side
  # address 10.10.20.2 the client/server routes point at.
  if ! up netem-router-173; then
    docker run -d --name netem-router-173 -v "$HARNESS_DIR:/harness" --cap-add NET_ADMIN \
      -p 19091:9091 --network netem-a-173 --ip 10.10.10.2 --network-alias router \
      python:3.12-alpine \
      sh -c 'apk add --no-cache iproute2 >/dev/null 2>&1; sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1; exec python /harness/netem_router_control.py' >/dev/null
    docker network connect --ip 10.10.20.2 netem-b-173 netem-router-173 >/dev/null 2>&1 || true
  fi
  # Synthetic client + server (NET_ADMIN for the static route).
  if ! up netem-client-173; then
    docker run -d --name netem-client-173 -v "$HARNESS_DIR:/harness" --cap-add NET_ADMIN --network netem-a-173 --ip 10.10.10.3 \
      python:3.12-alpine \
      sh -c 'apk add --no-cache iproute2 >/dev/null 2>&1; ip route add 10.10.20.0/24 via 10.10.10.2; exec sleep infinity' >/dev/null
  fi
  if ! up netem-server-173; then
    docker run -d --name netem-server-173 -v "$HARNESS_DIR:/harness" --cap-add NET_ADMIN --network netem-b-173 --ip 10.10.20.3 \
      python:3.12-alpine \
      sh -c 'apk add --no-cache iproute2 >/dev/null 2>&1; ip route add 10.10.10.0/24 via 10.10.20.2; exec python /harness/netem_traffic.py server --port 7000' >/dev/null
  fi
  echo "lab setup complete: $CONTAINERS"
}

teardown() {
  for c in $CONTAINERS; do docker rm -f "$c" >/dev/null 2>&1 || true; done
  for net in $NETWORKS; do docker network rm "$net" >/dev/null 2>&1 || true; done
  echo "lab teardown complete"
}

case "${1:-}" in
  setup) setup ;;
  teardown) teardown ;;
  *) echo "usage: $0 {setup|teardown}" >&2; exit 2 ;;
esac