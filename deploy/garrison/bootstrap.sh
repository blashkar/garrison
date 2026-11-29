#!/bin/sh
# Start SPIRE and enroll every workload behind the gateway. Run inside the lab VM
# from the repo root (`make identity-up` and `make garrison-up` do). State goes to $GARRISON_STATE, outside
# the repo, and disappears with the VM.
#
# Each workload gets its own SPIRE agent, which attests to the server once with a
# single-use join token. The workload (gateway or sidecar, uid 65532) is then
# identified by uid within its own pod's PID namespace.
set -eu

STATE=${GARRISON_STATE:-$HOME/.garrison-state}
TD=garrison.lab
WORKLOADS="gateway evals planner researcher executor assistant"
compose() { docker compose -f compose.identity.yaml "$@"; }
spire() { compose exec -T spire-server /opt/spire/bin/spire-server "$@"; }

rm -rf "$STATE" && mkdir -p "$STATE" && chmod 700 "$STATE"
compose up -d --wait spire-server

i=0
until spire healthcheck >/dev/null 2>&1; do
  i=$((i + 1)); [ "$i" -lt 30 ] || { echo "SPIRE server did not become healthy" >&2; exit 1; }
  sleep 1
done

spire bundle show -format pem > "$STATE/bundle.pem"

for w in $WORKLOADS; do
  node="spiffe://$TD/node/$w"
  if [ "$w" = gateway ]; then id="spiffe://$TD/gateway"; else id="spiffe://$TD/agent/$w"; fi

  token=$(spire token generate -spiffeID "$node" -ttl 900 | awk '/^Token:/ {print $2}')
  [ -n "$token" ] || { echo "no join token for $w" >&2; exit 1; }
  spire entry create -parentID "$node" -spiffeID "$id" -selector unix:uid:65532 >/dev/null

  cat > "$STATE/$w.conf" <<EOF
agent {
    data_dir = "/run/spire/data"
    log_level = "WARN"
    server_address = "spire-server"
    server_port = "8081"
    socket_path = "/run/spire/sockets/agent.sock"
    trust_bundle_path = "/bootstrap/bundle.pem"
    trust_domain = "$TD"
    join_token = "$token"
}
plugins {
    NodeAttestor "join_token" { plugin_data {} }
    KeyManager "memory" { plugin_data {} }
    WorkloadAttestor "unix" { plugin_data {} }
}
EOF
  chmod 644 "$STATE/$w.conf"
  echo "enrolled $w as $id"
done
