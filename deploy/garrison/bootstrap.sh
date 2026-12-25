#!/bin/sh
# Start SPIRE and enroll every workload behind the gateway. Run inside the lab VM
# from the repo root (`make identity-up` and `make garrison-up` do). State goes to $GARRISON_STATE, outside
# the repo, and disappears with the VM.
#
# Each workload gets its own SPIRE agent, which attests to the server once with a
# single-use join token. The workload (gateway or sidecar, uid 65532) is then
# identified by uid within its own pod's PID namespace.
#
# Safe to run again on a running stack (switching setups, HOSTILE=1): it
# creates only the registration entries the server lacks, and writes each
# agent a fresh join token. A running agent has already attested and never
# reads its file again; one that restarts (its data is in memory) needs the
# fresh token, since a used one can't be used twice. Each run adds those
# tokens to the SPIRE server; unused ones expire after 15 minutes, but the
# server's lists grow with each re-run until the stack is recreated.
set -eu

STATE=${GARRISON_STATE:-$HOME/.garrison-state}
TD=garrison.lab
WORKLOADS="gateway evals planner researcher executor assistant approver"
compose() { docker compose -f compose.identity.yaml "$@"; }
spire() { compose exec -T spire-server /opt/spire/bin/spire-server "$@"; }

mkdir -p "$STATE" && chmod 700 "$STATE"
compose up -d --wait spire-server

i=0
until spire healthcheck >/dev/null 2>&1; do
  i=$((i + 1)); [ "$i" -lt 30 ] || { echo "SPIRE server did not become healthy" >&2; exit 1; }
  sleep 1
done

# Files are written whole and then renamed, so an agent starting meanwhile
# never reads half of one. Each workload's SPIRE agent mounts only its own
# folder: its config (with its join token) and the trust bundle, never
# another workload's token.
spire bundle show -format pem > "$STATE/bundle.pem.new"
mv "$STATE/bundle.pem.new" "$STATE/bundle.pem"

for w in $WORKLOADS; do
  node="spiffe://$TD/node/$w"
  case $w in
    gateway) id="spiffe://$TD/gateway" ;;
    approver) id="spiffe://$TD/approver/lab" ;;  # the lab's scripted approver (ADR-0008)
    *) id="spiffe://$TD/agent/$w" ;;
  esac

  token=$(spire token generate -spiffeID "$node" -ttl 900 | awk '/^Token:/ {print $2}')
  [ -n "$token" ] || { echo "no join token for $w" >&2; exit 1; }
  # One entry per workload: create it unless the server already has it.
  if spire entry show -parentID "$node" -spiffeID "$id" -selector unix:uid:65532 | grep -q '^Entry ID'; then
    state="already enrolled"
  else
    spire entry create -parentID "$node" -spiffeID "$id" -selector unix:uid:65532 >/dev/null
    state="enrolled"
  fi

  mkdir -p "$STATE/$w" && chmod 755 "$STATE/$w"
  cp "$STATE/bundle.pem" "$STATE/$w/bundle.pem.new"
  chmod 644 "$STATE/$w/bundle.pem.new"
  mv "$STATE/$w/bundle.pem.new" "$STATE/$w/bundle.pem"
  rm -f "$STATE/$w.conf" # the old layout, one folder for all
  cat > "$STATE/$w/$w.conf.new" <<EOF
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
  chmod 644 "$STATE/$w/$w.conf.new"
  mv "$STATE/$w/$w.conf.new" "$STATE/$w/$w.conf"
  echo "$state $w as $id"
done
