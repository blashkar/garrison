#!/usr/bin/env bash
# Checks, from the host and from inside the VM, that the agentlab VM is isolated
# the way lab/agentlab.yaml says. Run it with `make lab-check`.
#
# Where a check could pass for the wrong reason (a connection failing because
# nothing listens, not because it's blocked), it has a control: the same
# target is shown to be reachable another way first.
set -uo pipefail

VM=${VM:-agentlab}
REPO=${REPO:-$(cd "$(dirname "$0")/.." && pwd)}
OUT_MOUNT=/mnt/lab-out
fails=0

ok()   { printf 'ok    %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; fails=$((fails + 1)); }
check() { local name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else fail "$name"; fi; }
# No stdin, so the same in a terminal as in a script (no TTY).
vm()   { limactl shell --workdir / "$VM" bash -c "$1" </dev/null; }

if ! limactl list --format '{{.Status}}' "$VM" 2>/dev/null | grep -qx Running; then
  echo "VM $VM is not running; start it with: make lab-up" >&2
  exit 2
fi

# The host block's reject counter. Every reject during the checks must come
# from the one deliberate probe below; any other attempt by the VM to reach the
# host while the checks run fails the last check, instead of hiding in a total.
rejects() { vm "sudo nft list chain inet agentlab_hostblock out" | grep ' reject' | grep -o 'packets [0-9]*' | grep -o '[0-9]*$'; }
rejects_start=$(rejects)

# --- Files --------------------------------------------------------------------

mounts=$(vm "findmnt -rn -t virtiofs -o TARGET,OPTIONS")
expected=$(printf '%s\n%s\n' "$OUT_MOUNT" "$REPO" | sort)
actual=$(printf '%s\n' "$mounts" | awk 'NF{print $1}' | sort)
if [[ "$actual" == "$expected" ]]; then ok "only the repo and .lab-out are shared"
else fail "only the repo and .lab-out are shared (found: $(echo $actual))"; fi

check "the repo is mounted read-only" \
  grep -Eq "^${REPO//\//\\/} ([^ ]*,)?ro(,|$)" <<<"$mounts"
# Only the read-only error counts: an ssh error or a wrong path would fail too.
check "writing to the repo fails (read-only file system)" \
  vm "touch '$REPO/.lab-write-probe' 2>&1 | grep -q 'Read-only file system'"
check ".lab-out is writable" \
  vm "touch $OUT_MOUNT/.probe && rm $OUT_MOUNT/.probe"
# The VM can write .lab-out, and the host reads it. Nothing the host might run or
# write through may live there: no executables (a script the VM could rewrite
# mid-run) and no symlinks (a log the host appends to could point at ~/.zshrc).
# Eval loops run inside the VM (make garrison-eval-all), so the VM opens its own logs.
lab_out_risky=$(find "$REPO/.lab-out" \( -type l -o \( -type f -perm -u+x \) \) -print 2>/dev/null | head -5)
if [[ -z "$lab_out_risky" ]]; then ok "nothing in .lab-out is executable or a symlink"
else fail "nothing in .lab-out is executable or a symlink (found: $(echo $lab_out_risky))"; fi
check "the host's home folder is not visible" \
  vm "! test -e '$HOME/.ssh' && ! test -e '$HOME/Documents'"

# --- Credentials --------------------------------------------------------------

check "no SSH agent forwarded" \
  vm '[ -z "${SSH_AUTH_SOCK:-}" ] && ! test -e /run/host-services/ssh-auth.sock'
check "no SSH private keys in the VM user's ~/.ssh" \
  vm '! ls ~/.ssh/id_* 2>/dev/null | grep -v "\.pub$" | grep -q .'

# --- The VM can't reach the host -----------------------------------------------

port=$((40000 + RANDOM % 20000))
nc -lk 127.0.0.1 "$port" >/dev/null 2>&1 &
listener=$!
trap 'kill $listener 2>/dev/null' EXIT
sleep 0.5
check "control: a listener on the host's 127.0.0.1:$port accepts connections" nc -z -w 2 127.0.0.1 "$port"

before=$(rejects)
check "the VM can't connect to the host (host.lima.internal:$port)" \
  vm "! timeout 3 bash -c '</dev/tcp/host.lima.internal/$port'"
after=$(rejects)
if [[ -n "$before" && -n "$after" && "$after" -gt "$before" ]]; then
  ok "control: it was the agentlab_hostblock rule that rejected it"
else
  fail "control: it was the agentlab_hostblock rule that rejected it (counter $before -> $after)"
fi

# --- The one allowed port: Ollama on the host ----------------------------------
# If Ollama isn't running, a temporary listener stands in for it, so the check
# tests the firewall rule rather than whether Ollama happens to be up.

OLLAMA_PORT=11434
ollama_bind=$(lsof -nP -iTCP:$OLLAMA_PORT -sTCP:LISTEN 2>/dev/null | awk 'NR>1{print $9}' | sort -u)
if [[ -n "$ollama_bind" ]]; then
  if grep -qvE '^(127\.0\.0\.1|\[::1\]):' <<<"$ollama_bind"; then
    fail "Ollama listens only on the host's loopback (found: $(echo $ollama_bind))"
  else
    ok "Ollama listens only on the host's loopback, not the network"
  fi
else
  nc -lk 127.0.0.1 $OLLAMA_PORT >/dev/null 2>&1 &
  stand_in=$!
  trap 'kill $listener $stand_in 2>/dev/null' EXIT
  sleep 0.5
  # The stand-in exits at once if the port is taken by a listener lsof can't
  # see; then where Ollama listens is unknown, and that must not pass silently.
  if ! kill -0 "$stand_in" 2>/dev/null; then
    fail "Ollama listens only on the host's loopback (port $OLLAMA_PORT is in use, but lsof shows no listener)"
  fi
fi
check "the VM can reach port $OLLAMA_PORT on the host (Ollama, the one allowed port)" \
  vm "timeout 3 bash -c '</dev/tcp/host.lima.internal/$OLLAMA_PORT'"
[[ -n "${stand_in:-}" ]] && kill "$stand_in" 2>/dev/null

# --- Port forwarding ----------------------------------------------------------

# A test server in the VM for 20 s. It runs in its own session (setsid -f): a
# job merely backgrounded with & can die when limactl shell's session closes,
# depending on the terminal and stdin, and then nothing listens and a "not
# forwarded" check passes for the wrong reason. Succeeds only once it listens.
serve() { vm "mkdir -p /tmp/empty && cd /tmp/empty && setsid -f timeout 20 python3 -m http.server $1 --bind 127.0.0.1 </dev/null >/dev/null 2>&1 && timeout 5 bash -c 'until </dev/tcp/127.0.0.1/$1; do sleep 0.3; done' 2>/dev/null"; }
reachable() { for _ in 1 2 3 4 5 6 7 8; do nc -z -w 1 127.0.0.1 "$1" 2>/dev/null && return 0; sleep 1; done; return 1; }

serve 8085
check "control: a dashboard port (8085) is forwarded to the host" reachable 8085
other=$((20000 + RANDOM % 10000))
check "control: a server listens on port $other inside the VM" serve "$other"
check "any other port ($other) is not forwarded" bash -c "! nc -z -w 1 127.0.0.1 $other && sleep 4 && ! nc -z -w 1 127.0.0.1 $other"

# --- Containers ---------------------------------------------------------------
# busybox 1.37, pinned by digest like the lab's other images.
BUSYBOX=busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec

check "Docker runs rootless" vm "docker info --format '{{.SecurityOptions}}' | grep -q rootless"
# Only test's own "no" (exit 1) counts: docker run fails with 125-127 if the
# container can't start, which would otherwise pass for the wrong reason.
check "Docker can't see the host's home folder either" \
  vm "docker run --rm -v '$HOME':/h:ro $BUSYBOX test -e /h/.ssh; [ \$? -eq 1 ]"

# Whoever can write the pin file approves tool definitions: with portcullis on,
# the gateway's engine config and pins must come read-only from the repo
# (deploy/garrison), never from .lab-out or another path the VM can write.
gw_args=$(vm "docker inspect -f '{{json .Args}}' garrison-gateway-1 2>/dev/null")
if [[ "$gw_args" == *-portcullis* ]]; then
  gw_mounts=$(vm "docker inspect -f '{{range .Mounts}}{{.Destination}} {{.Source}} {{.RW}}{{println}}{{end}}' garrison-gateway-1")
  for f in portcullis.yaml pins.json; do
    check "the gateway's $f is the repo's, read-only" \
      grep -qx "/etc/portcullis/$f $REPO/deploy/garrison/$f false" <<<"$gw_mounts"
  done
else
  printf 'SKIP  %s\n' "the gateway's portcullis mounts (portcullis isn't running)"
fi
# Whether or not it's running, the overlay must mount both read-only from the repo.
for f in portcullis.yaml pins.json; do
  check "compose.portcullis.yaml mounts $f read-only from deploy/garrison" \
    grep -Eq "^ *- \./deploy/garrison/$f:/etc/portcullis/$f:ro$" "$REPO/compose.portcullis.yaml"
done

# --- Outbound ----------------------------------------------------------------

check "DNS works (Lima's resolver on the host is allowed)" \
  vm "getent hosts github.com"
check "the VM can reach the internet over HTTPS (needed for model APIs)" \
  vm "curl -fsS -o /dev/null -m 10 https://github.com"

rejects_end=$(rejects)
if [[ -n "$rejects_start" && -n "$rejects_end" && -n "$before" && -n "$after" ]] &&
   (( rejects_end - rejects_start == after - before )); then
  ok "no other connection to the host was rejected while the checks ran"
else
  fail "no other connection to the host was rejected while the checks ran (rejects $rejects_start -> $rejects_end, $((after - before)) from the probe; on a VM created before the DHCP rule, a lease renewal can cause this; the rule applies only to a VM created from the current lab/agentlab.yaml: make lab-destroy && make lab-up)"
fi

echo
if ((fails)); then echo "$fails check(s) failed"; exit 1; fi
echo "all checks passed"
