#!/bin/sh
# Whether the lab's containers stayed healthy through a run. Run inside the
# lab VM (`make lab-health-baseline` and `make lab-health`).
#
#   health.sh baseline   record every container's state, at a run's start
#   health.sh check      compare with the baseline; exit 1 on any of:
#     - a container the kernel killed for memory (Docker's OOMKilled);
#     - a process in a container killed for memory (its cgroup's oom_kill
#       count rose: a child, such as a tool or a model call, counts too);
#     - a container that restarted (its RestartCount rose);
#     - a service that was running at the baseline and isn't now (matched
#       by container name, so a gateway recreated by switching setups, which
#       keeps its name, counts as running);
#     - a running container whose memory events can't be read, so a kill
#       there can't be ruled out.
#
# Everything is compared per container: one started after the baseline is
# compared with none, and a container killed before the baseline that is
# still listed doesn't count again. Eval containers are removed when they exit, so
# they aren't seen here; a harness that dies shows up as a failed run.
set -eu

BASE=${GARRISON_HEALTH:-$HOME/.garrison-health}

# One line per container: id name running oomkilled restarts oom_kills.
# oom_kills is "-" for a stopped container (it has no cgroup), and "?" for a
# running one whose memory events can't be read.
state() {
  docker ps -aq | while read -r id; do
    # A container removed meanwhile (an eval's, when it exits) is skipped.
    line=$(docker inspect -f '{{.Id}} {{.Name}} {{.State.Running}} {{.State.OOMKilled}} {{.RestartCount}} {{.State.Pid}}' "$id" 2>/dev/null) || continue
    set -- $line
    kills=-
    if [ "$3" = true ]; then
      kills=?
      if [ "$6" -gt 0 ] && cg=$(sed -n 's/^0:://p' "/proc/$6/cgroup" 2>/dev/null) &&
        [ -r "/sys/fs/cgroup$cg/memory.events" ]; then
        kills=$(awk '$1 == "oom_kill" {print $2}' "/sys/fs/cgroup$cg/memory.events")
        [ -n "$kills" ] || kills=?
      fi
    fi
    echo "$1 ${2#/} $3 $4 $5 $kills"
  done
}

case ${1:-} in
baseline)
  state > "$BASE.new"
  mv "$BASE.new" "$BASE"
  echo "health baseline: $(wc -l < "$BASE") containers"
  ;;
check)
  [ -r "$BASE" ] || { echo "health: no baseline; run make lab-health-baseline first" >&2; exit 1; }
  now=$(state)
  echo "$now" | awk '{printf "  %s running=%s oomkilled=%s restarts=%s oom_kills=%s\n", $2, $3, $4, $5, $6}'
  # Both files are "id name running oomkilled restarts oom_kills".
  bad=$(echo "$now" | awk -v base="$BASE" '
    BEGIN { while ((getline l < base) > 0) { split(l, f, " "); oom[f[1]] = f[4]; rs[f[1]] = f[5]; ok[f[1]] = f[6]; if (f[3] == "true") was[f[2]] = 1 } }
    { if ($3 == "true") up[$2] = 1
      if ($4 == "true" && oom[$1] != "true") print $2 ": killed for memory (OOMKilled)"
      if ($6 == "?") print $2 ": memory events unreadable"
      else if ($6 != "-" && $6 > ok[$1] + 0) print $2 ": " $6 - ok[$1] " processes killed for memory"
      if ($5 > rs[$1] + 0) print $2 ": restarted " $5 - rs[$1] " times" }
    END { for (n in was) if (!(n in up)) print n ": not running" }')
  if [ -n "$bad" ]; then
    echo "health: FAILED"
    echo "$bad"
    exit 1
  fi
  echo "health: ok"
  ;;
*)
  echo "usage: $0 baseline|check" >&2
  exit 2
  ;;
esac
