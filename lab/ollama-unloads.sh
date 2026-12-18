#!/bin/sh
# Counts model unloads in a watch log written during an eval pass (make
# matched-guard): a line "== <time>" starts a sample, and each line after it
# names a model Ollama had loaded. An unload is a model loaded in one sample
# and gone in the next. Prints the count, then each model's own count.
#   sh lab/ollama-unloads.sh <watch log>
set -eu
awk '
function compare() { for (m in prev) if (!(m in cur)) { n++; by[m]++ } }
/^== / { if (seen) compare(); split("", prev); for (m in cur) prev[m] = 1; split("", cur); seen = 1; next }
NF { cur[$1] = 1 }
END {
	if (seen) compare()
	printf "%d", n + 0
	for (m in by) printf " %s=%d", m, by[m]
	print ""
}' "$1"
