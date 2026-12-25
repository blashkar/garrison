#!/usr/bin/env bash
# Runs the Python unit tests in the lab image, read-only with every capability
# dropped. `make test` and CI both run this, so they mount the same files.
set -euo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd)
mounts=()
for d in src evals tests deploy; do
  mounts+=(-v "$REPO/$d:/app/$d:ro")
done
shopt -s nullglob
for f in "$REPO"/compose*.yaml "$REPO"/compose*.yml; do
  mounts+=(-v "$f:/app/$(basename "$f"):ro")
done

docker run --rm --read-only --cap-drop ALL "${mounts[@]}" garrison-lab:dev \
  python -m unittest discover -s /app/tests
