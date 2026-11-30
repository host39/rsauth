#!/usr/bin/env bash
# The facade's default features pull in no HTTP or OpenAPI crate (functions first, ADR-003):
# an application that does not ask for the `axum` feature compiles none of them. Part of
# `make boundaries` and CI.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

failed=0
for crate in axum http hyper tower utoipa utoipa-axum ts-rs; do
  # `cargo tree -i` prints nothing when the crate is not in the graph.
  if [ -n "$(cargo tree -p rsauth -e normal -i "$crate" 2>/dev/null)" ]; then
    echo "check-defaults: rsauth's default features pull in $crate" >&2
    failed=1
  fi
done

if [ "$failed" -ne 0 ]; then
  exit 1
fi
echo "check-defaults: rsauth's default features pull in no HTTP or OpenAPI crate"
