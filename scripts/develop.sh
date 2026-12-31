#!/usr/bin/env bash
set -euo pipefail

if (( $# > 1 )) || [[ $# == 1 && $1 != --clean ]]; then
    echo "Usage: $0 [--clean]" >&2
    exit 2
fi

cd "$(dirname "$0")/.."
export COMPOSE_FILE="$PWD/compose.yaml"

if (( $# == 1 )); then
    docker compose down --volumes
fi

exec docker compose up --build
