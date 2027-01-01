#!/usr/bin/env bash
# Exercise both install paths on a disposable Docker host with port 8080 free.
set -Eeuo pipefail

export CODESEC_VERSION=${1:-smoke}
commit=$(git rev-parse HEAD)
export CODESEC_REVISION=${CODESEC_REVISION:-$commit}
image=ghcr.io/st3fan/code-security:$CODESEC_VERSION
standalone=$(mktemp -d)
cp compose.release.yaml "$standalone/compose.yaml"
export COMPOSE_DISABLE_ENV_FILE=1
export CODESEC_EXAMPLE_PROJECTS=1
export CODESEC_ALLOWED_ORIGINS='https://reviews.example.org, https://reviews.example.org:8443'
export COMPOSE_PROJECT_NAME=codesec-build-$$
export COMPOSE_FILE=$PWD/compose.yaml
trap 'docker compose logs --tail 50 api worker' ERR
trap 'docker compose down -v; rm -r "$standalone"' EXIT

check_install() {
    docker compose up -d --wait --wait-timeout 180 "$@"
    local url=http://127.0.0.1:8080/v1 before after home
    home=$(curl -fsS "${url%v1}")
    grep -Fq "/commit/$commit\"" <<<"$home"
    grep -Fq ">${commit:0:7}</a>" <<<"$home"
    if [[ $CODESEC_VERSION == smoke ]]; then
        [[ $home != *'/releases/tag/'* ]]
    else
        grep -Fq "/releases/tag/v$CODESEC_VERSION\"" <<<"$home"
        grep -Fq ">v$CODESEC_VERSION</a> · " <<<"$home"
    fi

    curl -fsS "$url/projects" | jq -e 'map(.id) | sort == ["bad-backend", "bad-frontend"]'
    curl -fsS "$url/projects/bad-frontend/runs" | jq -e '. == []'

    # A proxy preserves Host. Even two allowed origins cannot write to each other.
    curl -fsS -H 'Host: reviews.example.org' "$url/projects" >/dev/null
    local post=(-sS -o /dev/null -w '%{http_code}' -H 'Host: reviews.example.org:8443'
                --json '{}' "$url/project-settings")
    # Only the matching origin reaches request validation for the empty project.
    [[ $(curl "${post[@]}" -H 'Origin: https://reviews.example.org:8443') == 422 ]]
    [[ $(curl "${post[@]}" -H 'Origin: https://reviews.example.org') == 403 ]]

    # Re-seeding an empty volume would give the same slugs but new object IDs.
    local query='db.projects.find().sort({_id: 1}).next()._id.toString()'
    before=$(docker compose exec -T mongo mongosh codesec_example --quiet --eval "$query")
    docker compose down
    docker compose up -d --wait --wait-timeout 180
    after=$(docker compose exec -T mongo mongosh codesec_example --quiet --eval "$query")
    [[ -n $before && $before == "$after" ]]
    curl -fsS "$url/projects/bad-backend/runs" | jq -e '. == []'
}

check_install --build
docker tag "$COMPOSE_PROJECT_NAME-app:local" "$image"
docker compose down -v

export COMPOSE_PROJECT_NAME=codesec-release-$$
export COMPOSE_FILE=$standalone/compose.yaml
cd "$standalone"
check_install --no-build --pull never
