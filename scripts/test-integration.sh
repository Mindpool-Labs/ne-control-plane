#!/bin/sh
set -eu
umask 077

repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compose_file="$repo_dir/deploy/integration/compose.yml"
compose_project=ne_control_plane_key_release_integration
test_dir=$(mktemp -d "${TMPDIR:-/tmp}/ne-control-plane-key-release.XXXXXX")
compose_env_file="$test_dir/compose.env"

cleanup() {
  docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" down --volumes --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$test_dir"
}
trap cleanup EXIT HUP INT TERM

random_secret() {
  od -An -N 32 -tx1 /dev/urandom | tr -d ' \n'
}

POSTGRES_TEST_PASSWORD=$(random_secret)
OPENBAO_TEST_ROOT_TOKEN=$(random_secret)
printf 'POSTGRES_TEST_PASSWORD=%s\nOPENBAO_TEST_ROOT_TOKEN=%s\n' "$POSTGRES_TEST_PASSWORD" "$OPENBAO_TEST_ROOT_TOKEN" > "$compose_env_file"

docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" up --detach --wait >/dev/null

postgres_address=$(docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" port postgres 5432)
openbao_address=$(docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" port openbao 8200)
case "$postgres_address" in
  127.0.0.1:*) ;;
  *) exit 1 ;;
esac
case "$openbao_address" in
  127.0.0.1:*) ;;
  *) exit 1 ;;
esac

database_url_file="$test_dir/database-url"
transit_token_file="$test_dir/transit-token"
next_transit_token_file="$test_dir/next-transit-token"
printf 'postgresql://cp_integration:%s@%s/cp_integration\n' "$POSTGRES_TEST_PASSWORD" "$postgres_address" > "$database_url_file"

docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" exec -T -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN="$OPENBAO_TEST_ROOT_TOKEN" openbao bao secrets enable transit >/dev/null
docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" exec -T -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN="$OPENBAO_TEST_ROOT_TOKEN" openbao bao write -f transit/keys/ne-snapshot-kek exportable=false >/dev/null
docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" exec -T -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN="$OPENBAO_TEST_ROOT_TOKEN" openbao bao policy write ne-snapshot-release /integration/openbao-policy.hcl >/dev/null
test_token=$(docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" exec -T -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN="$OPENBAO_TEST_ROOT_TOKEN" openbao bao token create -policy=ne-snapshot-release -field=token)
next_test_token=$(docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" exec -T -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN="$OPENBAO_TEST_ROOT_TOKEN" openbao bao token create -policy=ne-snapshot-release -field=token)
printf '%s\n' "$test_token" > "$transit_token_file"
printf '%s\n' "$next_test_token" > "$next_transit_token_file"
unset test_token next_test_token OPENBAO_TEST_ROOT_TOKEN POSTGRES_TEST_PASSWORD

CP_TEST_DATABASE_URL_FILE="$database_url_file" \
CP_TEST_TRANSIT_TOKEN_FILE="$transit_token_file" \
CP_TEST_NEXT_TRANSIT_TOKEN_FILE="$next_transit_token_file" \
CP_TEST_TRANSIT_URL="http://$openbao_address" \
CP_TEST_COMPOSE_FILE="$compose_file" \
CP_TEST_COMPOSE_PROJECT="$compose_project" \
CP_TEST_COMPOSE_ENV_FILE="$compose_env_file" \
cargo test -p cp-server --test live_key_release -- --ignored --test-threads=1
