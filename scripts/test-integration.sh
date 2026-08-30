#!/bin/sh
set -eu
umask 077

repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compose_file="$repo_dir/deploy/integration/compose.yml"
test_dir=$(mktemp -d "${TMPDIR:-/tmp}/ne-control-plane-key-release.XXXXXX")
compose_env_file="$test_dir/compose.env"
server_pid_file="$test_dir/cp-server.pid"

random_secret() {
  od -An -N 32 -tx1 /dev/urandom | tr -d ' \n'
}

compose_project="ne_control_plane_key_release_$(random_secret | cut -c1-12)"

mask_secret() {
  if [ "${GITHUB_ACTIONS:-}" = true ]; then
    printf '::add-mask::%s\n' "$1"
  fi
}

cleanup() {
  if [ -f "$server_pid_file" ]; then
    server_pid=$(tr -d '\n' < "$server_pid_file" 2>/dev/null || true)
    case "$server_pid" in
      ''|0|*[!0-9]*) ;;
      *) kill "$server_pid" >/dev/null 2>&1 || true ;;
    esac
  fi
  docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" down --volumes --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$test_dir"
}
trap cleanup EXIT HUP INT TERM

POSTGRES_TEST_PASSWORD=$(random_secret)
OPENBAO_TEST_ROOT_TOKEN=$(random_secret)
mask_secret "$POSTGRES_TEST_PASSWORD"
mask_secret "$OPENBAO_TEST_ROOT_TOKEN"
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
invalid_transit_token_file="$test_dir/invalid-transit-token"
printf 'postgresql://cp_integration:%s@%s/cp_integration\n' "$POSTGRES_TEST_PASSWORD" "$postgres_address" > "$database_url_file"

docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" exec -T -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN="$OPENBAO_TEST_ROOT_TOKEN" openbao bao secrets enable transit >/dev/null
docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" exec -T -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN="$OPENBAO_TEST_ROOT_TOKEN" openbao bao write -f transit/keys/ne-snapshot-kek exportable=false >/dev/null
docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" exec -T -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN="$OPENBAO_TEST_ROOT_TOKEN" openbao bao policy write ne-snapshot-release /integration/openbao-policy.hcl >/dev/null
test_token=$(docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" exec -T -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN="$OPENBAO_TEST_ROOT_TOKEN" openbao bao token create -orphan -policy=ne-snapshot-release -field=token)
next_test_token=$(docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" exec -T -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN="$OPENBAO_TEST_ROOT_TOKEN" openbao bao token create -orphan -policy=ne-snapshot-release -field=token)
mask_secret "$test_token"
mask_secret "$next_test_token"
printf '%s\n' "$test_token" > "$transit_token_file"
printf '%s\n' "$next_test_token" > "$next_transit_token_file"
printf '%s\n' 'invalid-transit-token' > "$invalid_transit_token_file"
postgres_container_id=$(docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" ps -q postgres)
openbao_container_id=$(docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" ps -q openbao)
case "$postgres_container_id" in
  ''|*[!0-9a-f]*) exit 1 ;;
esac
case "$openbao_container_id" in
  ''|*[!0-9a-f]*) exit 1 ;;
esac
docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" exec -T -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN="$OPENBAO_TEST_ROOT_TOKEN" openbao bao token revoke "$OPENBAO_TEST_ROOT_TOKEN" >/dev/null
printf 'POSTGRES_TEST_PASSWORD=revoked\nOPENBAO_TEST_ROOT_TOKEN=revoked\n' > "$compose_env_file"
unset test_token next_test_token OPENBAO_TEST_ROOT_TOKEN POSTGRES_TEST_PASSWORD

CP_TEST_DATABASE_URL_FILE="$database_url_file" \
CP_TEST_TRANSIT_TOKEN_FILE="$transit_token_file" \
CP_TEST_NEXT_TRANSIT_TOKEN_FILE="$next_transit_token_file" \
CP_TEST_INVALID_TRANSIT_TOKEN_FILE="$invalid_transit_token_file" \
CP_TEST_POSTGRES_CONTAINER_ID="$postgres_container_id" \
CP_TEST_OPENBAO_CONTAINER_ID="$openbao_container_id" \
cargo test -p cp-server --test live_key_release -- --ignored --test-threads=1

if [ -e "$server_pid_file" ]; then
  exit 1
fi
