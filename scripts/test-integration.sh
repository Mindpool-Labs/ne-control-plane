#!/bin/sh
set -eu
umask 077

repo_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
compose_file="$repo_dir/deploy/integration/compose.yml"
test_dir=$(mktemp -d "${TMPDIR:-/tmp}/ne-control-plane-key-release.XXXXXX")
compose_env_file="$test_dir/compose.env"
server_pid_file="$test_dir/cp-server.pid"
openbao_tls_dir="$test_dir/openbao-tls"
openbao_signing_dir="$test_dir/openbao-signing"
openbao_audit_dir="$test_dir/openbao-audit"
openbao_config_file="$test_dir/openbao.hcl"
openbao_certificate_extensions="$test_dir/openbao-cert.ext"

random_secret() {
  od -An -N 32 -tx1 /dev/urandom | tr -d ' \n'
}

compose_project="ne_control_plane_key_release_$(random_secret | cut -c1-12)"
image_tag="ne-control-plane-integration-$(random_secret | cut -c1-12)"
integration_label="ne.control-plane.integration=$compose_project"

mask_secret() {
  if [ "${GITHUB_ACTIONS:-}" = true ]; then
    printf '::add-mask::%s\n' "$1"
  fi
}

cleanup_labeled_containers() {
  docker ps --all --quiet --filter "label=$integration_label" | while IFS= read -r container_id; do
    if [ -n "$container_id" ]; then
      docker rm --force "$container_id" >/dev/null 2>&1 || true
    fi
  done
}

cleanup() {
  if [ -f "$server_pid_file" ]; then
    server_pid=$(tr -d '\n' < "$server_pid_file" 2>/dev/null || true)
    case "$server_pid" in
      ''|0|*[!0-9]*) ;;
      *) kill "$server_pid" >/dev/null 2>&1 || true ;;
    esac
  fi
  cleanup_labeled_containers
  docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" down --volumes --remove-orphans >/dev/null 2>&1 || true
  docker image rm --force "$image_tag" >/dev/null 2>&1 || true
  rm -rf "$test_dir"
}
trap cleanup EXIT HUP INT TERM

POSTGRES_TEST_PASSWORD=$(random_secret)
mask_secret "$POSTGRES_TEST_PASSWORD"
mkdir "$openbao_tls_dir" "$openbao_signing_dir" "$openbao_audit_dir"
chmod 0777 "$openbao_audit_dir"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj /CN=ne-control-plane-integration-ca \
  -keyout "$openbao_signing_dir/ca-key.pem" \
  -out "$openbao_tls_dir/ca.pem" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes \
  -subj /CN=openbao \
  -addext 'subjectAltName=DNS:openbao,DNS:localhost,IP:127.0.0.1' \
  -keyout "$openbao_tls_dir/openbao-key.pem" \
  -out "$openbao_signing_dir/openbao.csr" >/dev/null 2>&1
printf '%s\n' 'subjectAltName=DNS:openbao,DNS:localhost,IP:127.0.0.1' > "$openbao_certificate_extensions"
openssl x509 -req -days 1 \
  -in "$openbao_signing_dir/openbao.csr" \
  -CA "$openbao_tls_dir/ca.pem" \
  -CAkey "$openbao_signing_dir/ca-key.pem" \
  -CAcreateserial \
  -extfile "$openbao_certificate_extensions" \
  -out "$openbao_tls_dir/openbao.pem" >/dev/null 2>&1
printf '%s\n' \
  'ui = false' \
  'disable_mlock = true' \
  'storage "inmem" {}' \
  'listener "tcp" {' \
  '  address = "0.0.0.0:8200"' \
  '  tls_cert_file = "/openbao/tls/openbao.pem"' \
  '  tls_key_file = "/openbao/tls/openbao-key.pem"' \
  '}' \
  'audit "file" "integration" {' \
  '  options {' \
  '    file_path = "/openbao/audit/transit-audit.log"' \
  '    log_raw = "false"' \
  '  }' \
  '}' \
  'api_addr = "https://openbao:8200"' \
  > "$openbao_config_file"
printf 'POSTGRES_TEST_PASSWORD=%s\nOPENBAO_TLS_DIR=%s\nOPENBAO_CONFIG_FILE=%s\nOPENBAO_AUDIT_DIR=%s\n' "$POSTGRES_TEST_PASSWORD" "$openbao_tls_dir" "$openbao_config_file" "$openbao_audit_dir" > "$compose_env_file"

docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" up --detach >/dev/null

if [ -z "$(docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" ps --status running -q openbao)" ]; then
  docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" logs --no-log-prefix openbao >&2
  exit 1
fi

attempt=1
while [ "$attempt" -le 30 ]; do
  if docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" exec -T postgres pg_isready -U cp_integration -d cp_integration >/dev/null 2>&1; then
    break
  fi
  sleep 1
  attempt=$((attempt + 1))
done
docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" exec -T postgres pg_isready -U cp_integration -d cp_integration >/dev/null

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

openbao_https_url="https://localhost:${openbao_address#127.0.0.1:}"
attempt=1
while [ "$attempt" -le 30 ]; do
  openbao_status=$(curl --cacert "$openbao_tls_dir/ca.pem" --connect-timeout 2 --max-time 2 --silent --output /dev/null --write-out '%{http_code}' "$openbao_https_url/v1/sys/health" || true)
  case "$openbao_status" in
    200|429|472|473|501|503) break ;;
  esac
  sleep 1
  attempt=$((attempt + 1))
done
case "$openbao_status" in
  200|429|472|473|501|503) ;;
  *) exit 1 ;;
esac

database_url_file="$test_dir/database-url"
image_database_url_file="$test_dir/image-database-url"
transit_token_file="$test_dir/transit-token"
next_transit_token_file="$test_dir/next-transit-token"
invalid_transit_token_file="$test_dir/invalid-transit-token"
transit_ca_cert_file="$openbao_tls_dir/ca.pem"
transit_audit_log_file="$openbao_audit_dir/transit-audit.log"
printf 'postgresql://cp_integration:%s@%s/cp_integration\n' "$POSTGRES_TEST_PASSWORD" "$postgres_address" > "$database_url_file"
printf 'postgresql://cp_integration:%s@postgres:5432/cp_integration\n' "$POSTGRES_TEST_PASSWORD" > "$image_database_url_file"

test -f "$transit_ca_cert_file"
init_json=$(docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" exec -T -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=/openbao/tls/ca.pem openbao bao operator init -format=json -key-shares=1 -key-threshold=1)
openbao_unseal_key=$(printf '%s\n' "$init_json" | awk -F '"' '/"unseal_keys_b64"/{getline; print $2; exit}')
OPENBAO_TEST_ROOT_TOKEN=$(printf '%s\n' "$init_json" | awk -F '"' '/"root_token"/{print $4; exit}')
case "$openbao_unseal_key:$OPENBAO_TEST_ROOT_TOKEN" in *:|:*) exit 1;; esac
mask_secret "$openbao_unseal_key"
mask_secret "$OPENBAO_TEST_ROOT_TOKEN"
docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" exec -T -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=/openbao/tls/ca.pem openbao bao operator unseal "$openbao_unseal_key" >/dev/null
docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" exec -T -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=/openbao/tls/ca.pem -e BAO_TOKEN="$OPENBAO_TEST_ROOT_TOKEN" openbao bao secrets enable transit >/dev/null
docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" exec -T -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=/openbao/tls/ca.pem -e BAO_TOKEN="$OPENBAO_TEST_ROOT_TOKEN" openbao bao write -f transit/keys/ne-snapshot-kek exportable=false >/dev/null
docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" exec -T -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=/openbao/tls/ca.pem -e BAO_TOKEN="$OPENBAO_TEST_ROOT_TOKEN" openbao bao policy write ne-snapshot-release /integration/openbao-policy.hcl >/dev/null
test_token=$(docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" exec -T -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=/openbao/tls/ca.pem -e BAO_TOKEN="$OPENBAO_TEST_ROOT_TOKEN" openbao bao token create -orphan -policy=ne-snapshot-release -field=token)
next_test_token=$(docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" exec -T -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=/openbao/tls/ca.pem -e BAO_TOKEN="$OPENBAO_TEST_ROOT_TOKEN" openbao bao token create -orphan -policy=ne-snapshot-release -field=token)
mask_secret "$test_token"
mask_secret "$next_test_token"
printf '%s\n' "$test_token" > "$transit_token_file"
printf '%s\n' "$next_test_token" > "$next_transit_token_file"
printf '%s\n' 'invalid-transit-token' > "$invalid_transit_token_file"
chmod 0444 "$database_url_file" "$image_database_url_file" "$transit_token_file" "$next_transit_token_file" "$invalid_transit_token_file" "$transit_ca_cert_file"
postgres_container_id=$(docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" ps -q postgres)
openbao_container_id=$(docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" ps -q openbao)
case "$postgres_container_id" in
  ''|*[!0-9a-f]*) exit 1 ;;
esac
case "$openbao_container_id" in
  ''|*[!0-9a-f]*) exit 1 ;;
esac
docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" exec -T -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=/openbao/tls/ca.pem -e BAO_TOKEN="$OPENBAO_TEST_ROOT_TOKEN" openbao bao token revoke "$OPENBAO_TEST_ROOT_TOKEN" >/dev/null
printf 'POSTGRES_TEST_PASSWORD=revoked\nOPENBAO_TLS_DIR=%s\nOPENBAO_CONFIG_FILE=%s\nOPENBAO_AUDIT_DIR=%s\n' "$openbao_tls_dir" "$openbao_config_file" "$openbao_audit_dir" > "$compose_env_file"
unset init_json openbao_unseal_key test_token next_test_token OPENBAO_TEST_ROOT_TOKEN POSTGRES_TEST_PASSWORD

docker build --tag "$image_tag" "$repo_dir" >/dev/null

CP_TEST_DATABASE_URL_FILE="$database_url_file" \
CP_TEST_IMAGE_DATABASE_URL_FILE="$image_database_url_file" \
CP_TEST_TRANSIT_TOKEN_FILE="$transit_token_file" \
CP_TEST_NEXT_TRANSIT_TOKEN_FILE="$next_transit_token_file" \
CP_TEST_INVALID_TRANSIT_TOKEN_FILE="$invalid_transit_token_file" \
CP_TEST_TRANSIT_CA_CERT_FILE="$transit_ca_cert_file" \
CP_TEST_TRANSIT_AUDIT_LOG_FILE="$transit_audit_log_file" \
CP_TEST_POSTGRES_CONTAINER_ID="$postgres_container_id" \
CP_TEST_OPENBAO_CONTAINER_ID="$openbao_container_id" \
CP_TEST_NETWORK_NAME="${compose_project}_default" \
CP_TEST_INTEGRATION_LABEL="$integration_label" \
CP_TEST_IMAGE_TAG="$image_tag" \
cargo test -p cp-server --test live_key_release -- --ignored --test-threads=1

test "$(docker image inspect --format '{{.Config.User}}' "$image_tag")" = "65532:65532"
test "$(docker image inspect --format '{{json .Config.Entrypoint}}' "$image_tag")" = '["/usr/local/bin/cp-server"]'
docker run --rm --entrypoint /bin/sh "$image_tag" -c '
  test -x /usr/local/bin/cp-server
  test ! -e /usr/bin/bao
  test ! -e /usr/bin/vault
  test ! -e /usr/bin/postgres
  test ! -e /app
  test ! -e /build
  test ! -e /config
  test ! -e /run/secrets
  test ! -e /src
  test ! -e /workspace
'
if docker image history --no-trunc "$image_tag" | grep -E 'ne-control-plane-key-release|/private/|\.pem|\.key|database-url|transit-token'; then
  exit 1
fi

cleanup_probe() (
  trap cleanup_labeled_containers EXIT HUP INT TERM
  docker run --detach --label "$integration_label" --entrypoint /bin/sleep "$image_tag" 30 >/dev/null
  false
)
if cleanup_probe; then
  exit 1
fi
test -z "$(docker ps --all --quiet --filter "label=$integration_label")"

inspection_container="cp-server-image-inspection-$(random_secret | cut -c1-12)"
image_filesystem_tar="$test_dir/image-filesystem.tar"
docker create --name "$inspection_container" --label "$integration_label" "$image_tag" >/dev/null
docker export --output "$image_filesystem_tar" "$inspection_container"
docker rm --force "$inspection_container" >/dev/null
test -s "$image_filesystem_tar"
if tar -tf "$image_filesystem_tar" | grep -E '(^|/)(\.env|.*\.pem|.*\.key|secrets?)(/|$)'; then
  exit 1
fi
for generated_secret in \
  "$database_url_file" \
  "$image_database_url_file" \
  "$transit_token_file" \
  "$next_transit_token_file" \
  "$invalid_transit_token_file" \
  "$transit_ca_cert_file" \
  "$openbao_tls_dir/openbao.pem" \
  "$openbao_tls_dir/openbao-key.pem" \
  "$openbao_signing_dir/ca-key.pem"; do
  if grep --binary-files=text --fixed-strings --quiet --file "$generated_secret" "$image_filesystem_tar"; then
    exit 1
  fi
done
for local_marker in "$test_dir" "$repo_dir" '/private/' '/Users/'; do
  if grep --binary-files=text --fixed-strings --quiet "$local_marker" "$image_filesystem_tar"; then
    exit 1
  fi
done

if [ -e "$server_pid_file" ]; then
  exit 1
fi
