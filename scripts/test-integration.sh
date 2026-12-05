#!/bin/sh
set -eu
umask 077

repo_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
compose_file="$repo_dir/deploy/integration/compose.yml"
compose_load_file=
if [ "${CP_TEST_FLEET_LOAD:-}" = 1 ]; then
  compose_load_file="$repo_dir/deploy/integration/compose.load.yml"
fi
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

phase() {
  printf '%s\n' "$1"
}

compose() {
  if [ -n "$compose_load_file" ]; then
    docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" --file "$compose_load_file" "$@"
  else
    docker compose --env-file "$compose_env_file" --project-name "$compose_project" --file "$compose_file" "$@"
  fi
}

contains_exact_file_bytes() {
  perl -0e '
    open my $needle, q{<:raw}, $ARGV[0] or exit 2;
    local $/;
    my $needle_bytes = <$needle>;
    exit 2 unless defined $needle_bytes && length $needle_bytes;
    open my $haystack, q{<:raw}, $ARGV[1] or exit 2;
    my $haystack_bytes = <$haystack>;
    exit (index($haystack_bytes, $needle_bytes) >= 0 ? 0 : 1);
  ' "$1" "$2"
}

contains_literal_bytes() {
  perl -0e '
    my $needle_bytes = shift @ARGV;
    open my $haystack, q{<:raw}, $ARGV[0] or exit 2;
    local $/;
    my $haystack_bytes = <$haystack>;
    exit (index($haystack_bytes, $needle_bytes) >= 0 ? 0 : 1);
  ' "$1" "$2"
}

contains_local_absolute_path() {
  perl -0e '
    open my $haystack, q{<:raw}, $ARGV[0] or exit 2;
    local $/;
    my $bytes = <$haystack>;
    exit ($bytes =~ m{(?:\A|[^[:alnum:]_./-])/(?:private|Users)/} ? 0 : 1);
  ' "$1"
}

valid_fleet_load_summary() {
  summary_file=$1
  test -s "$summary_file" || return 1
  test "$(wc -c < "$summary_file")" -le 1024 || return 1
  test "$(wc -l < "$summary_file")" -eq 1 || return 1
  LC_ALL=C grep -Eq '^FLEET_LOAD_(FAILED|PASS) [-A-Za-z0-9_=,. ]+$' "$summary_file"
}

verify_local_path_scanner() {
  local_path_fixture="$test_dir/local-path-marker-fixture"
  printf '%s\n' '/private/tmp/forbidden' > "$local_path_fixture"
  if ! contains_local_absolute_path "$local_path_fixture"; then
    printf 'local-path scanner did not detect an absolute local root\n' >&2
    exit 1
  fi
  printf '%s\n' '/var/run/postgresql/private/socket' > "$local_path_fixture"
  if contains_local_absolute_path "$local_path_fixture"; then
    printf 'local-path scanner misclassified a non-root private path\n' >&2
    exit 1
  fi
}

verify_exact_file_byte_scanner() {
  exact_needle_fixture="$test_dir/exact-byte-needle-fixture"
  exact_haystack_fixture="$test_dir/exact-byte-haystack-fixture"
  # The haystack deliberately contains the complete first line but not the
  # second. A line-oriented scanner would report a false leak here.
  printf '%s\n%s\n' 'controlled-first-line' 'controlled-second-line' > "$exact_needle_fixture"
  printf '%s\n' 'controlled-first-line' > "$exact_haystack_fixture"
  if contains_exact_file_bytes "$exact_needle_fixture" "$exact_haystack_fixture"; then
    printf 'exact-byte scanner accepted a partial multiline secret fixture\n' >&2
    exit 1
  fi
  cat "$exact_needle_fixture" > "$exact_haystack_fixture"
  if ! contains_exact_file_bytes "$exact_needle_fixture" "$exact_haystack_fixture"; then
    printf 'exact-byte scanner did not detect a complete multiline fixture\n' >&2
    exit 1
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
  compose down --volumes --remove-orphans >/dev/null 2>&1 || true
  docker image rm --force "$image_tag" >/dev/null 2>&1 || true
  rm -rf "$test_dir"
}
trap cleanup EXIT HUP INT TERM

verify_local_path_scanner
verify_exact_file_byte_scanner

POSTGRES_TEST_PASSWORD=$(random_secret)
mask_secret "$POSTGRES_TEST_PASSWORD"
mkdir "$openbao_tls_dir" "$openbao_signing_dir" "$openbao_audit_dir"
chmod 0755 "$test_dir" "$openbao_tls_dir"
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
  '    mode = "0644"' \
  '  }' \
  '}' \
  'api_addr = "https://openbao:8200"' \
  > "$openbao_config_file"
chmod 0644 "$openbao_tls_dir/ca.pem" "$openbao_tls_dir/openbao.pem" "$openbao_tls_dir/openbao-key.pem" "$openbao_config_file"
printf 'POSTGRES_TEST_PASSWORD=%s\nOPENBAO_TLS_DIR=%s\nOPENBAO_CONFIG_FILE=%s\nOPENBAO_AUDIT_DIR=%s\n' "$POSTGRES_TEST_PASSWORD" "$openbao_tls_dir" "$openbao_config_file" "$openbao_audit_dir" > "$compose_env_file"

phase 'start PostgreSQL and OpenBao'
compose up --detach >/dev/null

phase 'verify OpenBao process startup'
if [ -z "$(compose ps --status running -q openbao)" ]; then
  compose logs --no-log-prefix openbao >&2
  exit 1
fi

phase 'wait for PostgreSQL readiness'
attempt=1
while [ "$attempt" -le 30 ]; do
  if compose exec -T postgres psql --no-psqlrc --quiet --tuples-only --no-align --username cp_integration --dbname cp_integration --command 'SELECT 1' >/dev/null 2>&1; then
    break
  fi
  sleep 1
  attempt=$((attempt + 1))
done
if ! compose exec -T postgres psql --no-psqlrc --quiet --tuples-only --no-align --username cp_integration --dbname cp_integration --command 'SELECT 1' >/dev/null; then
  compose logs --no-log-prefix postgres >&2
  exit 1
fi

phase 'resolve integration service addresses'
postgres_address=$(compose port postgres 5432)
if ! openbao_address=$(compose port openbao 8200); then
  compose logs --no-log-prefix openbao >&2 || true
  exit 1
fi
case "$postgres_address" in
  127.0.0.1:*) ;;
  *) exit 1 ;;
esac
case "$openbao_address" in
  127.0.0.1:*) ;;
  *) exit 1 ;;
esac

openbao_https_url="https://localhost:${openbao_address#127.0.0.1:}"
phase 'wait for OpenBao HTTPS readiness'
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
admin_database_url_file="$test_dir/admin-database-url"
transit_token_file="$test_dir/transit-token"
next_transit_token_file="$test_dir/next-transit-token"
invalid_transit_token_file="$test_dir/invalid-transit-token"
transit_ca_cert_file="$openbao_tls_dir/ca.pem"
transit_audit_log_file="$openbao_audit_dir/transit-audit.log"
runtime_database_password=$(random_secret)
printf 'postgresql://cp_integration:%s@%s/cp_integration\n' "$POSTGRES_TEST_PASSWORD" "$postgres_address" > "$admin_database_url_file"
printf 'postgresql://cp_server_runtime_login:%s@%s/cp_integration\n' "$runtime_database_password" "$postgres_address" > "$database_url_file"
printf 'postgresql://cp_server_runtime_login:%s@postgres:5432/cp_integration\n' "$runtime_database_password" > "$image_database_url_file"

test -f "$transit_ca_cert_file"
init_json=$(compose exec -T -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=/openbao/tls/ca.pem openbao bao operator init -format=json -key-shares=1 -key-threshold=1)
openbao_unseal_key=$(printf '%s\n' "$init_json" | awk -F '"' '/"unseal_keys_b64"/{getline; print $2; exit}')
OPENBAO_TEST_ROOT_TOKEN=$(printf '%s\n' "$init_json" | awk -F '"' '/"root_token"/{print $4; exit}')
case "$openbao_unseal_key:$OPENBAO_TEST_ROOT_TOKEN" in *:|:*) exit 1;; esac
mask_secret "$openbao_unseal_key"
mask_secret "$OPENBAO_TEST_ROOT_TOKEN"
compose exec -T -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=/openbao/tls/ca.pem openbao bao operator unseal "$openbao_unseal_key" >/dev/null
compose exec -T -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=/openbao/tls/ca.pem -e BAO_TOKEN="$OPENBAO_TEST_ROOT_TOKEN" openbao bao secrets enable transit >/dev/null
compose exec -T -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=/openbao/tls/ca.pem -e BAO_TOKEN="$OPENBAO_TEST_ROOT_TOKEN" openbao bao write -f transit/keys/ne-snapshot-kek exportable=false >/dev/null
compose exec -T -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=/openbao/tls/ca.pem -e BAO_TOKEN="$OPENBAO_TEST_ROOT_TOKEN" openbao bao policy write ne-snapshot-release /integration/openbao-policy.hcl >/dev/null
test_token=$(compose exec -T -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=/openbao/tls/ca.pem -e BAO_TOKEN="$OPENBAO_TEST_ROOT_TOKEN" openbao bao token create -orphan -policy=ne-snapshot-release -field=token)
next_test_token=$(compose exec -T -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=/openbao/tls/ca.pem -e BAO_TOKEN="$OPENBAO_TEST_ROOT_TOKEN" openbao bao token create -orphan -policy=ne-snapshot-release -field=token)
mask_secret "$test_token"
mask_secret "$next_test_token"
printf '%s\n' "$test_token" > "$transit_token_file"
printf '%s\n' "$next_test_token" > "$next_transit_token_file"
printf '%s\n' 'invalid-transit-token' > "$invalid_transit_token_file"
chmod 0444 "$database_url_file" "$image_database_url_file" "$admin_database_url_file" "$transit_token_file" "$next_transit_token_file" "$invalid_transit_token_file" "$transit_ca_cert_file"
postgres_container_id=$(compose ps -q postgres)
openbao_container_id=$(compose ps -q openbao)
case "$postgres_container_id" in
  ''|*[!0-9a-f]*) exit 1 ;;
esac
case "$openbao_container_id" in
  ''|*[!0-9a-f]*) exit 1 ;;
esac
compose exec -T -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=/openbao/tls/ca.pem -e BAO_TOKEN="$OPENBAO_TEST_ROOT_TOKEN" openbao bao token revoke "$OPENBAO_TEST_ROOT_TOKEN" >/dev/null
printf 'POSTGRES_TEST_PASSWORD=revoked\nOPENBAO_TLS_DIR=%s\nOPENBAO_CONFIG_FILE=%s\nOPENBAO_AUDIT_DIR=%s\n' "$openbao_tls_dir" "$openbao_config_file" "$openbao_audit_dir" > "$compose_env_file"
unset init_json openbao_unseal_key test_token next_test_token OPENBAO_TEST_ROOT_TOKEN POSTGRES_TEST_PASSWORD

if [ "${CP_TEST_FLEET_LOAD:-}" = 1 ]; then
  phase 'validate load-only PostgreSQL resource limits'
  test "$(docker inspect --format '{{.HostConfig.NanoCpus}}:{{.HostConfig.Memory}}' "$postgres_container_id")" = '4000000000:8589934592'
  fleet_load_report="$test_dir/fleet-load-report.json"
  fleet_load_summary="$test_dir/fleet-load-summary"
  phase 'run deterministic fleet load driver'
  if ! CP_TEST_DATABASE_URL_FILE="$database_url_file" \
  CP_TEST_ADMIN_DATABASE_URL_FILE="$admin_database_url_file" \
  CP_TEST_IMAGE_DATABASE_URL_FILE="$image_database_url_file" \
  CP_TEST_TRANSIT_TOKEN_FILE="$transit_token_file" \
  CP_TEST_NEXT_TRANSIT_TOKEN_FILE="$next_transit_token_file" \
  CP_TEST_INVALID_TRANSIT_TOKEN_FILE="$invalid_transit_token_file" \
  CP_TEST_TRANSIT_CA_CERT_FILE="$transit_ca_cert_file" \
  CP_TEST_TRANSIT_AUDIT_LOG_FILE="$transit_audit_log_file" \
  CP_TEST_TRANSIT_URL="$openbao_https_url" \
  CP_TEST_POSTGRES_CONTAINER_ID="$postgres_container_id" \
  CP_TEST_OPENBAO_CONTAINER_ID="$openbao_container_id" \
  CP_TEST_NETWORK_NAME="${compose_project}_default" \
  CP_TEST_INTEGRATION_LABEL="$integration_label" \
  CP_TEST_IMAGE_TAG="$image_tag" \
  CP_FLEET_LOAD_REPORT_PATH="$fleet_load_report" \
  CP_FLEET_LOAD_SUMMARY_PATH="$fleet_load_summary" \
  FLEET_LOAD_PROFILE="${FLEET_LOAD_PROFILE:-release}" \
  cargo test -p cp-server --test fleet_load -- --ignored --exact deterministic_fleet_load_driver --test-threads=1; then
    if valid_fleet_load_summary "$fleet_load_summary"; then
      cat "$fleet_load_summary" >&2
    else
      printf 'fleet load failed without a valid sanitized summary\n' >&2
    fi
    exit 1
  fi
  if ! valid_fleet_load_summary "$fleet_load_summary"; then
    printf 'fleet load succeeded without a valid sanitized summary\n' >&2
    exit 1
  fi
  if ! grep -Eq '^FLEET_LOAD_PASS ' "$fleet_load_summary"; then
    cat "$fleet_load_summary" >&2
    exit 1
  fi
  test -s "$fleet_load_report"
  if contains_local_absolute_path "$fleet_load_report"; then
    printf 'fleet load report contained an absolute local path marker\n' >&2
    exit 1
  fi
  phase 'fleet load report written'
  exit 0
fi

phase 'run clean-cluster capability-role migration preflight'
TEST_ROLE_PREFLIGHT_DATABASE_URL=$(tr -d '\r\n' < "$admin_database_url_file") \
  cargo test -p cp-postgres --test migration_preflight -- --ignored --test-threads=1

phase 'run authorization store tests'
TEST_DATABASE_URL=$(tr -d '\r\n' < "$admin_database_url_file") \
  cargo test -p cp-postgres --test authorization_store -- --test-threads=1

phase 'run fleet schema and least-privilege tests'
TEST_DATABASE_URL=$(tr -d '\r\n' < "$admin_database_url_file") \
  cargo test -p cp-postgres --test fleet_schema -- --ignored --test-threads=1

phase 'run fleet store adapter tests'
TEST_DATABASE_URL=$(tr -d '\r\n' < "$admin_database_url_file") \
  cargo test -p cp-postgres --test fleet_store -- --ignored --test-threads=1

phase 'run job store adapter tests'
TEST_DATABASE_URL=$(tr -d '\r\n' < "$admin_database_url_file") \
  cargo test -p cp-postgres --test job_store -- --ignored --test-threads=1

phase 'run job administration binary tests'
TEST_DATABASE_URL=$(tr -d '\r\n' < "$admin_database_url_file") \
  cargo test -p cp-server --test job_admin -- --ignored --test-threads=1

phase 'run fleet mTLS listener tests'
cargo test -p cp-server --test mtls -- --test-threads=1

docker build --tag "$image_tag" "$repo_dir" >/dev/null

phase 'run live key-release test'
CP_TEST_DATABASE_URL_FILE="$database_url_file" \
CP_TEST_ADMIN_DATABASE_URL_FILE="$admin_database_url_file" \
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

phase 'run fleet mTLS PostgreSQL integration test'
fleet_test_output="$test_dir/fleet-integration-test-output"
fleet_test_filter=${CP_TEST_FLEET_TEST_FILTER:-}
run_fleet_test() {
CP_TEST_DATABASE_URL_FILE="$database_url_file" \
CP_TEST_ADMIN_DATABASE_URL_FILE="$admin_database_url_file" \
CP_TEST_IMAGE_DATABASE_URL_FILE="$image_database_url_file" \
CP_TEST_TRANSIT_TOKEN_FILE="$transit_token_file" \
CP_TEST_NEXT_TRANSIT_TOKEN_FILE="$next_transit_token_file" \
CP_TEST_INVALID_TRANSIT_TOKEN_FILE="$invalid_transit_token_file" \
CP_TEST_TRANSIT_CA_CERT_FILE="$transit_ca_cert_file" \
CP_TEST_TRANSIT_AUDIT_LOG_FILE="$transit_audit_log_file" \
CP_TEST_TRANSIT_URL="$openbao_https_url" \
CP_TEST_POSTGRES_CONTAINER_ID="$postgres_container_id" \
CP_TEST_OPENBAO_CONTAINER_ID="$openbao_container_id" \
CP_TEST_NETWORK_NAME="${compose_project}_default" \
CP_TEST_INTEGRATION_LABEL="$integration_label" \
CP_TEST_IMAGE_TAG="$image_tag" \
cargo test -p cp-server --test fleet_integration "$@" -- --ignored --test-threads=1
}
if [ -n "$fleet_test_filter" ]; then
  if ! run_fleet_test "$fleet_test_filter" >"$fleet_test_output" 2>&1; then
    cat "$fleet_test_output" >&2
    exit 1
  fi
elif ! run_fleet_test >"$fleet_test_output" 2>&1; then
  cat "$fleet_test_output" >&2
  exit 1
fi
if ! grep -Eq 'running [1-9][0-9]* tests?' "$fleet_test_output"; then
  cat "$fleet_test_output" >&2
  printf 'fleet integration selection ran zero tests\n' >&2
  exit 1
fi
cat "$fleet_test_output"

phase 'inspect release image configuration'
test "$(docker image inspect --format '{{.Config.User}}' "$image_tag")" = "65532:65532"
test "$(docker image inspect --format '{{json .Config.Entrypoint}}' "$image_tag")" = '["/usr/local/bin/cp-server"]'
image_metadata_file="$test_dir/image-metadata.json"
docker image inspect "$image_tag" > "$image_metadata_file"
test -s "$image_metadata_file"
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

phase 'verify labeled-container failure cleanup'
cleanup_probe() (
  trap cleanup_labeled_containers EXIT HUP INT TERM
  docker run --detach --label "$integration_label" --entrypoint /bin/sleep "$image_tag" 30 >/dev/null
  false
)
if cleanup_probe; then
  exit 1
fi
test -z "$(docker ps --all --quiet --filter "label=$integration_label")"

phase 'inspect release image filesystem'
inspection_container="cp-server-image-inspection-$(random_secret | cut -c1-12)"
image_filesystem_tar="$test_dir/image-filesystem.tar"
docker create --name "$inspection_container" --label "$integration_label" "$image_tag" >/dev/null
docker export --output "$image_filesystem_tar" "$inspection_container"
docker rm --force "$inspection_container" >/dev/null
test -s "$image_filesystem_tar"
phase 'inspect release image forbidden path names'
if tar -tf "$image_filesystem_tar" | grep -E '(^|/)(\.env|.*\.pem|.*\.key|secrets?)(/|$)'; then
  exit 1
fi
phase 'inspect release image generated secret material'
generated_secret_index=0
for generated_secret in \
  "$database_url_file" \
  "$admin_database_url_file" \
  "$image_database_url_file" \
  "$transit_token_file" \
  "$next_transit_token_file" \
  "$invalid_transit_token_file" \
  "$transit_ca_cert_file" \
  "$openbao_tls_dir/openbao.pem" \
  "$openbao_tls_dir/openbao-key.pem" \
  "$openbao_signing_dir/ca-key.pem"; do
  generated_secret_index=$((generated_secret_index + 1))
  for inspected_image_data in "$image_filesystem_tar" "$image_metadata_file"; do
    if contains_exact_file_bytes "$generated_secret" "$inspected_image_data"; then
      printf 'release image contains generated secret material category %s\n' "$generated_secret_index" >&2
      exit 1
    fi
  done
done
phase 'inspect release image local-path markers'
for local_marker in "$test_dir" "$repo_dir"; do
  for inspected_image_data in "$image_filesystem_tar" "$image_metadata_file"; do
    if contains_literal_bytes "$local_marker" "$inspected_image_data"; then
      printf 'release image contains an exact local path marker\n' >&2
      exit 1
    fi
  done
done
for inspected_image_data in "$image_filesystem_tar" "$image_metadata_file"; do
  if contains_local_absolute_path "$inspected_image_data"; then
    printf 'release image contains an absolute local path root\n' >&2
    exit 1
  fi
done

phase 'verify local server process cleanup'
if [ -e "$server_pid_file" ]; then
  exit 1
fi
