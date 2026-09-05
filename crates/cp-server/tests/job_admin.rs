//! Real-binary tests for the local job management commands.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::env;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use cp_postgres::PostgresAuthorizationStore;
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tempfile::TempDir;

static NEXT_VALUE: AtomicU64 = AtomicU64::new(0);

fn test_database_url() -> String {
    env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must point to a disposable PostgreSQL cluster")
}

fn unique_schema() -> String {
    let unique = NEXT_VALUE.fetch_add(1, Ordering::Relaxed);
    let started_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after the Unix epoch")
        .as_nanos();
    format!("cp_job_admin_{started_at}_{unique}")
}

async fn migrated_database(directory: &TempDir) -> (PgPool, PgPool, String, std::path::PathBuf) {
    let schema = unique_schema();
    let admin = PgPool::connect(&test_database_url())
        .await
        .expect("connect test database");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA \"{schema}\"")))
        .execute(&admin)
        .await
        .expect("create schema");
    let separator = if test_database_url().contains('?') {
        '&'
    } else {
        '?'
    };
    let scoped_url = format!(
        "{}{}options%5Bsearch_path%5D={schema}",
        test_database_url(),
        separator
    );
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&scoped_url)
        .await
        .expect("connect scoped database");
    PostgresAuthorizationStore::new(pool.clone())
        .migrate()
        .await
        .expect("migrate schema");
    sqlx::query(
        "INSERT INTO tenants (tenant_id,state,created_at,disabled_at) \
         VALUES ('tenant-a','active',1,NULL)",
    )
    .execute(&pool)
    .await
    .expect("create tenant");
    let url_file = directory.path().join("admin-database-url");
    std::fs::write(&url_file, scoped_url).expect("write admin database URL file");
    (pool, admin, schema, url_file)
}

fn run_job(url_file: &std::path::Path, arguments: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cp-server"));
    command.arg("job").args(arguments);
    command
        .arg("--admin-database-url-file")
        .arg(url_file)
        .env_remove("DATABASE_URL")
        .output()
        .expect("run job command")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone())
        .expect("stdout is UTF-8")
        .trim()
        .to_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone())
        .expect("stderr is UTF-8")
        .trim()
        .to_owned()
}

#[test]
fn invalid_submit_input_fails_before_admin_credentials_are_read() {
    let directory = TempDir::new().expect("temporary job directory");
    let input_file = directory.path().join("invalid-job.json");
    std::fs::write(
        &input_file,
        br#"{"intake_version":2,"job_id":"job-invalid","contract":{"id":"agent-run","version":"1"},"payload_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","required_profile":"standard","required_operation":"execute","priority":0,"not_before":null,"max_attempts":3}"#,
    )
    .expect("write invalid job input");

    let missing_url_file = directory.path().join("admin-url-must-not-be-read");
    let output = run_job(
        &missing_url_file,
        &[
            "submit",
            "--tenant-id",
            "tenant-a",
            "--input-file",
            input_file.to_str().expect("UTF-8 input path"),
        ],
    );

    assert!(!output.status.success());
    assert_eq!(stderr(&output), "Error: job input was invalid");
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL cluster"]
async fn binary_submits_shows_cancels_and_sanitizes_failures() {
    let directory = TempDir::new().expect("temporary job directory");
    let (pool, admin, schema, url_file) = migrated_database(&directory).await;
    let input_file = directory.path().join("job.json");
    let document = json!({
        "intake_version": 1,
        "job_id": "job-cli",
        "contract": {"id": "agent-run", "version": "1"},
        "payload_sha256": "0123456789abcdef".repeat(4),
        "required_profile": "standard",
        "required_operation": "execute",
        "priority": 0,
        "not_before": "2026-09-03T16:34:56.123456Z",
        "max_attempts": 3
    });
    std::fs::write(
        &input_file,
        serde_json::to_vec(&document).expect("serialize job"),
    )
    .expect("write job input");

    let created = run_job(
        &url_file,
        &[
            "submit",
            "--tenant-id",
            "tenant-a",
            "--input-file",
            input_file.to_str().expect("UTF-8 path"),
        ],
    );
    assert!(created.status.success(), "{}", stderr(&created));
    assert_eq!(
        stdout(&created),
        "tenant=tenant-a job=job-cli state=ready intake=created"
    );

    let replayed = run_job(
        &url_file,
        &[
            "submit",
            "--tenant-id",
            "tenant-a",
            "--input-file",
            input_file.to_str().expect("UTF-8 path"),
        ],
    );
    assert!(replayed.status.success(), "{}", stderr(&replayed));
    assert_eq!(
        stdout(&replayed),
        "tenant=tenant-a job=job-cli state=ready intake=replayed"
    );

    let shown = run_job(
        &url_file,
        &["show", "--tenant-id", "tenant-a", "--job-id", "job-cli"],
    );
    assert!(shown.status.success(), "{}", stderr(&shown));
    let shown_text = stdout(&shown);
    let shown_json: Value = serde_json::from_str(&shown_text).expect("show output is JSON");
    assert_eq!(shown_json["schema_version"], 1);
    assert_eq!(shown_json["tenant_id"], "tenant-a");
    assert_eq!(shown_json["job"]["job_id"], "job-cli");
    assert_eq!(
        shown_json["job"]["requested_not_before"],
        "2026-09-03T16:34:56.123456Z"
    );
    assert_eq!(shown_json["job"]["state"], "ready");
    assert_eq!(shown_json["job"]["state_reason"], "submitted");
    assert_eq!(shown_json["attempts"], json!([]));
    let top_level_order = [
        "\"schema_version\"",
        "\"tenant_id\"",
        "\"job\"",
        "\"attempts\"",
    ]
    .map(|key| shown_text.find(key).expect("ordered output key"));
    assert!(top_level_order.windows(2).all(|pair| pair[0] < pair[1]));

    let cancelled = run_job(
        &url_file,
        &[
            "cancel",
            "--tenant-id",
            "tenant-a",
            "--job-id",
            "job-cli",
            "--reason",
            "operator request",
        ],
    );
    assert!(cancelled.status.success(), "{}", stderr(&cancelled));
    assert_eq!(
        stdout(&cancelled),
        "tenant=tenant-a job=job-cli state=cancelled cancellation=cancelled"
    );

    let repeat_cancel = run_job(
        &url_file,
        &[
            "cancel",
            "--tenant-id",
            "tenant-a",
            "--job-id",
            "job-cli",
            "--reason",
            "must not replace the first reason",
        ],
    );
    assert!(repeat_cancel.status.success(), "{}", stderr(&repeat_cancel));
    assert_eq!(
        stdout(&repeat_cancel),
        "tenant=tenant-a job=job-cli state=cancelled cancellation=already_cancelled"
    );

    let mut changed = document;
    changed["priority"] = json!(1);
    std::fs::write(
        &input_file,
        serde_json::to_vec(&changed).expect("serialize changed job"),
    )
    .expect("replace job input");
    let conflict = run_job(
        &url_file,
        &[
            "submit",
            "--tenant-id",
            "tenant-a",
            "--input-file",
            input_file.to_str().expect("UTF-8 path"),
        ],
    );
    assert!(!conflict.status.success());
    assert_eq!(
        stderr(&conflict),
        "Error: job identifier conflicts with existing intake"
    );

    std::fs::write(
        &input_file,
        br#"{"intake_version":1,"job_id":"one","job_id":"two"}"#,
    )
    .expect("write duplicate-key input");
    let malformed = run_job(
        &url_file,
        &[
            "submit",
            "--tenant-id",
            "tenant-a",
            "--input-file",
            input_file.to_str().expect("UTF-8 path"),
        ],
    );
    assert!(!malformed.status.success());
    assert_eq!(stderr(&malformed), "Error: job input was invalid");

    let missing = run_job(
        &url_file,
        &["show", "--tenant-id", "tenant-a", "--job-id", "job-missing"],
    );
    assert!(!missing.status.success());
    assert_eq!(stderr(&missing), "Error: job was not found");
    for output in [&conflict, &malformed, &missing] {
        let failure = stderr(output);
        assert!(!failure.contains("postgres://"));
        assert!(!failure.contains("SELECT"));
        assert!(!failure.contains("0123456789abcdef"));
    }

    pool.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP SCHEMA \"{schema}\" CASCADE"
    )))
    .execute(&admin)
    .await
    .expect("drop schema");
    admin.close().await;
}
