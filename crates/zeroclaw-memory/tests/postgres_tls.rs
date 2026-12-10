//! Opt-in live transport coverage; see the PostgreSQL test section of
//! `docs/book/src/maintainers/ci-and-actions.md` for disposable services and inputs.

use postgres::Client;
use rustls::{ClientConfig, RootCertStore};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio_postgres_rustls::MakeRustlsConnect;
use zeroclaw_config::schema::{ActiveStorage, MemoryConfig, PostgresStorageConfig};
use zeroclaw_memory::{
    Memory, MemoryCategory, PostgresMemory, create_memory_with_storage_and_routes,
};

fn input(name: &str) -> String {
    std::env::var(name)
        .unwrap_or_else(|_| panic!("set {name} to run PostgreSQL TLS acceptance tests"))
}

fn admin(database_url: &str, ca_path: &Path) -> Client {
    let mut roots = RootCertStore::empty();
    let pem = std::fs::read(ca_path).unwrap();
    for certificate in rustls_pemfile::certs(&mut &pem[..]) {
        roots.add(certificate.unwrap()).unwrap();
    }
    let tls =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    let mut config: postgres::Config = database_url.parse().unwrap();
    config.application_name("zeroclaw_tls_test_admin");
    config.connect(MakeRustlsConnect::new(tls)).unwrap()
}

struct TestSchema {
    client: Client,
    name: String,
}

impl Drop for TestSchema {
    fn drop(&mut self) {
        self.client
            .batch_execute(&format!("DROP SCHEMA IF EXISTS {} CASCADE", self.name))
            .unwrap();
    }
}

#[test]
#[ignore = "requires disposable PostgreSQL TLS and plaintext services plus test CA inputs"]
fn postgres_memory_tls_factory_and_certificate_contract() {
    let tls_url = input("ZEROCLAW_TEST_POSTGRES_TLS_URL");
    let bad_host_url = input("ZEROCLAW_TEST_POSTGRES_TLS_BAD_HOST_URL");
    let plain_url = input("ZEROCLAW_TEST_POSTGRES_PLAIN_URL");
    let ca_path = input("ZEROCLAW_TEST_POSTGRES_CA_FILE");
    let bad_ca_path = input("ZEROCLAW_TEST_POSTGRES_BAD_CA_FILE");
    let trust_directory = tempfile::TempDir::new().unwrap();
    let active_ca = trust_directory.path().join("postgres-ca.pem");
    std::fs::copy(&ca_path, &active_ca).unwrap();
    let application = format!("zc_tls_{}", uuid::Uuid::new_v4().simple());
    let separator = if tls_url.contains('?') { '&' } else { '?' };
    let mut schema = TestSchema {
        client: admin(&tls_url, Path::new(&ca_path)),
        name: format!("zc_tls_{}", uuid::Uuid::new_v4().simple()),
    };
    let storage = PostgresStorageConfig {
        db_url: Some(format!(
            "{tls_url}{separator}application_name={application}"
        )),
        schema: schema.name.clone(),
        connect_timeout_secs: Some(5),
        tls_root_cert: Some(active_ca.to_str().unwrap().to_owned()),
        ..PostgresStorageConfig::default()
    };
    let workspace = tempfile::TempDir::new().unwrap();
    let memory_config = MemoryConfig {
        backend: "postgres.default".into(),
        hygiene_enabled: false,
        auto_hydrate: false,
        ..MemoryConfig::default()
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let memory = runtime.block_on(async {
        create_memory_with_storage_and_routes(
            &memory_config,
            &[],
            ActiveStorage::Postgres(&storage),
            workspace.path(),
            None,
            None,
        )
        .unwrap()
    });
    let encrypted: bool = schema.client.query_one(
        "SELECT ssl FROM pg_stat_ssl JOIN pg_stat_activity USING (pid) WHERE application_name = $1",
        &[&application],
    ).unwrap().get(0);
    assert!(
        encrypted,
        "the memory factory must use an encrypted connection"
    );
    runtime.block_on(async {
        memory
            .store(
                "tls_key",
                "persisted over TLS",
                MemoryCategory::Core,
                Some("tls_session"),
            )
            .await
            .unwrap();
        let saved = memory.get("tls_key").await.unwrap().unwrap();
        assert_eq!(saved.content, "persisted over TLS");
        assert_eq!(saved.session_id.as_deref(), Some("tls_session"));
        assert!(memory.health_check().await);
    });

    // Keep the factory-created backend alive while replacing its physical
    // connection. The first read can discover the closed socket; only a new
    // operation may reconnect, and TLS must remain enabled on that connection.
    let old_pid: i32 = schema
        .client
        .query_one(
            "SELECT pid FROM pg_stat_activity WHERE application_name = $1",
            &[&application],
        )
        .unwrap()
        .get(0);
    assert!(
        schema
            .client
            .query_one("SELECT pg_terminate_backend($1, 5000)", &[&old_pid])
            .unwrap()
            .get::<_, bool>(0)
    );
    let first_read = runtime.block_on(memory.get("tls_key"));
    let recovered = first_read
        .or_else(|_| runtime.block_on(memory.get("tls_key")))
        .expect("the same backend must recover its TLS connection")
        .unwrap();
    assert_eq!(recovered.content, "persisted over TLS");
    assert_eq!(recovered.session_id.as_deref(), Some("tls_session"));
    let connection = schema
        .client
        .query_one(
            "SELECT pid, ssl FROM pg_stat_ssl JOIN pg_stat_activity USING (pid) WHERE application_name = $1",
            &[&application],
        )
        .unwrap();
    let recovered_pid: i32 = connection.get(0);
    assert_ne!(recovered_pid, old_pid);
    assert!(connection.get::<_, bool>(1));
    runtime.block_on(async {
        memory
            .store(
                "tls_after_recovery",
                "written after reconnection",
                MemoryCategory::Core,
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            memory
                .get("tls_after_recovery")
                .await
                .unwrap()
                .unwrap()
                .content,
            "written after reconnection"
        );
    });

    // Reconnection must reload configured CA material. A stale ClientConfig or
    // a plaintext fallback would incorrectly allow these reads to succeed.
    std::fs::copy(&bad_ca_path, &active_ca).unwrap();
    assert!(
        schema
            .client
            .query_one("SELECT pg_terminate_backend($1, 5000)", &[&recovered_pid])
            .unwrap()
            .get::<_, bool>(0)
    );
    let first_failure = runtime
        .block_on(memory.get("tls_key"))
        .expect_err("a replacement CA must not trust the server's certificate");
    let second_failure = runtime
        .block_on(memory.get("tls_key"))
        .expect_err("recovery must not reuse stale trust or fall back to plaintext");
    let failures = format!("{first_failure:#}; {second_failure:#}").to_ascii_lowercase();
    assert!(
        failures.contains("certificate"),
        "at least one operation must attempt TLS and fail certificate verification: {failures}"
    );

    std::fs::copy(&ca_path, &active_ca).unwrap();
    let restored = runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match memory.get("tls_key").await {
                    Ok(Some(entry)) => break entry,
                    Ok(None) => panic!("the persisted TLS memory disappeared"),
                    Err(_) => tokio::time::sleep(Duration::from_millis(25)).await,
                }
            }
        })
        .await
        .expect("restoring the trusted CA must recover after the reconnection cooldown")
    });
    assert_eq!(restored.content, "persisted over TLS");
    let restored_connection = schema
        .client
        .query_one(
            "SELECT pid, ssl FROM pg_stat_ssl JOIN pg_stat_activity USING (pid) WHERE application_name = $1",
            &[&application],
        )
        .unwrap();
    assert_ne!(restored_connection.get::<_, i32>(0), recovered_pid);
    assert!(restored_connection.get::<_, bool>(1));
    drop(memory);

    let bad_ca = PostgresStorageConfig {
        tls_root_cert: Some(bad_ca_path),
        ..storage.clone()
    };
    assert!(PostgresMemory::from_storage("test", &bad_ca).is_err());
    let bad_host = PostgresStorageConfig {
        db_url: Some(bad_host_url),
        ..storage.clone()
    };
    assert!(PostgresMemory::from_storage("test", &bad_host).is_err());

    // Reopening also proves that TLS-backed writes reached PostgreSQL.
    let reopened = PostgresMemory::from_storage("test", &storage).unwrap();
    runtime.block_on(async {
        assert_eq!(
            reopened.get("tls_key").await.unwrap().unwrap().content,
            "persisted over TLS"
        );
        assert!(reopened.forget("tls_key").await.unwrap());
    });
    drop(reopened);
    drop(schema);

    // The second service has SSL disabled. Explicit plaintext must still work.
    let mut plain_schema = TestSchema {
        client: Client::connect(&plain_url, postgres::NoTls).unwrap(),
        name: format!("zc_plain_{}", uuid::Uuid::new_v4().simple()),
    };
    let plain_application = format!("zc_plain_{}", uuid::Uuid::new_v4().simple());
    let separator = if plain_url.contains('?') { '&' } else { '?' };
    let plaintext = PostgresStorageConfig {
        db_url: Some(format!(
            "{plain_url}{separator}application_name={plain_application}"
        )),
        schema: plain_schema.name.clone(),
        connect_timeout_secs: Some(5),
        ..PostgresStorageConfig::default()
    };
    let plain_memory = PostgresMemory::from_storage("plain", &plaintext).unwrap();
    assert!(!plain_schema.client.query_one(
        "SELECT ssl FROM pg_stat_ssl JOIN pg_stat_activity USING (pid) WHERE application_name = $1",
        &[&plain_application],
    ).unwrap().get::<_, bool>(0));
    assert!(runtime.block_on(plain_memory.health_check()));
    drop(plain_memory);
}
