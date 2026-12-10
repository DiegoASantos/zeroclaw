//! PostgreSQL transport construction. The URL remains the owner of `sslmode`.

use anyhow::{Context, Result, ensure};
use postgres::{Client, NoTls, config::SslMode};
use rustls::{ClientConfig, RootCertStore};
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;
use tokio_postgres_rustls::MakeRustlsConnect;

/// Open a connection without running schema initialization or migrations.
///
/// The caller must run this synchronous client outside the Tokio runtime. Keep
/// TLS negotiation in the PostgreSQL driver: retrying a failed handshake with
/// `NoTls` would turn certificate failures into a plaintext downgrade.
pub(super) fn connect_postgres(
    config: &postgres::Config,
    root_cert: Option<&Path>,
) -> Result<Client> {
    if config.get_ssl_mode() == SslMode::Disable {
        return config
            .connect(NoTls)
            .context("failed to connect to PostgreSQL memory backend");
    }

    let tls = MakeRustlsConnect::new(tls_config(root_cert)?);
    config
        .connect(tls)
        .context("failed to connect to PostgreSQL memory backend")
}

fn tls_config(root_cert: Option<&Path>) -> Result<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    if let Some(path) = root_cert {
        let file =
            File::open(path).context("failed to open PostgreSQL TLS root certificate file")?;
        let mut pem = BufReader::new(file);
        let mut certificates = 0;
        for certificate in rustls_pemfile::certs(&mut pem) {
            let certificate = certificate.context("invalid PostgreSQL TLS root certificate PEM")?;
            roots
                .add(certificate)
                .context("invalid PostgreSQL TLS root certificate")?;
            certificates += 1;
        }
        ensure!(
            certificates > 0,
            "PostgreSQL TLS root certificate file contains no certificates"
        );
    }

    // Select the workspace's ring provider explicitly; another dependency may
    // enable a second provider without installing a process-wide default.
    Ok(
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .context("failed to configure PostgreSQL TLS protocol versions")?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, SocketAddr, TcpListener};
    use std::thread::JoinHandle;
    use std::time::Duration;

    struct TestServer {
        address: SocketAddr,
        thread: JoinHandle<bool>,
        root: tempfile::NamedTempFile,
    }

    impl TestServer {
        fn start(tls: bool) -> Self {
            let ca_key = KeyPair::generate().unwrap();
            let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
            let ca = ca_params.self_signed(&ca_key).unwrap();
            let mut root = tempfile::NamedTempFile::new().unwrap();
            root.write_all(ca.pem().as_bytes()).unwrap();

            let key = KeyPair::generate().unwrap();
            let certificate = CertificateParams::new(vec!["localhost".into()])
                .unwrap()
                .signed_by(&key, &ca, &ca_key)
                .unwrap();
            let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();

            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let address = listener.local_addr().unwrap();
            let thread = std::thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                socket
                    .set_write_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut header = [0; 8];
                if socket.read_exact(&mut header).is_err() {
                    return false;
                }
                // PostgreSQL SSLRequest, not an authentication or SQL mock.
                if header == [0, 0, 0, 8, 4, 210, 22, 47] {
                    socket.write_all(if tls { b"S" } else { b"N" }).unwrap();
                    if tls {
                        let connection =
                            rustls::ServerConnection::new(Arc::new(server_config)).unwrap();
                        let mut stream = rustls::StreamOwned::new(connection, socket);
                        return finish_startup(&mut stream, None).is_ok();
                    }
                    finish_startup(&mut socket, None).is_ok()
                } else {
                    finish_startup(&mut socket, Some(header)).is_ok()
                }
            });
            Self {
                address,
                thread,
                root,
            }
        }

        fn config(&self, mode: SslMode, hostname: &str) -> postgres::Config {
            let mut config = postgres::Config::new();
            config
                .host(hostname)
                .hostaddr(Ipv4Addr::LOCALHOST.into())
                .port(self.address.port())
                .user("test")
                .dbname("test")
                .ssl_mode(mode)
                .connect_timeout(Duration::from_secs(5));
            config
        }
    }

    // Complete just enough of the PostgreSQL startup protocol for Client::connect.
    // The security behavior under test is the real driver/rustls handshake.
    fn finish_startup<S: Read + Write>(
        stream: &mut S,
        prefix: Option<[u8; 8]>,
    ) -> std::io::Result<()> {
        let mut length = [0; 4];
        let already_read = if let Some(prefix) = prefix {
            length.copy_from_slice(&prefix[..4]);
            8
        } else {
            stream.read_exact(&mut length)?;
            4
        };
        let length = u32::from_be_bytes(length) as usize;
        if !(already_read..=4096).contains(&length) {
            return Err(std::io::Error::other("invalid startup length"));
        }
        stream.read_exact(&mut vec![0; length - already_read])?;
        // AuthenticationOk, then ReadyForQuery (idle).
        stream.write_all(b"R\0\0\0\x08\0\0\0\0Z\0\0\0\x05I")?;
        stream.flush()?;
        // The client sends Terminate when dropped. Holding the server open until
        // then avoids racing startup success with an immediate socket close.
        let mut terminate = [0; 5];
        stream.read_exact(&mut terminate)
    }

    #[test]
    fn tls_accepts_trusted_certificate_and_matching_hostname() {
        let server = TestServer::start(true);
        let client = connect_postgres(
            &server.config(SslMode::Require, "localhost"),
            Some(server.root.path()),
        )
        .unwrap();
        drop(client);
        assert!(server.thread.join().unwrap());
    }

    #[test]
    fn tls_rejects_untrusted_certificate_even_when_preferred() {
        for mode in [SslMode::Require, SslMode::Prefer] {
            let server = TestServer::start(true);
            assert!(connect_postgres(&server.config(mode, "localhost"), None).is_err());
            assert!(!server.thread.join().unwrap());
        }
    }

    #[test]
    fn tls_rejects_hostname_mismatch_even_when_preferred() {
        for mode in [SslMode::Require, SslMode::Prefer] {
            let server = TestServer::start(true);
            assert!(
                connect_postgres(&server.config(mode, "127.0.0.1"), Some(server.root.path()),)
                    .is_err()
            );
            assert!(!server.thread.join().unwrap());
        }
    }

    #[test]
    fn require_rejects_server_without_tls() {
        let server = TestServer::start(false);
        assert!(connect_postgres(&server.config(SslMode::Require, "localhost"), None).is_err());
        assert!(!server.thread.join().unwrap());
    }

    #[test]
    fn prefer_accepts_server_without_tls() {
        let server = TestServer::start(false);
        let client = connect_postgres(&server.config(SslMode::Prefer, "localhost"), None).unwrap();
        drop(client);
        assert!(server.thread.join().unwrap());
    }

    #[test]
    fn disable_uses_plaintext_without_loading_tls_roots() {
        let server = TestServer::start(false);
        let client = connect_postgres(
            &server.config(SslMode::Disable, "localhost"),
            Some(Path::new("/nonexistent/postgresql-test-root.pem")),
        )
        .unwrap();
        drop(client);
        assert!(server.thread.join().unwrap());
    }

    #[test]
    fn configured_root_bundle_must_contain_valid_certificates() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        assert!(tls_config(Some(file.path())).is_err());
        file.write_all(b"-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----\n")
            .unwrap();
        assert!(tls_config(Some(file.path())).is_err());
    }
}
