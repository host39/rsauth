//! `SmtpMailer`: builds plain text and HTML alternatives from the configured sender, sends over
//! TLS with the hybrid post-quantum key exchange, refuses bad configuration without quoting the
//! URL, and only logs in development mode.

use std::sync::{Arc, Mutex};

use lettre::transport::smtp::client::{Certificate, CertificateStore, Tls, TlsParameters};
use rcgen::{CertifiedKey, generate_simple_self_signed};
use rsauth_core::testing::Fakes;
use rsauth_core::{AuthConfig, AuthMethod, ClientInfo, EmailAccounts, EmailConfig};
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::version::TLS13;
use rustls::{NamedGroup, ServerConfig};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use super::*;

const FROM: &str = "My App <no-reply@example.com>";
const JANE: &str = "jane@example.com";
const TEST_SECRET: &str = "Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0dJ5sGa";

/// A real sign-in mail, from email sign-in over the core's fakes.
async fn mail() -> Mail {
    let fakes = Fakes::new();
    let email = EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
        .new_accounts(EmailAccounts::Open)
        .product("Example")
        .build()
        .expect("valid");
    let config = AuthConfig::builder()
        .methods(vec![AuthMethod::Email])
        .email(email)
        .build()
        .expect("valid");
    let auth = rsauth_core::AuthService::new(fakes.ports(), config)
        .await
        .expect("starts");
    auth.email()
        .expect("email")
        .start(JANE, &ClientInfo::new(None, "test"))
        .expect("started")
        .send()
        .await
        .expect("delivered");
    fakes.mailer.last(JANE).expect("mailed")
}

/// What the test server saw: the negotiated key exchange group and every line the client sent.
#[derive(Default)]
struct Seen {
    group: Option<NamedGroup>,
    lines: Vec<String>,
}

/// An SMTP server behind TLS on the loopback host with a fresh self-signed certificate, TLS 1.3
/// only, offering just the key exchange `groups`, that says `250` (or `354` to `DATA`) to
/// everything. Returns its certificate (DER), its port, and what it saw.
async fn serve(groups: Vec<&'static dyn SupportedKxGroup>) -> (Vec<u8>, u16, Arc<Mutex<Seen>>) {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).expect("certificate");
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));
    let provider = CryptoProvider {
        kx_groups: groups,
        ..aws_lc_rs::default_provider()
    };
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&TLS13])
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key)
        .expect("server configuration");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let port = listener.local_addr().expect("address").port();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let seen = Arc::new(Mutex::new(Seen::default()));
    let record = seen.clone();
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("connection");
        let stream = acceptor.accept(socket).await.expect("handshake");
        let group = stream
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|group| group.name());
        record.lock().expect("lock").group = group;
        let mut stream = BufReader::new(stream);
        stream
            .write_all(b"220 127.0.0.1 ESMTP\r\n")
            .await
            .expect("greeting");
        let mut data = false;
        let mut line = String::new();
        while stream.read_line(&mut line).await.unwrap_or(0) > 0 {
            let text = line.trim_end().to_owned();
            record.lock().expect("lock").lines.push(text.clone());
            let answer: &[u8] = if data {
                if text == "." {
                    data = false;
                    b"250 queued\r\n"
                } else {
                    b""
                }
            } else if text.eq_ignore_ascii_case("DATA") {
                data = true;
                b"354 go ahead\r\n"
            } else if text.eq_ignore_ascii_case("QUIT") {
                b"221 bye\r\n"
            } else {
                b"250 ok\r\n"
            };
            stream.write_all(answer).await.expect("answer");
            if text.eq_ignore_ascii_case("QUIT") {
                break;
            }
            line.clear();
        }
    });
    (cert.der().to_vec(), port, seen)
}

/// A mailer whose transport trusts the test server's certificate.
fn mailer(der: Vec<u8>, port: u16) -> SmtpMailer {
    let tls = TlsParameters::builder("127.0.0.1".to_owned())
        .certificate_store(CertificateStore::None)
        .add_root_certificate(Certificate::from_der(der).expect("root"))
        .build_rustls()
        .expect("TLS parameters");
    let transport = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous("127.0.0.1")
        .port(port)
        .tls(Tls::Wrapper(tls))
        .timeout(Some(Duration::from_secs(5)))
        .build();
    SmtpMailer {
        transport: Some(transport),
        from: mailbox(FROM).expect("sender"),
        reply_to: mailbox("help@example.com"),
    }
}

/// Servers that offer only the hybrid group, and servers that list classical groups first,
/// both end up on `X25519MLKEM768`; the message carries both bodies, the sender, and the reply
/// address.
#[tokio::test]
async fn sends_over_hybrid_post_quantum_tls() {
    let mail = mail().await;
    let servers: [Vec<&'static dyn SupportedKxGroup>; 2] = [
        vec![kx_group::X25519MLKEM768],
        vec![
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::X25519MLKEM768,
        ],
    ];
    for groups in servers {
        let (der, port, seen) = serve(groups).await;
        let mailer = mailer(der, port);
        mailer.send(&mail).await.expect("sent");
        let seen = seen.lock().expect("lock");
        assert_eq!(seen.group, Some(NamedGroup::X25519MLKEM768));
        let all = seen.lines.join("\n");
        assert!(all.contains("MAIL FROM:<no-reply@example.com>"), "{all}");
        assert!(all.contains("RCPT TO:<jane@example.com>"), "{all}");
        assert!(all.contains("Reply-To: help@example.com"), "{all}");
        assert!(all.contains("multipart/alternative"), "{all}");
        assert!(all.contains("text/html"), "{all}");
    }
}

#[tokio::test]
async fn failures_are_internal_errors_without_the_url() {
    // Nothing listens on this port.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let port = listener.local_addr().expect("address").port();
    drop(listener);
    let config = SmtpConfig::builder(
        format!("smtps://user:hunter2-secret@127.0.0.1:{port}"),
        FROM,
    )
    .timeout(Duration::from_secs(2))
    .check(true)
    .build()
    .expect("valid");
    let error = SmtpMailer::start(&config).await.err().expect("refused");
    assert!(matches!(error, AuthError::Internal { .. }), "{error:?}");
    assert!(!format!("{error:?} {error}").contains("hunter2"));
    let mailer = SmtpMailer::new(&config).expect("built");
    let error = mailer.send(&mail().await).await.expect_err("not sent");
    assert!(!format!("{error:?} {error}").contains("hunter2"));
}

#[tokio::test]
async fn the_log_mode_sends_nothing() {
    let config = SmtpConfig::log(FROM).expect("valid");
    let mailer = SmtpMailer::start(&config).await.expect("built");
    assert!(mailer.transport.is_none());
    mailer.check().await.expect("nothing to check");
    mailer.send(&mail().await).await.expect("logged");
}
