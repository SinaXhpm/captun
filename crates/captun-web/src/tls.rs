//! HTTPS for listening beyond this computer. The certificate is made on first
//! start (self-signed, for "localhost", the names given and this computer's
//! addresses) and kept in the data folder, so a browser told to trust it once
//! keeps trusting it. Its key is readable by this program's account alone.

use std::{
    fs,
    io::{self, Write},
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
};

use anyhow::Context;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::TlsAcceptor;
use tracing::info;

const CERT: &str = "https-certificate.der";
const KEY: &str = "https-key.der";

/// The acceptor for HTTPS listeners, with the kept certificate or a new one.
pub(crate) fn acceptor(dir: &Path, listen: &[SocketAddr], hostnames: &[String]) -> anyhow::Result<TlsAcceptor> {
    let (cert, key) = match (fs::read(dir.join(CERT)), fs::read(dir.join(KEY))) {
        (Ok(cert), Ok(key)) => (cert, key),
        _ => {
            let names = names(listen, hostnames);
            let made = rcgen::generate_simple_self_signed(names.clone()).context("cannot make the HTTPS certificate")?;
            let cert = made.cert.der().to_vec();
            let key = made.signing_key.serialize_der();
            write_private(&dir.join(KEY), &key).context("cannot save the HTTPS key")?;
            fs::write(dir.join(CERT), &cert).context("cannot save the HTTPS certificate")?;
            info!(names = ?names, "made an HTTPS certificate for the web version");
            (cert, key)
        }
    };
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("no TLS versions")?
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(cert)], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)))
        .context("the kept HTTPS certificate cannot be used; delete it to have a new one made")?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// What the certificate is for: "localhost", the names given, the addresses
/// listened on, and for a listener on every address, this computer's own.
fn names(listen: &[SocketAddr], hostnames: &[String]) -> Vec<String> {
    let mut names = vec!["localhost".to_string()];
    names.extend(hostnames.iter().cloned());
    let mut ips: Vec<IpAddr> = listen.iter().map(SocketAddr::ip).filter(|ip| !ip.is_unspecified()).collect();
    if listen.iter().any(|a| a.ip().is_unspecified()) {
        for adapter in captun_platform::iface::list().into_iter().filter(|a| !a.loopback) {
            ips.extend(adapter.ipv4.into_iter().map(IpAddr::V4));
            ips.extend(adapter.ipv6.into_iter().map(IpAddr::V6));
        }
    }
    for ip in ips {
        let text = ip.to_string();
        if !names.contains(&text) {
            names.push(text);
        }
    }
    names
}

fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_certificate_is_made_once_and_kept() {
        let dir = std::env::temp_dir().join(format!("captun-web-tls-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let listen: Vec<SocketAddr> = vec!["192.0.2.5:7373".parse().unwrap()];
        acceptor(&dir, &listen, &["captun.lan".into()]).unwrap();
        let first = fs::read(dir.join(CERT)).unwrap();
        acceptor(&dir, &listen, &[]).unwrap();
        assert_eq!(first, fs::read(dir.join(CERT)).unwrap(), "kept, not made again");
        assert_eq!(names(&listen, &["captun.lan".into()]), ["localhost", "captun.lan", "192.0.2.5"]);
        fs::remove_dir_all(dir).unwrap();
    }
}
