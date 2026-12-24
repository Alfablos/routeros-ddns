//! How a client may connect to a server: verified HTTPS, unverified HTTPS or plain HTTP.
//!
//! The same policy applies to RouterOS and to DNS providers. `rosddns` builds two
//! independent values, one per connection, from two independent sets of options.
//! The library offers the checks; it never prints. Our own clients (RouterOS here,
//! the providers in `routeros_ddns_providers`) apply the policy in their
//! constructor, before any request. A user's provider may use these helpers too;
//! the library cannot see that provider's connections, so it cannot enforce them.
//!
//! | Endpoint | Policy | Result |
//! | --- | --- | --- |
//! | `https://` | [`TransportPolicy::Verified`] without CA | Certificate and hostname checks against the trusted roots. |
//! | `https://` | [`TransportPolicy::Verified`] with a CA file | The CA is added to the trusted roots; hostname checks stay. |
//! | `https://` | [`TransportPolicy::Unverified`] | Encrypted, but the server identity is not checked; warn. |
//! | `http://` | [`TransportPolicy::Http`] | No encryption; credentials travel in clear text; warn. |
//!
//! Every other combination is an error: an `http://` endpoint without
//! [`TransportPolicy::Http`], and [`TransportPolicy::Http`] with an `https://` endpoint.
//! See the [operator compatibility matrix](../../../operator-guide.html#routeros-transport-matrix).
//!
//! The same policy applies to a WebSocket endpoint, such as an external
//! database: `wss://` follows the `https://` rows and `ws://` the `http://` row
//! ([`TransportPolicy::validate_websocket_endpoint`]).
//!
//! # Trusted roots
//!
//! Every connection trusts the same roots, on every operating system:
//!
//! - the certificates of the root bundle, when the policy names one
//!   (`root_bundle`; `rosddns` sets it from `SSL_CERT_FILE`);
//! - otherwise the Mozilla roots built into the binary (`webpki-roots`);
//! - in both cases plus the certificates of the extra CA file (`ca_cert`).
//!
//! The operating system's certificate store is never read, so the result does
//! not depend on the host, and a binary in an empty `FROM scratch` image still
//! verifies public servers. The cost: a root installed only in the operating
//! system, such as a company CA on Windows, is not trusted unless it is given as
//! a CA file or in the bundle, and the operating system's revocation checks do
//! not apply. [`TransportPolicy::rustls_config`] builds the one rustls
//! configuration that the RouterOS client, the providers and the database
//! connection all use.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use secrecy::{ExposeSecret, SecretSlice};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use url::Url;

/// Exactly one transport mode applies; TLS exceptions cannot coexist with HTTP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportPolicy {
  /// Certificate and hostname checks against the trusted roots (see the module
  /// documentation), optionally extended by PEM certificates loaded at startup.
  Verified {
    /// PEM file whose certificates are added to the trusted roots.
    ca_cert: Option<PathBuf>,
    /// PEM bundle that replaces the Mozilla roots built into the binary;
    /// `None` keeps them. `rosddns` sets it from `SSL_CERT_FILE`.
    root_bundle: Option<PathBuf>,
  },
  /// HTTPS encryption without server certificate verification; never permits HTTP.
  Unverified,
  /// Explicit permission for a plain HTTP endpoint; cannot select an HTTPS endpoint.
  Http,
}

impl Default for TransportPolicy {
  fn default() -> Self {
    Self::Verified {
      ca_cert: None,
      root_bundle: None,
    }
  }
}

/// Why an endpoint, a policy or a CA file cannot be used.
///
/// Messages name no option and no endpoint value: the caller knows which
/// options produced the policy and adds them to its own message.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransportError {
  /// The endpoint is not an absolute `http://` or `https://` URL with a host
  /// and without credentials, query, or fragment.
  #[error(
    "the endpoint must be an absolute HTTP or HTTPS URL with a host and without credentials, query, or fragment"
  )]
  InvalidEndpoint,
  /// The endpoint is not an absolute `ws://` or `wss://` URL with a host and
  /// without credentials, query, or fragment.
  #[error(
    "the endpoint must be an absolute ws:// or wss:// URL with a host and without credentials, query, or fragment"
  )]
  InvalidWebSocketEndpoint,
  /// An `http://` or `ws://` endpoint needs [`TransportPolicy::Http`].
  #[error("a plain http:// or ws:// endpoint requires the explicit plain-transport permission")]
  HttpNotPermitted,
  /// [`TransportPolicy::Http`] was chosen for an `https://` or `wss://` endpoint.
  #[error("the plain-transport permission is only valid with an http:// or ws:// endpoint")]
  HttpPermissionWithHttps,
  /// The CA file could not be read.
  #[error("unable to read the CA certificate file: {0}")]
  CaUnreadable(String),
  /// The CA file holds no valid PEM certificate.
  #[error("the CA certificate file must contain PEM certificates")]
  CaInvalid,
  /// The root bundle could not be read.
  #[error("unable to read the root certificate bundle: {0}")]
  RootBundleUnreadable(String),
  /// The root bundle holds no valid PEM certificate.
  #[error("the root certificate bundle must contain PEM certificates")]
  RootBundleInvalid,
  /// The client certificate file or its key file could not be read.
  #[error("unable to read the client certificate or its key: {0}")]
  ClientIdentityUnreadable(String),
  /// The client certificate and key are not PEM, or do not belong together.
  #[error("the client certificate and its key must be a matching PEM pair")]
  ClientIdentityInvalid,
}

/// A client certificate and its private key, both PEM, for mutual TLS
/// ([`TransportPolicy::rustls_config_with_identity`]).
///
/// `Debug` shows neither.
#[derive(Clone)]
pub struct ClientIdentity {
  certificate: Vec<u8>,
  key: SecretSlice<u8>,
}

impl std::fmt::Debug for ClientIdentity {
  fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    formatter.write_str("ClientIdentity([REDACTED])")
  }
}

impl ClientIdentity {
  /// Read the two files and check that they hold a certificate and a key.
  pub fn read(certificate: &Path, key: &Path) -> Result<Self, TransportError> {
    let read = |path: &Path| {
      std::fs::read(path)
        .map_err(|error| TransportError::ClientIdentityUnreadable(error.kind().to_string()))
    };
    let identity = Self {
      certificate: read(certificate)?,
      key: read(key)?.into(),
    };
    identity.parse()?;
    Ok(identity)
  }

  /// The PEM certificate chain, for a client that takes PEM.
  #[must_use]
  pub fn certificate_pem(&self) -> &[u8] {
    &self.certificate
  }

  /// The PEM private key, for a client that takes PEM.
  #[must_use]
  pub fn key_pem(&self) -> &SecretSlice<u8> {
    &self.key
  }

  fn parse(
    &self,
  ) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), TransportError> {
    let chain: Vec<_> = CertificateDer::pem_slice_iter(&self.certificate)
      .collect::<Result<_, _>>()
      .map_err(|_| TransportError::ClientIdentityInvalid)?;
    let key = PrivateKeyDer::from_pem_slice(self.key.expose_secret())
      .map_err(|_| TransportError::ClientIdentityInvalid)?;
    if chain.is_empty() {
      return Err(TransportError::ClientIdentityInvalid);
    }
    Ok((chain, key))
  }
}

/// Make aws-lc-rs the TLS cryptography for this process, once.
///
/// rustls normally picks its cryptography from its enabled features. This
/// workspace links two: our HTTP clients use aws-lc-rs, and the embedded
/// SurrealDB engine brings `ring` through its object-store dependency. With
/// both present, rustls refuses to choose and the first TLS client panics.
/// Our clients call this before they build their connection; a provider that
/// builds its own rustls client should call it too. Later calls, and calls after
/// another default was installed, change nothing.
pub fn install_crypto_provider() {
  let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Returns `true` when an endpoint URL carries embedded credentials, a query
/// string, or a fragment, which could expose secrets in logs or stored errors.
fn has_forbidden_endpoint_parts(endpoint: &Url) -> bool {
  !endpoint.username().is_empty()
    || endpoint.password().is_some()
    || endpoint.query().is_some()
    || endpoint.fragment().is_some()
}

impl TransportPolicy {
  /// Check that this policy may be used with `endpoint` (the matrix above).
  ///
  /// Rejects endpoints with embedded credentials, a query string, or a
  /// fragment so secrets cannot appear in endpoint URLs or error messages.
  pub fn validate_endpoint(&self, endpoint: &Url) -> Result<(), TransportError> {
    if endpoint.host_str().is_none()
      || !matches!(endpoint.scheme(), "http" | "https")
      || has_forbidden_endpoint_parts(endpoint)
    {
      return Err(TransportError::InvalidEndpoint);
    }
    match (self, endpoint.scheme()) {
      (Self::Http, "http") | (Self::Verified { .. } | Self::Unverified, "https") => Ok(()),
      (Self::Http, _) => Err(TransportError::HttpPermissionWithHttps),
      _ => Err(TransportError::HttpNotPermitted),
    }
  }

  /// Check that this policy may be used with a WebSocket `endpoint`: `wss://`
  /// like `https://` and `ws://` like `http://` in the matrix above.
  ///
  /// Rejects endpoints with embedded credentials, a query string, or a
  /// fragment so secrets cannot appear in endpoint URLs or error messages.
  pub fn validate_websocket_endpoint(&self, endpoint: &Url) -> Result<(), TransportError> {
    if endpoint.host_str().is_none()
      || !matches!(endpoint.scheme(), "ws" | "wss")
      || has_forbidden_endpoint_parts(endpoint)
    {
      return Err(TransportError::InvalidWebSocketEndpoint);
    }
    match (self, endpoint.scheme()) {
      (Self::Http, "ws") | (Self::Verified { .. } | Self::Unverified, "wss") => Ok(()),
      (Self::Http, _) => Err(TransportError::HttpPermissionWithHttps),
      _ => Err(TransportError::HttpNotPermitted),
    }
  }

  /// The rustls client configuration for this policy, or `None` for
  /// [`TransportPolicy::Http`], which uses no TLS.
  ///
  /// [`TransportPolicy::Verified`] trusts [`TransportPolicy::trusted_roots`];
  /// hostname checks stay.
  /// [`TransportPolicy::Unverified`] accepts any server certificate but still
  /// checks the handshake signatures. Installs the process cryptography first
  /// ([`install_crypto_provider`]).
  pub fn rustls_config(&self) -> Result<Option<ClientConfig>, TransportError> {
    self.rustls_config_with_identity(None)
  }

  /// [`TransportPolicy::rustls_config`] that also presents `identity` to a
  /// server that asks for a client certificate (mutual TLS).
  pub fn rustls_config_with_identity(
    &self,
    identity: Option<&ClientIdentity>,
  ) -> Result<Option<ClientConfig>, TransportError> {
    install_crypto_provider();
    let builder = match self {
      Self::Http => return Ok(None),
      Self::Verified { .. } => {
        ClientConfig::builder().with_root_certificates(self.trusted_roots()?)
      }
      Self::Unverified => {
        let provider = CryptoProvider::get_default()
          .cloned()
          .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
        ClientConfig::builder()
          .dangerous()
          .with_custom_certificate_verifier(Arc::new(AnyServerCertificate(provider)))
      }
    };
    let Some(identity) = identity else {
      return Ok(Some(builder.with_no_client_auth()));
    };
    let (chain, key) = identity.parse()?;
    builder
      .with_client_auth_cert(chain, key)
      .map(Some)
      .map_err(|_| TransportError::ClientIdentityInvalid)
  }

  /// The certificates [`TransportPolicy::Verified`] trusts: the root bundle, or
  /// the Mozilla roots built into the binary without one, plus the certificates
  /// of the extra CA file. Empty for the other policies, which verify nothing.
  ///
  /// For a client that takes its roots and not a rustls configuration.
  pub fn trusted_roots(&self) -> Result<RootCertStore, TransportError> {
    let mut roots = RootCertStore::empty();
    let Self::Verified { root_bundle, .. } = self else {
      return Ok(roots);
    };
    match root_bundle {
      Some(path) => {
        let pem = std::fs::read(path)
          .map_err(|error| TransportError::RootBundleUnreadable(error.kind().to_string()))?;
        let mut added = 0;
        for certificate in CertificateDer::pem_slice_iter(&pem) {
          let certificate = certificate.map_err(|_| TransportError::RootBundleInvalid)?;
          // A system bundle can hold certificates rustls cannot use as a
          // root (an unsupported algorithm): skip them, as OpenSSL does.
          if roots.add(certificate).is_ok() {
            added += 1;
          }
        }
        if added == 0 {
          return Err(TransportError::RootBundleInvalid);
        }
      }
      None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    if let Some(pem) = self.ca_pem()? {
      let mut added = 0;
      for certificate in CertificateDer::pem_slice_iter(&pem) {
        let certificate = certificate.map_err(|_| TransportError::CaInvalid)?;
        roots
          .add(certificate)
          .map_err(|_| TransportError::CaInvalid)?;
        added += 1;
      }
      if added == 0 {
        return Err(TransportError::CaInvalid);
      }
    }
    Ok(roots)
  }

  /// This policy with `root_bundle` as the root bundle of
  /// [`TransportPolicy::Verified`]; the other policies verify nothing, so they
  /// stay as they are.
  #[must_use]
  pub fn with_root_bundle(self, root_bundle: Option<PathBuf>) -> Self {
    match self {
      Self::Verified { ca_cert, .. } => Self::Verified {
        ca_cert,
        root_bundle,
      },
      other => other,
    }
  }

  /// Startup warning for an insecure policy, or `None` for verified HTTPS.
  ///
  /// `peer` names the server, for example `RouterOS` or `The DNS provider API`.
  /// The library never prints; the caller decides where the warning goes.
  #[must_use]
  pub fn warning(&self, peer: &str) -> Option<String> {
    match self {
      Self::Verified { .. } => None,
      Self::Unverified => Some(format!(
        "{peer} TLS certificate verification is disabled. An attacker could impersonate the server."
      )),
      Self::Http => Some(format!(
        "{peer} uses plain HTTP. Credentials and responses are sent without TLS encryption."
      )),
    }
  }

  /// Read the PEM bytes of the extra CA file, if this policy has one.
  ///
  /// Only reads the file; the client turns the bytes into certificates and
  /// reports [`TransportError::CaInvalid`] when none is valid.
  pub fn ca_pem(&self) -> Result<Option<Vec<u8>>, TransportError> {
    match self {
      Self::Verified {
        ca_cert: Some(path),
        ..
      } => std::fs::read(path)
        .map(Some)
        .map_err(|error| TransportError::CaUnreadable(error.kind().to_string())),
      _ => Ok(None),
    }
  }
}

/// Certificate verifier of [`TransportPolicy::Unverified`]: any server
/// certificate is accepted, but the handshake signatures are still checked with
/// the provider's algorithms, so the peer must hold the certificate's key.
#[derive(Debug)]
struct AnyServerCertificate(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyServerCertificate {
  fn verify_server_cert(
    &self,
    _end_entity: &CertificateDer<'_>,
    _intermediates: &[CertificateDer<'_>],
    _server_name: &ServerName<'_>,
    _ocsp_response: &[u8],
    _now: UnixTime,
  ) -> Result<ServerCertVerified, rustls::Error> {
    Ok(ServerCertVerified::assertion())
  }

  fn verify_tls12_signature(
    &self,
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
  ) -> Result<HandshakeSignatureValid, rustls::Error> {
    verify_tls12_signature(
      message,
      cert,
      dss,
      &self.0.signature_verification_algorithms,
    )
  }

  fn verify_tls13_signature(
    &self,
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
  ) -> Result<HandshakeSignatureValid, rustls::Error> {
    verify_tls13_signature(
      message,
      cert,
      dss,
      &self.0.signature_verification_algorithms,
    )
  }

  fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
    self.0.signature_verification_algorithms.supported_schemes()
  }
}

#[cfg(test)]
mod tests {
  use super::{TransportError, TransportPolicy};
  use url::Url;

  #[test]
  fn websocket_endpoints_follow_the_https_and_http_rows() {
    let verified = TransportPolicy::default();
    let check = |policy: &TransportPolicy, endpoint: &str| {
      policy.validate_websocket_endpoint(&Url::parse(endpoint).unwrap())
    };
    assert_eq!(check(&verified, "wss://db.example:8000"), Ok(()));
    assert_eq!(
      check(&TransportPolicy::Unverified, "wss://db.example"),
      Ok(())
    );
    assert_eq!(check(&TransportPolicy::Http, "ws://127.0.0.1:8000"), Ok(()));
    assert_eq!(
      check(&verified, "ws://127.0.0.1:8000"),
      Err(TransportError::HttpNotPermitted)
    );
    assert_eq!(
      check(&TransportPolicy::Http, "wss://db.example"),
      Err(TransportError::HttpPermissionWithHttps)
    );
    for endpoint in [
      "https://db.example",
      "mem://",
      "wss://user:secret@db.example:8000",
      "wss://db.example:8000?token=secret",
      "wss://db.example:8000#frag-secret",
    ] {
      let error = check(&verified, endpoint).unwrap_err();
      assert_eq!(
        error,
        TransportError::InvalidWebSocketEndpoint,
        "{endpoint}"
      );
      let text = error.to_string();
      assert!(
        !text.contains("secret") && !text.contains("frag-secret"),
        "{text}"
      );
    }
  }

  #[test]
  fn http_endpoints_reject_credentials_query_and_fragment_without_echoing_them() {
    let verified = TransportPolicy::default();
    assert_eq!(
      verified.validate_endpoint(&Url::parse("https://router.example/rest").unwrap()),
      Ok(())
    );
    for endpoint in [
      "https://admin:secret@192.168.88.1",
      "https://admin@192.168.88.1",
      "https://:secret@192.168.88.1",
      "https://192.168.88.1?token=secret",
      "https://192.168.88.1#frag-secret",
    ] {
      let error = verified
        .validate_endpoint(&Url::parse(endpoint).unwrap())
        .unwrap_err();
      assert_eq!(error, TransportError::InvalidEndpoint, "{endpoint}");
      let text = error.to_string();
      for sensitive in ["admin", "secret", "token", "frag-secret", "192.168.88.1"] {
        assert!(
          !text.contains(sensitive),
          "{endpoint} leaked {sensitive} in {text}"
        );
      }
    }
  }

  #[test]
  fn only_tls_policies_build_a_rustls_configuration() {
    assert!(TransportPolicy::Http.rustls_config().unwrap().is_none());
    assert!(
      TransportPolicy::Unverified
        .rustls_config()
        .unwrap()
        .is_some()
    );
    assert!(
      TransportPolicy::default()
        .rustls_config()
        .unwrap()
        .is_some()
    );
    let unreadable = TransportPolicy::Verified {
      ca_cert: Some("/nonexistent/ca.pem".into()),
      root_bundle: None,
    };
    assert!(matches!(
      unreadable.rustls_config(),
      Err(TransportError::CaUnreadable(_))
    ));
  }
}
