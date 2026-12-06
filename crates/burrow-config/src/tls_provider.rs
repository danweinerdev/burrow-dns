//! The one rustls crypto provider used everywhere (PRD › Layout: rustls with
//! the *ring* provider).

use rustls::crypto::CryptoProvider;

/// The *ring* crypto provider. Every rustls client and server configuration in
/// the workspace, and every key load, is built from this, so the provider is
/// chosen in exactly one place.
///
/// rustls 0.23.48 deprecates `rustls::crypto::ring::default_provider` because
/// *ring* has no post-quantum key exchange. The provider itself is unchanged
/// and still maintained in rustls 0.23; its replacement, the `rustls-ring`
/// crate, exists only for the unreleased rustls 0.24 (`0.24.0-dev.*`). Until
/// that ships, this is the single place that uses the deprecated
/// constructor. It uses `expect`, not `allow`: once the deprecation is gone the
/// unfulfilled expectation fails clippy (`-D warnings`), so the allowance is
/// revisited rather than left behind.
#[expect(
    deprecated,
    reason = "ring is the chosen provider; its rustls 0.23 constructor is deprecated \
              with no non-deprecated ring equivalent until rustls 0.24 (rustls-ring)"
)]
pub fn tls_provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}
