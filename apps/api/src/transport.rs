use std::{env, ffi::OsString, path::PathBuf};

use anyhow::{bail, Context};
use axum_server::tls_rustls::RustlsConfig;

const TLS_CERT_FILE_ENV: &str = "AUTH_API_TLS_CERT_FILE";
const TLS_KEY_FILE_ENV: &str = "AUTH_API_TLS_KEY_FILE";

#[derive(Debug, PartialEq, Eq)]
enum TlsFiles {
    Disabled,
    Enabled {
        certificate: PathBuf,
        private_key: PathBuf,
    },
}

fn resolve_tls_files(
    app_env: &str,
    certificate: Option<OsString>,
    private_key: Option<OsString>,
) -> anyhow::Result<TlsFiles> {
    let certificate = certificate
        .map(|value| {
            value
                .into_string()
                .map_err(|_| anyhow::anyhow!("{TLS_CERT_FILE_ENV} must be valid UTF-8"))
        })
        .transpose()?;
    let private_key = private_key
        .map(|value| {
            value
                .into_string()
                .map_err(|_| anyhow::anyhow!("{TLS_KEY_FILE_ENV} must be valid UTF-8"))
        })
        .transpose()?;

    match (certificate, private_key) {
        (Some(certificate), Some(private_key))
            if !certificate.trim().is_empty() && !private_key.trim().is_empty() =>
        {
            Ok(TlsFiles::Enabled {
                certificate: PathBuf::from(certificate),
                private_key: PathBuf::from(private_key),
            })
        }
        (None, None) if app_env != "production" => Ok(TlsFiles::Disabled),
        (None, None) => {
            bail!("{TLS_CERT_FILE_ENV} and {TLS_KEY_FILE_ENV} are required in production")
        }
        _ => bail!("{TLS_CERT_FILE_ENV} and {TLS_KEY_FILE_ENV} must be configured together"),
    }
}

pub(super) async fn load_tls_config(app_env: &str) -> anyhow::Result<Option<RustlsConfig>> {
    let certificate = env::var_os(TLS_CERT_FILE_ENV);
    let private_key = env::var_os(TLS_KEY_FILE_ENV);

    match resolve_tls_files(app_env, certificate, private_key)? {
        TlsFiles::Disabled => Ok(None),
        TlsFiles::Enabled {
            certificate,
            private_key,
        } => {
            let config = RustlsConfig::from_pem_file(&certificate, &private_key)
                .await
                .context("failed to load TLS certificate chain and matching private key")?;
            Ok(Some(config))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{resolve_tls_files, TlsFiles};
    use std::path::PathBuf;

    #[test]
    fn tls_file_pair_is_optional_outside_production() {
        assert_eq!(
            resolve_tls_files("development", None, None).unwrap(),
            TlsFiles::Disabled
        );
        assert_eq!(
            resolve_tls_files("staging", None, None).unwrap(),
            TlsFiles::Disabled
        );
    }

    #[test]
    fn tls_file_pair_enables_tls_outside_production() {
        let result = resolve_tls_files(
            "staging",
            Some("/run/secrets/api-chain.pem".into()),
            Some("/run/secrets/api-key.pem".into()),
        )
        .unwrap();

        assert_eq!(
            result,
            TlsFiles::Enabled {
                certificate: PathBuf::from("/run/secrets/api-chain.pem"),
                private_key: PathBuf::from("/run/secrets/api-key.pem"),
            }
        );
    }

    #[test]
    fn production_requires_both_tls_files() {
        assert!(resolve_tls_files("production", None, None).is_err());
        assert!(resolve_tls_files("production", Some("chain.pem".into()), None).is_err());
        assert!(resolve_tls_files("production", None, Some("key.pem".into())).is_err());
    }

    #[test]
    fn partial_or_blank_tls_file_pairs_are_rejected() {
        assert!(resolve_tls_files("development", Some("chain.pem".into()), None).is_err());
        assert!(resolve_tls_files("staging", Some(" ".into()), Some("key.pem".into())).is_err());
        assert!(resolve_tls_files("production", Some("".into()), Some("key.pem".into())).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn non_unicode_tls_file_paths_are_rejected() {
        use std::os::unix::ffi::OsStringExt;

        let invalid_path = std::ffi::OsString::from_vec(vec![0xff]);
        assert!(resolve_tls_files("development", Some(invalid_path), None).is_err());
    }
}
