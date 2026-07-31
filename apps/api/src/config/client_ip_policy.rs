use std::net::IpAddr;

use serde::Deserialize;

use super::parser::{parse_trusted_cidrs, IpCidr, IpCidrParseError};

pub const CLIENT_IP_MODE_LOCAL_DEVELOPMENT: &str = "local-development";
pub const CLIENT_IP_MODE_TRUSTED_HEADER: &str = "trusted-header";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum ClientIpMode {
    #[serde(rename = "local-development")]
    LocalDevelopment,
    #[serde(rename = "trusted-header")]
    TrustedHeader,
}

impl ClientIpMode {
    pub fn parse(raw: &str) -> Result<Self, ClientIpConfigError> {
        match raw.trim() {
            CLIENT_IP_MODE_LOCAL_DEVELOPMENT | "local_development" => Ok(Self::LocalDevelopment),
            CLIENT_IP_MODE_TRUSTED_HEADER | "trusted_header" => Ok(Self::TrustedHeader),
            value => Err(ClientIpConfigError::InvalidMode {
                value: value.to_string(),
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ClientIpConfig {
    pub mode: ClientIpMode,
    pub trusted_cidrs: Vec<IpCidr>,
}

impl ClientIpConfig {
    pub fn from_env_values(
        mode_raw: &str,
        trusted_cidrs_raw: &str,
        app_env: &str,
    ) -> Result<Self, ClientIpConfigError> {
        let mode = ClientIpMode::parse(mode_raw)?;
        let trusted_cidrs = parse_trusted_cidrs(trusted_cidrs_raw)
            .map_err(|source| ClientIpConfigError::InvalidCidr { source })?;
        let config = Self {
            mode,
            trusted_cidrs,
        };
        config.validate_for_environment(app_env)?;
        Ok(config)
    }

    pub fn local_development() -> Self {
        Self {
            mode: ClientIpMode::LocalDevelopment,
            trusted_cidrs: Vec::new(),
        }
    }

    pub fn trusted_header(trusted_cidrs: Vec<IpCidr>) -> Self {
        Self {
            mode: ClientIpMode::TrustedHeader,
            trusted_cidrs,
        }
    }

    pub fn validate_for_environment(&self, app_env: &str) -> Result<(), ClientIpConfigError> {
        match self.mode {
            ClientIpMode::LocalDevelopment if app_env == "development" => Ok(()),
            ClientIpMode::LocalDevelopment => {
                Err(ClientIpConfigError::LocalDevelopmentOutsideDevelopment {
                    app_env: app_env.to_string(),
                })
            }
            ClientIpMode::TrustedHeader if self.trusted_cidrs.is_empty() => {
                Err(ClientIpConfigError::EmptyTrustedCidrs)
            }
            ClientIpMode::TrustedHeader => Ok(()),
        }
    }

    pub fn trusts_peer(&self, peer: IpAddr) -> bool {
        self.trusted_cidrs.iter().any(|cidr| cidr.contains(peer))
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ClientIpConfigError {
    #[error("unknown client IP mode {value:?}; expected local-development or trusted-header")]
    InvalidMode { value: String },
    #[error("invalid trusted CIDR: {source}")]
    InvalidCidr { source: IpCidrParseError },
    #[error("trusted-header mode requires at least one trusted CIDR")]
    EmptyTrustedCidrs,
    #[error("local-development mode is only valid when APP_ENV=development (got {app_env:?})")]
    LocalDevelopmentOutsideDevelopment { app_env: String },
}
