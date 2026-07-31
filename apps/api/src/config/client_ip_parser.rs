use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct IpCidr {
    network: IpAddr,
    prefix_length: u8,
}

impl IpCidr {
    pub fn parse(raw: &str) -> Result<Self, IpCidrParseError> {
        raw.parse()
    }

    pub const fn network(self) -> IpAddr {
        self.network
    }

    pub const fn prefix_length(self) -> u8 {
        self.prefix_length
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let normalized_ip = normalize_ip(ip);
        match (self.network, normalized_ip) {
            (IpAddr::V4(network), IpAddr::V4(ip)) => {
                mask_v4(u32::from(network), self.prefix_length)
                    == mask_v4(u32::from(ip), self.prefix_length)
            }
            (IpAddr::V6(network), IpAddr::V6(ip)) => {
                mask_v6(u128::from(network), self.prefix_length)
                    == mask_v6(u128::from(ip), self.prefix_length)
            }
            _ => false,
        }
    }
}

impl FromStr for IpCidr {
    type Err = IpCidrParseError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        if raw.is_empty() || raw.trim() != raw || raw.contains(',') {
            return Err(IpCidrParseError::InvalidFormat {
                value: raw.to_string(),
            });
        }

        let mut parts = raw.split('/');
        let ip_text = parts
            .next()
            .ok_or_else(|| IpCidrParseError::InvalidFormat {
                value: raw.to_string(),
            })?;
        let prefix_text = parts
            .next()
            .ok_or_else(|| IpCidrParseError::InvalidFormat {
                value: raw.to_string(),
            })?;
        if parts.next().is_some() || prefix_text.is_empty() {
            return Err(IpCidrParseError::InvalidFormat {
                value: raw.to_string(),
            });
        }

        let original_ip = IpAddr::from_str(ip_text).map_err(|_| IpCidrParseError::InvalidIp {
            value: ip_text.to_string(),
        })?;
        let normalized_ip = normalize_ip(original_ip);
        if normalized_ip.is_unspecified() {
            return Err(IpCidrParseError::UnspecifiedIp {
                value: ip_text.to_string(),
            });
        }

        let prefix = prefix_text
            .parse::<u8>()
            .map_err(|_| IpCidrParseError::InvalidPrefix {
                value: prefix_text.to_string(),
            })?;
        let (prefix_length, max_prefix) = match original_ip {
            IpAddr::V4(_) => (prefix, 32),
            IpAddr::V6(ip) if ip.to_ipv4().is_some() => {
                if prefix < 96 {
                    return Err(IpCidrParseError::MappedPrefix {
                        value: prefix_text.to_string(),
                    });
                }
                (prefix - 96, 32)
            }
            IpAddr::V6(_) => (prefix, 128),
        };

        if prefix_length > max_prefix {
            return Err(IpCidrParseError::InvalidPrefix {
                value: prefix_text.to_string(),
            });
        }

        if prefix_length == 0 {
            return Err(IpCidrParseError::InvalidPrefix {
                value: prefix_text.to_string(),
            });
        }

        let network = match normalized_ip {
            IpAddr::V4(ip) => IpAddr::V4(Ipv4Addr::from(mask_v4(u32::from(ip), prefix_length))),
            IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from(mask_v6(u128::from(ip), prefix_length))),
        };

        Ok(Self {
            network,
            prefix_length,
        })
    }
}

impl TryFrom<String> for IpCidr {
    type Error = IpCidrParseError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IpCidrParseError {
    #[error("CIDR must contain exactly one IP/prefix pair: {value:?}")]
    InvalidFormat { value: String },
    #[error("CIDR contains an invalid IP address: {value:?}")]
    InvalidIp { value: String },
    #[error("CIDR contains an unspecified IP address: {value:?}")]
    UnspecifiedIp { value: String },
    #[error("CIDR contains an invalid prefix length: {value:?}")]
    InvalidPrefix { value: String },
    #[error("IPv4-mapped IPv6 CIDRs must use a prefix of at least 96: {value:?}")]
    MappedPrefix { value: String },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CanonicalIpError {
    #[error("IP address is empty")]
    Empty,
    #[error("IP address must not have surrounding whitespace")]
    SurroundingWhitespace,
    #[error("IP address must contain exactly one literal")]
    MultipleValues,
    #[error("IP address is malformed")]
    Malformed,
    #[error("IP address must not be unspecified")]
    Unspecified,
}

pub fn parse_canonical_ip(raw: &str) -> Result<IpAddr, CanonicalIpError> {
    if raw.is_empty() {
        return Err(CanonicalIpError::Empty);
    }
    if raw.trim() != raw {
        return Err(CanonicalIpError::SurroundingWhitespace);
    }
    if raw.contains(',') {
        return Err(CanonicalIpError::MultipleValues);
    }

    let ip = IpAddr::from_str(raw).map_err(|_| CanonicalIpError::Malformed)?;
    let normalized = normalize_ip(ip);
    if normalized.is_unspecified() {
        return Err(CanonicalIpError::Unspecified);
    }
    Ok(normalized)
}

pub fn parse_trusted_cidrs(raw: &str) -> Result<Vec<IpCidr>, IpCidrParseError> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }

    raw.split(',')
        .map(str::trim)
        .map(|entry| {
            if entry.is_empty() {
                return Err(IpCidrParseError::InvalidFormat {
                    value: raw.to_string(),
                });
            }
            IpCidr::parse(entry)
        })
        .collect()
}

pub(crate) fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(ip) => IpAddr::V4(ip),
        IpAddr::V6(ip) => match ip.to_ipv4() {
            Some(ip) => IpAddr::V4(ip),
            None => IpAddr::V6(ip),
        },
    }
}

fn mask_v4(value: u32, prefix_length: u8) -> u32 {
    if prefix_length == 0 {
        0
    } else {
        value & (u32::MAX << (32 - u32::from(prefix_length)))
    }
}

fn mask_v6(value: u128, prefix_length: u8) -> u128 {
    if prefix_length == 0 {
        0
    } else {
        value & (u128::MAX << (128 - u32::from(prefix_length)))
    }
}
