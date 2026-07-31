#[path = "client_ip_parser.rs"]
mod parser;
#[path = "client_ip_policy.rs"]
mod policy;
#[cfg(test)]
#[path = "client_ip_tests.rs"]
mod tests;

pub use parser::{
    parse_canonical_ip, parse_trusted_cidrs, CanonicalIpError, IpCidr, IpCidrParseError,
};
pub use policy::{
    ClientIpConfig, ClientIpConfigError, ClientIpMode, CLIENT_IP_MODE_LOCAL_DEVELOPMENT,
    CLIENT_IP_MODE_TRUSTED_HEADER,
};
