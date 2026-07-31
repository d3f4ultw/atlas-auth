#![cfg(test)]

use std::fmt::Debug;
use std::net::{IpAddr, Ipv4Addr};

use super::*;

fn cidr(raw: &str) -> IpCidr {
    must(IpCidr::parse(raw))
}

fn must<T, E: Debug>(result: Result<T, E>) -> T {
    match result {
        Ok(value) => value,
        Err(error) => panic!("unexpected test error: {error:?}"),
    }
}

#[test]
fn real_client_ip_parser_accepts_and_normalizes_literals() {
    // Given: native IPv4, native IPv6, and an IPv4-mapped IPv6 literal.
    let ipv4 = must(parse_canonical_ip("192.0.2.7"));
    let ipv6 = must(parse_canonical_ip("2001:0db8:0:0:0:0:0:7"));
    let mapped = must(parse_canonical_ip("::ffff:192.0.2.7"));

    // When: the parser returns canonical typed addresses.
    // Then: native values remain their family and mapped IPv6 becomes IPv4.
    assert_eq!(ipv4, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)));
    assert_eq!(ipv6.to_string(), "2001:db8::7");
    assert_eq!(mapped, ipv4);
}

#[test]
fn real_client_ip_parser_rejects_empty_whitespace_multi_value_invalid_and_unspecified() {
    // Given: values that cannot identify one usable client address.
    let invalid_values = [
        "",
        " 192.0.2.7",
        "192.0.2.7 ",
        "192.0.2.7,198.51.100.8",
        "not-an-ip",
        "0.0.0.0",
        "::",
        "::ffff:0.0.0.0",
    ];

    // When/Then: every ambiguous or unusable literal is rejected.
    for value in invalid_values {
        assert!(
            parse_canonical_ip(value).is_err(),
            "unexpectedly accepted {value:?}"
        );
    }
}

#[test]
fn real_client_ip_cidr_membership_handles_ipv4_ipv6_and_mapped_input() {
    // Given: trusted IPv4 and IPv6 networks.
    let ipv4_cidr = cidr("192.0.2.0/24");
    let ipv6_cidr = cidr("2001:db8::/32");

    // When/Then: hits, misses, and mapped IPv4 inputs are evaluated canonically.
    assert!(ipv4_cidr.contains(must("192.0.2.7".parse())));
    assert!(ipv4_cidr.contains(must("::ffff:192.0.2.7".parse())));
    assert!(!ipv4_cidr.contains(must("198.51.100.7".parse())));
    assert!(ipv6_cidr.contains(must("2001:db8:1::7".parse())));
    assert!(!ipv6_cidr.contains(must("2001:db9::7".parse())));
}

#[test]
fn real_client_ip_cidr_parser_accepts_trimmed_lists_and_rejects_ambiguous_entries() {
    // Given: a comma-separated environment value with list whitespace.
    let parsed = must(parse_trusted_cidrs(" 192.0.2.0/24, 2001:db8::/32 "));

    // When/Then: entries are typed and normalized, while blank list entries fail.
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].network().to_string(), "192.0.2.0");
    assert!(parse_trusted_cidrs("192.0.2.0/24,").is_err());
    assert!(parse_trusted_cidrs("192.0.2.0/24, ,2001:db8::/32").is_err());
}

#[test]
fn real_client_ip_config_enforces_explicit_mode_and_cidr_requirements() {
    // Given: local development and trusted-header configurations.
    let local = ClientIpConfig::from_env_values("local-development", "", "development");
    let trusted =
        ClientIpConfig::from_env_values("trusted-header", "10.0.0.0/8,2001:db8::/32", "production");

    // When/Then: only explicit local development may omit trusted CIDRs.
    assert_eq!(must(local).mode, ClientIpMode::LocalDevelopment);
    assert!(trusted.is_ok());
    assert!(matches!(
        ClientIpConfig::from_env_values("trusted-header", "", "production"),
        Err(ClientIpConfigError::EmptyTrustedCidrs)
    ));
    assert!(matches!(
        ClientIpConfig::from_env_values("local-development", "", "staging"),
        Err(ClientIpConfigError::LocalDevelopmentOutsideDevelopment { .. })
    ));
    assert!(matches!(
        ClientIpConfig::from_env_values("unexpected", "", "development"),
        Err(ClientIpConfigError::InvalidMode { .. })
    ));
}

#[test]
fn real_client_ip_config_trust_decision_matches_typed_cidr_membership() {
    // Given: a trusted-header policy with one trusted BFF range.
    let config = must(ClientIpConfig::from_env_values(
        "trusted-header",
        "10.0.0.0/8",
        "production",
    ));

    // When/Then: only peers in that range are trusted.
    assert!(config.trusts_peer(must("10.2.3.4".parse())));
    assert!(!config.trusts_peer(must("192.0.2.4".parse())));
    assert_eq!(config.trusted_cidrs[0].prefix_length(), 8);
}

#[test]
fn trusted_cidr_zero_prefix_is_rejected() {
    // Given: native IPv4 /0, native IPv6 /0, and mapped IPv6 /96 (normalizes to /0).
    // When: IpCidr::parse rejects each as an invalid prefix.
    // Then: every zero-prefix variant is rejected with InvalidPrefix.
    assert!(matches!(
        IpCidr::parse("192.0.2.1/0"),
        Err(IpCidrParseError::InvalidPrefix { .. })
    ));
    assert!(matches!(
        IpCidr::parse("2001:db8::1/0"),
        Err(IpCidrParseError::InvalidPrefix { .. })
    ));
    assert!(matches!(
        IpCidr::parse("::ffff:192.0.2.1/96"),
        Err(IpCidrParseError::InvalidPrefix { .. })
    ));
}

#[test]
fn trusted_cidr_normal_prefixes_still_accepted() {
    // Given: IPv4 /24 and IPv6 /32 with safe prefix lengths.
    // When: IpCidr::parse processes each.
    // Then: both parse successfully.
    assert!(IpCidr::parse("203.0.113.5/24").is_ok());
    assert!(IpCidr::parse("2001:db8::/32").is_ok());
}
