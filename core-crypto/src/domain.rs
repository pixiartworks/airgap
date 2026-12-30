use std::net::IpAddr;

use url::{Host, Url};

use crate::error::{Result, VaultError};

/// Extracts and normalizes a domain, `localhost`, or IP address from a URL or host string.
///
/// - `localhost` (with or without scheme/port) normalizes to `"localhost"`.
/// - IPv4/IPv6 hosts normalize to the bare IP string (e.g. `"192.168.1.1"`, `"::1"`).
/// - Standard domains normalize to their registrable eTLD+1 via the embedded Public Suffix List.
pub fn normalize_domain(input: &str) -> Result<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(VaultError::InvalidDomain("empty input".to_string()));
    }

    // Handle bare IPv6 literals without brackets (e.g. "::1") before URL parsing.
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }

    let parsed = if trimmed.contains("://") {
        Url::parse(trimmed)
    } else {
        Url::parse(&format!("https://{trimmed}"))
    }
    .map_err(|e| VaultError::InvalidDomain(format!("{input}: {e}")))?;

    let host = parsed
        .host()
        .ok_or_else(|| VaultError::InvalidDomain(format!("missing host in {input}")))?;

    match host {
        Host::Ipv4(ip) => Ok(ip.to_string()),
        Host::Ipv6(ip) => Ok(ip.to_string()),
        Host::Domain(raw_domain) => {
            let domain = raw_domain.trim_end_matches('.').to_ascii_lowercase();
            if domain.is_empty() {
                return Err(VaultError::InvalidDomain(format!("empty host in {input}")));
            }
            if domain == "localhost" {
                return Ok("localhost".to_string());
            }

            let psl_domain = psl::domain(domain.as_bytes())
                .ok_or_else(|| VaultError::InvalidDomain(format!("unrecognized domain: {domain}")))?;

            if !psl_domain.suffix().is_known() {
                return Err(VaultError::InvalidDomain(format!(
                    "unknown public suffix for domain: {domain}"
                )));
            }

            std::str::from_utf8(psl_domain.as_bytes())
                .map(|s| s.to_string())
                .map_err(|_| VaultError::InvalidDomain("non-UTF8 domain".to_string()))
        }
    }
}

/// Returns `true` iff `candidate_url_or_host` normalizes to the exact same eTLD+1,
/// `localhost`, or IP address as `stored_domain`.
pub fn domains_match(stored_domain: &str, candidate_url_or_host: &str) -> bool {
    let Ok(expected) = normalize_domain(stored_domain) else {
        return false;
    };
    let Ok(actual) = normalize_domain(candidate_url_or_host) else {
        return false;
    };
    expected == actual
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_standard_domains_and_subdomains() {
        assert_eq!(
            normalize_domain("https://login.github.com/session").unwrap(),
            "github.com"
        );
        assert_eq!(
            normalize_domain("APP.EXAMPLE.CO.UK:8443/path").unwrap(),
            "example.co.uk"
        );
    }

    #[test]
    fn rejects_phishing_lookalikes() {
        assert!(domains_match("github.com", "https://login.github.com/login"));
        assert!(!domains_match("github.com", "https://github.com.evil.com/login"));
    }

    #[test]
    fn normalizes_localhost() {
        assert_eq!(normalize_domain("http://localhost:3000").unwrap(), "localhost");
        assert_eq!(normalize_domain("localhost").unwrap(), "localhost");
        assert!(domains_match("localhost", "http://localhost:8080/dashboard"));
        assert!(!domains_match("localhost", "https://localhost.evil.com"));
    }

    #[test]
    fn normalizes_ipv4_and_ipv6() {
        assert_eq!(
            normalize_domain("http://192.168.1.1:8080/admin").unwrap(),
            "192.168.1.1"
        );
        assert_eq!(normalize_domain("192.168.1.1").unwrap(), "192.168.1.1");
        assert_eq!(normalize_domain("http://[::1]:8080/").unwrap(), "::1");
        assert_eq!(normalize_domain("::1").unwrap(), "::1");

        assert!(domains_match("192.168.1.1", "https://192.168.1.1:443/login"));
        assert!(!domains_match("192.168.1.1", "http://192.168.1.2:443/login"));
    }
}
