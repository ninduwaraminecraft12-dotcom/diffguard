//! Shannon entropy computation and secret redaction utilities.

/// Computes the base-2 Shannon entropy (bits per byte) of `input`.
pub fn shannon_entropy(input: &str) -> f64 {
    let bytes = input.as_bytes();
    if bytes.len() <= 1 {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Counts how many distinct ASCII character classes appear in `token`:
/// lowercase, uppercase, digits, and punctuation/symbols.
pub fn char_class_diversity(token: &str) -> usize {
    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    let mut has_symbol = false;
    for b in token.bytes() {
        match b {
            b'a'..=b'z' => has_lower = true,
            b'A'..=b'Z' => has_upper = true,
            b'0'..=b'9' => has_digit = true,
            _ => has_symbol = true,
        }
    }
    (has_lower as usize) + (has_upper as usize) + (has_digit as usize) + (has_symbol as usize)
}

/// Returns true if `value` looks like an innocuous placeholder, template expression, or path
/// rather than a real hardcoded credential.
pub fn is_placeholder_or_non_secret(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.len() < 20 {
        return true;
    }
    // Reject strings with spaces, URLs, or template interpolations
    if trimmed.contains(' ')
        || trimmed.contains("${")
        || trimmed.contains("{{")
        || trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with('/')
    {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    const SAFE_MARKERS: &[&str] = &[
        "your_",
        "your-",
        "example",
        "placeholder",
        "changeme",
        "replace_me",
        "replace-me",
        "dummy",
        "sample",
        "mock_",
        "fake_",
        "test_key",
        "test-key",
        "xxxx",
        "00000000",
        "12345678",
        "abcdef",
        "<api",
        "<secret",
        "<token",
    ];
    SAFE_MARKERS.iter().any(|marker| lower.contains(marker))
}

/// Redacts a secret token inside a line snippet so reports never leak raw credentials.
pub fn redact_line_token(line: &str, token: &str) -> String {
    let trimmed_line = line.trim();
    if token.len() <= 8 {
        return trimmed_line.replace(token, "[REDACTED]");
    }
    let prefix_len = 6.min(token.len() / 3);
    let suffix_len = 3.min(token.len() / 4);
    let prefix = &token[..prefix_len];
    let suffix = &token[token.len() - suffix_len..];
    let mask = format!("{prefix}***REDACTED***{suffix}");
    trimmed_line.replace(token, &mask)
}
