/// Replace `xauth_<token>` secrets with a stable placeholder.
pub(crate) fn replace_xauth_tokens(input: &str) -> String {
    let prefix = "xauth_";
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find(prefix) {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + prefix.len()..];
        let tok_len = after
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric())
            .count();
        if tok_len > 0 {
            out.push_str("xauth_<TOK>");
            rest = &after[tok_len..];
        } else {
            out.push_str(prefix);
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// Replace `/home/<user>` path components with `/home/<USER>`.
pub(crate) fn replace_home_paths(input: &str) -> String {
    let prefix = "/home/";
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find(prefix) {
        out.push_str(&rest[..pos + prefix.len()]);
        let after = &rest[pos + prefix.len()..];
        let user_len = after
            .find(|c: char| c == '/' || c.is_whitespace() || c == '"' || c == '\'' || c == ':')
            .unwrap_or(after.len());
        if user_len > 0 {
            out.push_str("<USER>");
            rest = &after[user_len..];
        } else {
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// Truncate to at most `max_chars` Unicode scalar values.
pub(crate) fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        s.chars().take(max_chars).collect()
    }
}

/// Truncate to at most `max_bytes` bytes without splitting a UTF-8 character.
pub(crate) fn truncate_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_sanitizers_strip_secrets_and_preserve_utf8() {
        assert_eq!(
            replace_xauth_tokens("auth=xauth_AbC123 rest"),
            "auth=xauth_<TOK> rest"
        );
        assert_eq!(
            replace_home_paths("/home/alice/file /home/bob"),
            "/home/<USER>/file /home/<USER>"
        );
        assert_eq!(truncate_chars("aé🚀z", 3), "aé🚀");
        assert_eq!(truncate_bytes("aé", 2), "a");
    }
}
