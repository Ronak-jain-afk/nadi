use serde::{Deserialize, Serialize};

use crate::correlator::BlameReport;
use crate::error::{NadiError, Result};
use crate::traits::{ExplainerPrompt, LlmClient};

pub const DEFAULT_LLM_URL: &str = "http://localhost:8080/v1/chat/completions";
pub const DEFAULT_LLM_MODEL: &str = "local";
pub const MAX_CONTEXT_TOKENS: usize = 1100;
pub const MAX_COMPLETION_TOKENS: u32 = 256;
pub const TOTAL_TOKEN_CEILING: usize = 1500;
pub const REQUEST_TIMEOUT_SECS: u64 = 15;
pub const MAX_FAILED_UNITS: usize = 5;
pub const MAX_ERROR_LINES: usize = 8;
pub const MAX_SUSPECTS: usize = 5;
pub const MAX_ERROR_LINE_CHARS: usize = 160;

pub const SYSTEM_PROMPT: &str = "You are Nadi, a concise Linux recovery assistant for Arch-based rolling releases. Explain the likely root cause from the deterministic blame data below in <= 5 short plain-text bullets suitable for a raw TTY. Never suggest partial upgrades (e.g. pacman -Sy pkg). Prefer the shown atomic rollback or Btrfs snapshot command.";

#[derive(Debug, Clone)]
pub struct LlmConfig {
    pub url: String,
    pub model: String,
    pub timeout_secs: u64,
}

impl LlmConfig {
    pub fn from_env_and_args(url_arg: Option<&str>, model_arg: Option<&str>) -> Self {
        let url = url_arg
            .filter(|s| !s.trim().is_empty())
            .map(ToString::to_string)
            .or_else(|| {
                std::env::var("NADI_LLM_URL")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })
            .unwrap_or_else(|| DEFAULT_LLM_URL.to_string());
        let model = model_arg
            .filter(|s| !s.trim().is_empty())
            .map(ToString::to_string)
            .or_else(|| {
                std::env::var("NADI_LLM_MODEL")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })
            .unwrap_or_else(|| DEFAULT_LLM_MODEL.to_string());
        Self {
            url,
            model,
            timeout_secs: REQUEST_TIMEOUT_SECS,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChatCompletionRequest {
    pub model: String,
    pub temperature: f32,
    pub max_tokens: u32,
    pub messages: Vec<ChatMessage>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ChatCompletionResponse {
    pub choices: Vec<ChatChoice>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ChatChoice {
    pub message: ChatResponseMessage,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ChatResponseMessage {
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExplainOutcome {
    Explanation(String),
    Unavailable(String),
}

/// Token estimator specified in `PLAN.md` Section 6.2.
pub fn estimate_tokens(s: &str) -> usize {
    (s.len() as f32 / 3.5).ceil() as usize
}

/// Sanitize text before sending it to an OpenAI-compatible local endpoint.
///
/// Strips `_HOSTNAME`, `_MACHINE_ID`, `xauth_*` tokens, and replaces `/home/<user>`
/// paths with `/home/<USER>`.
pub fn sanitize_for_llm(input: &str) -> String {
    let mut out = strip_kv_token(input, "_HOSTNAME=");
    out = strip_kv_token(&out, "_MACHINE_ID=");
    out = replace_xauth_tokens(&out);
    out = replace_home_paths(&out);
    out
}

/// Build a strictly bounded OpenAI-compatible explainer prompt (`< 1,500` tokens total).
pub fn build_prompt(report: &BlameReport, rollback_badge: Option<&str>) -> ExplainerPrompt {
    let header_lines = vec![
        format!("Health: {}", report.health_status.as_str()),
        format!("Kernel: {}", sanitize_for_llm(&report.kernel_version)),
        format!("Baseline: {}", report.baseline_source.as_str()),
        format!(
            "Rollback: {}",
            rollback_badge.unwrap_or("run 'nadi rollback' to check")
        ),
    ];

    let unit_lines: Vec<String> = report
        .failed_units
        .iter()
        .take(MAX_FAILED_UNITS)
        .map(|u| {
            let kind = if u.is_user { "user" } else { "sys" };
            format!("- [{kind}] {}", sanitize_for_llm(&u.unit))
        })
        .collect();

    let mut error_lines: Vec<String> = report
        .new_errors
        .iter()
        .take(MAX_ERROR_LINES)
        .map(|e| {
            let src = e
                .unit_name
                .as_deref()
                .or(e.syslog_identifier.as_deref())
                .unwrap_or("-");
            let sanitized = sanitize_for_llm(&e.raw_excerpt);
            let clipped = truncate_chars(&sanitized, MAX_ERROR_LINE_CHARS);
            format!("- [p{}] {src}: {clipped}", e.priority)
        })
        .collect();

    let mut suspect_lines: Vec<String> = report
        .suspects
        .iter()
        .take(MAX_SUSPECTS)
        .map(|s| {
            let reasons: Vec<&str> = s.reasons.iter().map(|r| r.code.as_str()).collect();
            format!(
                "- {} ({} -> {}) score={} [{}] reasons={}",
                s.package_name,
                s.old_version.as_deref().unwrap_or("?"),
                s.new_version.as_deref().unwrap_or("?"),
                s.score,
                s.confidence.as_str(),
                reasons.join(",")
            )
        })
        .collect();

    let system_tokens = estimate_tokens(SYSTEM_PROMPT);
    let max_user_budget = TOTAL_TOKEN_CEILING
        .saturating_sub(system_tokens + MAX_COMPLETION_TOKENS as usize)
        .min(MAX_CONTEXT_TOKENS);

    // Drop lowest-ranked error lines first, then lowest-ranked suspects, until within budget.
    let mut user = render_user_context(&header_lines, &unit_lines, &error_lines, &suspect_lines);
    while estimate_tokens(&user) > max_user_budget && !error_lines.is_empty() {
        error_lines.pop();
        user = render_user_context(&header_lines, &unit_lines, &error_lines, &suspect_lines);
    }
    while estimate_tokens(&user) > max_user_budget && !suspect_lines.is_empty() {
        suspect_lines.pop();
        user = render_user_context(&header_lines, &unit_lines, &error_lines, &suspect_lines);
    }
    if estimate_tokens(&user) > max_user_budget {
        let max_bytes = (max_user_budget as f32 * 3.5).floor() as usize;
        user = truncate_bytes(&user, max_bytes);
    }

    ExplainerPrompt {
        system: SYSTEM_PROMPT.to_string(),
        user,
        max_tokens: MAX_COMPLETION_TOKENS,
    }
}

/// Build the OpenAI-compatible JSON request body from an [`ExplainerPrompt`].
pub fn build_request(model: &str, prompt: &ExplainerPrompt) -> ChatCompletionRequest {
    ChatCompletionRequest {
        model: model.to_string(),
        temperature: 0.1,
        max_tokens: prompt.max_tokens,
        messages: vec![
            ChatMessage {
                role: "system".to_string(),
                content: prompt.system.clone(),
            },
            ChatMessage {
                role: "user".to_string(),
                content: prompt.user.clone(),
            },
        ],
    }
}

/// Parse an OpenAI-compatible chat completion JSON response.
pub fn parse_chat_completion_response(json_str: &str) -> Result<String> {
    let parsed: ChatCompletionResponse = serde_json::from_str(json_str)?;
    let content = parsed
        .choices
        .first()
        .map(|c| c.message.content.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| NadiError::Config("LLM response contained no completion text".into()))?;
    Ok(content)
}

/// Run explanation via `client` with graceful offline fallback (never fails CLI exit code).
pub fn explain_with_fallback(
    client: &dyn LlmClient,
    url: &str,
    report: &BlameReport,
    rollback_badge: Option<&str>,
) -> ExplainOutcome {
    let prompt = build_prompt(report, rollback_badge);
    match client.explain(&prompt) {
        Ok(text) => ExplainOutcome::Explanation(text),
        Err(err) => ExplainOutcome::Unavailable(format!(
            "[info] Local LLM unavailable at {url} ({err}). Showing deterministic analysis only."
        )),
    }
}

/// Blocking OpenAI-compatible HTTP client (uses `ureq` when `llm` feature is enabled).
#[derive(Debug, Clone)]
pub struct HttpLlmClient {
    config: LlmConfig,
}

impl HttpLlmClient {
    pub fn new(config: LlmConfig) -> Self {
        Self { config }
    }

    pub fn url(&self) -> &str {
        &self.config.url
    }
}

#[cfg(feature = "llm")]
impl LlmClient for HttpLlmClient {
    fn explain(&self, prompt: &ExplainerPrompt) -> Result<String> {
        use std::time::Duration;

        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(self.config.timeout_secs)))
            .timeout_connect(Some(Duration::from_secs(3)))
            .build()
            .new_agent();

        let payload = build_request(&self.config.model, prompt);
        let mut resp = agent
            .post(&self.config.url)
            .send_json(&payload)
            .map_err(|e| NadiError::Config(e.to_string()))?;

        let parsed: ChatCompletionResponse = resp
            .body_mut()
            .read_json()
            .map_err(|e| NadiError::Config(e.to_string()))?;

        parsed
            .choices
            .first()
            .map(|c| c.message.content.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| NadiError::Config("LLM response contained no completion text".into()))
    }
}

#[cfg(not(feature = "llm"))]
impl LlmClient for HttpLlmClient {
    fn explain(&self, _prompt: &ExplainerPrompt) -> Result<String> {
        Err(NadiError::Config(
            "compiled without optional 'llm' feature".into(),
        ))
    }
}

fn render_user_context(
    header_lines: &[String],
    unit_lines: &[String],
    error_lines: &[String],
    suspect_lines: &[String],
) -> String {
    let mut parts = Vec::new();
    parts.push(header_lines.join("\n"));

    if !unit_lines.is_empty() {
        parts.push(format!("\nFailed Units:\n{}", unit_lines.join("\n")));
    }
    if !error_lines.is_empty() {
        parts.push(format!("\nNew Errors:\n{}", error_lines.join("\n")));
    }
    if !suspect_lines.is_empty() {
        parts.push(format!("\nRanked Suspects:\n{}", suspect_lines.join("\n")));
    }

    parts.join("\n")
}

fn strip_kv_token(input: &str, key_eq: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find(key_eq) {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + key_eq.len()..];
        let val_len = after
            .find(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == ',')
            .unwrap_or(after.len());
        rest = &after[val_len..];
    }
    out.push_str(rest);
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn replace_xauth_tokens(input: &str) -> String {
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

fn replace_home_paths(input: &str) -> String {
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

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        s.chars().take(max_chars).collect()
    }
}

fn truncate_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}
