use nadi::correlator::{BlameReport, SuspectResult};
use nadi::db::{
    BaselineSource, BlameReason, BootErrorRecord, Confidence, HealthStatus, NoiseScope,
    PackageAction,
};
use nadi::error::{NadiError, Result};
use nadi::llm::{
    build_prompt, build_request, estimate_tokens, explain_with_fallback,
    parse_chat_completion_response, sanitize_for_llm, ExplainOutcome, HttpLlmClient, LlmConfig,
    MAX_COMPLETION_TOKENS, MAX_CONTEXT_TOKENS, TOTAL_TOKEN_CEILING,
};
use nadi::traits::{ExplainerPrompt, FailedUnit, LlmClient};

struct MockOkLlm {
    response: String,
}

impl LlmClient for MockOkLlm {
    fn explain(&self, prompt: &ExplainerPrompt) -> Result<String> {
        assert_eq!(prompt.max_tokens, MAX_COMPLETION_TOKENS);
        assert!(estimate_tokens(&prompt.user) <= MAX_CONTEXT_TOKENS);
        Ok(self.response.clone())
    }
}

struct MockOfflineLlm;

impl LlmClient for MockOfflineLlm {
    fn explain(&self, _prompt: &ExplainerPrompt) -> Result<String> {
        Err(NadiError::Config("connection refused".into()))
    }
}

fn sample_large_report() -> BlameReport {
    let mut new_errors = Vec::new();
    for i in 0..20 {
        new_errors.push(BootErrorRecord {
            id: i,
            boot_snapshot_id: 1,
            fingerprint: format!("fp-{i}"),
            occurrences: 3,
            priority: 3,
            is_new: true,
            raw_excerpt: format!(
                "_HOSTNAME=secretbox _MACHINE_ID=0123456789abcdef /home/alice/.local/share/xauth_AbC123 error #{i} {}",
                "X".repeat(300)
            ),
            scope: NoiseScope::UserUnit,
            unit_name: Some("pipewire.service".into()),
            exe_path: Some("/usr/bin/pipewire".into()),
            syslog_identifier: Some("pipewire".into()),
            normalized_message: "pipewire error".into(),
        });
    }

    let mut suspects = Vec::new();
    for i in 0..8 {
        suspects.push(SuspectResult {
            transaction_id: Some(1),
            tx_completed_at: "2026-12-23T10:00:00Z".into(),
            package_name: format!("pkg-{i}"),
            action: PackageAction::Upgraded,
            old_version: Some("1.0-1".into()),
            new_version: Some("1.1-1".into()),
            score: 100 - (i * 5),
            confidence: Confidence::High,
            critical_class: true,
            reasons: vec![BlameReason {
                code: "DIRECT_EXE_OWNER".into(),
                points: 45,
                detail: "owns failing exe".into(),
            }],
        });
    }

    BlameReport {
        boot_id: "boot-llm-test".into(),
        kernel_version: "7.3.9-1-cachyos".into(),
        health_status: HealthStatus::Regressed,
        baseline_source: BaselineSource::DbHistory,
        failed_units: vec![FailedUnit {
            unit: "pipewire-pulse.service".into(),
            load: "loaded".into(),
            active: "failed".into(),
            sub: "failed".into(),
            description: "PipeWire PulseAudio".into(),
            is_user: true,
        }],
        new_errors,
        suspects,
        persisted: false,
        window_tx_count: 1,
    }
}

#[test]
fn sanitize_for_llm_strips_host_machine_xauth_and_home_user() {
    let raw = "_HOSTNAME=my-laptop _MACHINE_ID=deadbeef123456 auth=/home/ronak/.Xauthority xauth_9ZzQa1 failed";
    let cleaned = sanitize_for_llm(raw);

    assert!(!cleaned.contains("my-laptop"));
    assert!(!cleaned.contains("deadbeef123456"));
    assert!(!cleaned.contains("/home/ronak"));
    assert!(cleaned.contains("/home/<USER>/.Xauthority"));
    assert!(cleaned.contains("xauth_<TOK>"));
    assert!(!cleaned.contains("xauth_9ZzQa1"));
}

#[test]
fn build_prompt_enforces_strict_token_budget_and_sanitizes() {
    let report = sample_large_report();
    let prompt = build_prompt(&report, Some("[CO-DOWNGRADE]"));

    let total_tokens = estimate_tokens(&prompt.system)
        + estimate_tokens(&prompt.user)
        + prompt.max_tokens as usize;
    assert!(
        total_tokens <= TOTAL_TOKEN_CEILING,
        "expected total tokens <= {TOTAL_TOKEN_CEILING}, got {total_tokens}"
    );
    assert!(estimate_tokens(&prompt.user) <= MAX_CONTEXT_TOKENS);
    assert!(!prompt.user.contains("secretbox"));
    assert!(!prompt.user.contains("/home/alice"));
    assert!(prompt.user.contains("/home/<USER>"));
    assert!(prompt.user.contains("xauth_<TOK>"));
    assert!(prompt.user.contains("[CO-DOWNGRADE]"));

    let req = build_request("local", &prompt);
    assert_eq!(req.model, "local");
    assert_eq!(req.max_tokens, 256);
    assert_eq!(req.messages.len(), 2);
    assert_eq!(req.messages[0].role, "system");
    assert_eq!(req.messages[1].role, "user");
}

#[test]
fn parse_chat_completion_response_extracts_first_choice() {
    let payload = r#"{
        "id": "chatcmpl-123",
        "choices": [
            {
                "index": 0,
                "message": { "role": "assistant", "content": "- pipewire likely broke audio.\n- Run the atomic rollback command." }
            }
        ]
    }"#;
    let text = parse_chat_completion_response(payload).unwrap();
    assert!(text.contains("pipewire likely broke audio"));
    assert!(parse_chat_completion_response(r#"{"choices":[]}"#).is_err());
}

#[test]
fn explain_with_fallback_handles_success_and_offline_gracefully() {
    let report = sample_large_report();

    let ok = explain_with_fallback(
        &MockOkLlm {
            response: "- Roll back pipewire group atomically.".into(),
        },
        "http://localhost:8080/v1/chat/completions",
        &report,
        Some("[CO-DOWNGRADE]"),
    );
    assert_eq!(
        ok,
        ExplainOutcome::Explanation("- Roll back pipewire group atomically.".into())
    );

    let offline = explain_with_fallback(
        &MockOfflineLlm,
        "http://localhost:8080/v1/chat/completions",
        &report,
        None,
    );
    match offline {
        ExplainOutcome::Unavailable(msg) => {
            assert!(msg.starts_with(
                "[info] Local LLM unavailable at http://localhost:8080/v1/chat/completions"
            ));
            assert!(msg.contains("Showing deterministic analysis only."));
        }
        other => panic!("expected Unavailable, got {other:?}"),
    }

    // Exercise HttpLlmClient against an unreachable local port (fast-fails cleanly).
    let cfg = LlmConfig {
        url: "http://127.0.0.1:1/v1/chat/completions".into(),
        model: "local".into(),
        timeout_secs: 2,
    };
    let client = HttpLlmClient::new(cfg.clone());
    match explain_with_fallback(&client, &cfg.url, &report, None) {
        ExplainOutcome::Unavailable(msg) => {
            assert!(msg.contains("Local LLM unavailable"));
        }
        other => panic!("expected Unavailable on closed port, got {other:?}"),
    }
}

#[test]
fn build_prompt_budget_is_enforced_for_multibyte_utf8_content() {
    let mut report = sample_large_report();
    report.failed_units = vec![FailedUnit {
        unit: "失败🚀服务-".repeat(300),
        load: "loaded".into(),
        active: "failed".into(),
        sub: "failed".into(),
        description: "multi-byte failure".into(),
        is_user: true,
    }];
    report.new_errors[0].raw_excerpt = "错误🚀原因 ".repeat(200);
    report.suspects[0].package_name = "软件包🚀名称".repeat(100);

    let prompt = build_prompt(&report, Some("[CO-DOWNGRADE]"));
    let total_tokens = estimate_tokens(&prompt.system)
        + estimate_tokens(&prompt.user)
        + prompt.max_tokens as usize;
    assert!(
        total_tokens <= TOTAL_TOKEN_CEILING,
        "multi-byte prompt exceeded budget: {total_tokens} > {TOTAL_TOKEN_CEILING}"
    );
    assert!(estimate_tokens(&prompt.user) <= MAX_CONTEXT_TOKENS);
    let max_user_bytes = (MAX_CONTEXT_TOKENS as f32 * 3.5).floor() as usize;
    assert!(
        prompt.user.len() <= max_user_bytes,
        "prompt user bytes {} exceed {max_user_bytes}",
        prompt.user.len()
    );
    assert!(prompt.user.contains("[CO-DOWNGRADE]"));
    // String::from_utf8 is guaranteed for String; verify truncation did not leave broken chars.
    assert!(std::str::from_utf8(prompt.user.as_bytes()).is_ok());
}
