//! Non-interactive ACP environment authentication selection and harness login remedies.
use se_config::config_policy::harness::InvocationSettings;
use se_types::SeError;
use std::ffi::OsString;

fn forwarded_env_value(settings: &InvocationSettings, key: &str) -> Option<OsString> {
    if let Some((_, value)) = settings
        .values
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(key))
    {
        return Some(OsString::from(value));
    }
    let configured = settings
        .environment
        .iter()
        .find(|name| name.eq_ignore_ascii_case(key))?;
    std::env::var_os(configured)
}

fn env_non_empty(settings: &InvocationSettings, key: &str) -> bool {
    forwarded_env_value(settings, key).is_some_and(|value| !value.is_empty())
}

fn env_truthy(settings: &InvocationSettings, key: &str) -> bool {
    forwarded_env_value(settings, key)
        .and_then(|value| value.into_string().ok())
        .is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
}

/// Choose a non-interactive ACP `authenticate` method backed by the harness's
/// explicitly forwarded environment. Explicit `AGY_ADC_AUTH=true` takes priority
/// over `GEMINI_API_KEY`; ambient `GOOGLE_CLOUD_*` variables alone never trigger
/// ADC authentication. For Grok Build, `XAI_API_KEY` selects `"xai.api_key"`
/// when the agent advertises `"xai.api_key"` or `"grok.com"` (Grok omits
/// `"xai.api_key"` unless an API base URL override is passed). Never triggers
/// interactive browser or terminal login flows.
pub(super) fn select_env_auth_method(
    advertised: &[String],
    settings: &InvocationSettings,
) -> crate::acp::OpenAuth<'static> {
    let has = |id: &str| advertised.iter().any(|a| a == id);
    if has("agent-platform") && env_truthy(settings, "AGY_ADC_AUTH") {
        return crate::acp::OpenAuth::Advertised("agent-platform");
    }
    if has("gemini-api-key") && env_non_empty(settings, "GEMINI_API_KEY") {
        return crate::acp::OpenAuth::Advertised("gemini-api-key");
    }
    if env_non_empty(settings, "XAI_API_KEY") {
        if has("xai.api_key") {
            return crate::acp::OpenAuth::Advertised("xai.api_key");
        }
        if has("grok.com") {
            return crate::acp::OpenAuth::AllowUnadvertised("xai.api_key");
        }
    }
    crate::acp::OpenAuth::None
}

pub(super) fn open_auth_remedy(
    harness: Option<&str>,
    advertised: &[String],
    forwarded_env: &[String],
) -> Option<&'static str> {
    let has = |id: &str| advertised.iter().any(|a| a == id);
    if harness == Some("antigravity")
        || (has("oauth-personal") && has("gemini-api-key") && has("agent-platform"))
    {
        Some(
            "Sign in to Antigravity with `agy login` (or `agy acp --login` over SSH) in your own terminal, or set GEMINI_API_KEY (or AGY_ADC_AUTH=true with GOOGLE_CLOUD_PROJECT and GOOGLE_CLOUD_LOCATION) and restart the host, then retry launch.",
        )
    } else if harness == Some("grok") || has("grok.com") || has("xai.api_key") {
        Some(
            "Sign in to Grok with `grok login` in your own terminal, or set XAI_API_KEY and restart the host, then retry launch.",
        )
    } else if harness == Some("hermes") || has("hermes-setup") {
        Some(
            "Configure a provider for Hermes with `hermes model` (or `hermes acp --setup`) in your own terminal, or set OPENROUTER_API_KEY, ANTHROPIC_API_KEY, or OPENAI_API_KEY (or another provider key forwarded in [harnesses.hermes].environment) and restart the host, then retry launch.",
        )
    } else if harness == Some("muse") || has("muse-login") {
        Some(
            "Sign in to Muse Code with `muse login` (or `muse auth set --api-key-stdin`) in your own terminal, or set META_API_KEY and restart the host, then retry launch.",
        )
    } else if harness == Some("omp") {
        Some(
            "Sign in to Oh My Pi with `omp login` (or `omp setup`) in your own terminal, or set ANTHROPIC_API_KEY, ANTHROPIC_OAUTH_TOKEN, OPENAI_API_KEY, GEMINI_API_KEY, OPENROUTER_API_KEY, XAI_API_KEY, or DEEPSEEK_API_KEY (or another provider key forwarded in [harnesses.omp].environment) and restart the host, then retry launch.",
        )
    } else if harness.is_some_and(|h| h.eq_ignore_ascii_case("copilot")) || has("copilot-login") {
        Some(
            "Sign in to GitHub Copilot with `copilot login` in your own terminal (or set COPILOT_GITHUB_TOKEN or GH_TOKEN, or configure a BYOK provider with COPILOT_PROVIDER_BASE_URL and COPILOT_MODEL) and restart the host, then retry launch.",
        )
    } else if harness.is_some_and(|h| h.eq_ignore_ascii_case("devin")) || has("devin-browser") {
        Some(
            "Sign in to Devin with `devin auth login` (or `devin auth login --force-manual-token-flow` over SSH) in your own terminal, then retry launch.",
        )
    } else if harness.is_some_and(|h| h.eq_ignore_ascii_case("cline"))
        || has("cline")
        || has("cline-pass")
    {
        if forwarded_env
            .iter()
            .any(|v| v.eq_ignore_ascii_case("CLINE_API_KEY"))
        {
            Some(
                "Sign in to Cline with `cline auth` in your own terminal (or set CLINE_API_KEY and restart the host), then retry launch.",
            )
        } else {
            Some("Sign in to Cline with `cline auth` in your own terminal, then retry launch.")
        }
    } else {
        None
    }
}

pub(super) fn is_open_auth_failure(err: &SeError) -> bool {
    let msg = err.body.message();
    msg.starts_with("Cannot read ACP authentication:")
        || (msg.starts_with("Cannot read ACP operation:")
            && msg
                .contains(crate::harness::failure_class::FailureCategory::Authentication.summary()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn settings_with_xai_key() -> InvocationSettings {
        InvocationSettings {
            environment: vec!["XAI_API_KEY".into()],
            values: BTreeMap::from([("XAI_API_KEY".into(), "xai-test".into())]),
            ..Default::default()
        }
    }

    #[test]
    fn non_grok_harnesses_with_xai_key_never_select_grok_auth() {
        let settings = settings_with_xai_key();
        let unrelated = vec!["oauth-personal".into(), "openai-api-key".into()];
        assert_eq!(
            select_env_auth_method(&unrelated, &settings),
            crate::acp::OpenAuth::None
        );
        assert_eq!(
            select_env_auth_method(&[], &settings),
            crate::acp::OpenAuth::None
        );
    }

    #[test]
    fn grok_advertised_methods_select_advertised_or_unadvertised_xai_key() {
        let settings = settings_with_xai_key();
        assert_eq!(
            select_env_auth_method(&["grok.com".into()], &settings),
            crate::acp::OpenAuth::AllowUnadvertised("xai.api_key")
        );
        assert_eq!(
            select_env_auth_method(&["xai.api_key".into(), "grok.com".into()], &settings),
            crate::acp::OpenAuth::Advertised("xai.api_key")
        );
    }
}
