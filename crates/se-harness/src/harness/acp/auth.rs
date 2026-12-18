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

#[derive(Clone, Copy, Eq, PartialEq)]
enum AuthHarness {
    Antigravity,
    Grok,
    Hermes,
    Muse,
    Omp,
    Copilot,
    Devin,
    Cline,
    Droid,
    DeepSeek,
    Amp,
}

fn canonical_auth_harness(harness: Option<&str>, advertised: &[String]) -> Option<AuthHarness> {
    if let Some(name) = harness {
        if name == "antigravity" {
            return Some(AuthHarness::Antigravity);
        } else if name == "grok" {
            return Some(AuthHarness::Grok);
        } else if name == "hermes" {
            return Some(AuthHarness::Hermes);
        } else if name == "muse" {
            return Some(AuthHarness::Muse);
        } else if name == "omp" {
            return Some(AuthHarness::Omp);
        } else if name.eq_ignore_ascii_case("copilot") {
            return Some(AuthHarness::Copilot);
        } else if name.eq_ignore_ascii_case("devin") {
            return Some(AuthHarness::Devin);
        } else if name.eq_ignore_ascii_case("cline") {
            return Some(AuthHarness::Cline);
        } else if name.eq_ignore_ascii_case("droid") {
            return Some(AuthHarness::Droid);
        } else if name.eq_ignore_ascii_case("deepseek") {
            return Some(AuthHarness::DeepSeek);
        } else if name.eq_ignore_ascii_case("amp") {
            return Some(AuthHarness::Amp);
        }
    }
    let has = |id: &str| advertised.iter().any(|a| a == id);
    if has("oauth-personal") && has("gemini-api-key") && has("agent-platform") {
        Some(AuthHarness::Antigravity)
    } else if has("grok.com") || has("xai.api_key") {
        Some(AuthHarness::Grok)
    } else if has("hermes-setup") {
        Some(AuthHarness::Hermes)
    } else if has("muse-login") {
        Some(AuthHarness::Muse)
    } else if has("copilot-login") {
        Some(AuthHarness::Copilot)
    } else if has("devin-browser") {
        Some(AuthHarness::Devin)
    } else if has("cline") || has("cline-pass") {
        Some(AuthHarness::Cline)
    } else if has("factory-api-key") {
        Some(AuthHarness::Droid)
    } else {
        None
    }
}

/// Choose a non-interactive ACP `authenticate` method backed by the harness's
/// explicitly forwarded environment. When a known harness is configured, only
/// that harness's own non-interactive auth methods may be selected so
/// conflicting advertised methods and forwarded keys cannot pick another
/// provider's method. Never triggers interactive browser or terminal login flows.
pub(super) fn select_env_auth_method(
    harness: Option<&str>,
    advertised: &[String],
    settings: &InvocationSettings,
) -> crate::acp::OpenAuth<'static> {
    let has = |id: &str| advertised.iter().any(|a| a == id);
    let configured = canonical_auth_harness(harness, &[]);
    if matches!(configured, None | Some(AuthHarness::Antigravity)) {
        if has("agent-platform") && env_truthy(settings, "AGY_ADC_AUTH") {
            return crate::acp::OpenAuth::Advertised("agent-platform");
        }
        if has("gemini-api-key") && env_non_empty(settings, "GEMINI_API_KEY") {
            return crate::acp::OpenAuth::Advertised("gemini-api-key");
        }
    }
    if matches!(configured, None | Some(AuthHarness::Grok))
        && env_non_empty(settings, "XAI_API_KEY")
    {
        if has("xai.api_key") {
            return crate::acp::OpenAuth::Advertised("xai.api_key");
        }
        if has("grok.com") {
            return crate::acp::OpenAuth::AllowUnadvertised("xai.api_key");
        }
    }
    if matches!(configured, None | Some(AuthHarness::Droid))
        && has("factory-api-key")
        && env_non_empty(settings, "FACTORY_API_KEY")
    {
        return crate::acp::OpenAuth::Advertised("factory-api-key");
    }
    // `"setup"` is a generic ACP auth ID, so select it only when Amp is explicitly configured.
    if configured == Some(AuthHarness::Amp)
        && has("setup")
        && env_non_empty(settings, "AMP_API_KEY")
    {
        return crate::acp::OpenAuth::Advertised("setup");
    }
    crate::acp::OpenAuth::None
}

pub(super) fn open_auth_remedy(
    harness: Option<&str>,
    advertised: &[String],
    forwarded_env: &[String],
) -> Option<&'static str> {
    match canonical_auth_harness(harness, advertised)? {
        AuthHarness::Antigravity => Some(
            "Sign in to Antigravity with `agy login` (or `agy acp --login` over SSH) in your own terminal, or set GEMINI_API_KEY (or AGY_ADC_AUTH=true with GOOGLE_CLOUD_PROJECT and GOOGLE_CLOUD_LOCATION) and restart the host, then retry launch.",
        ),
        AuthHarness::Grok => Some(
            "Sign in to Grok with `grok login` in your own terminal, or set XAI_API_KEY and restart the host, then retry launch.",
        ),
        AuthHarness::Hermes => Some(
            "Configure a provider for Hermes with `hermes model` (or `hermes acp --setup`) in your own terminal, or set OPENROUTER_API_KEY, ANTHROPIC_API_KEY, or OPENAI_API_KEY (or another provider key forwarded in [harnesses.hermes].environment) and restart the host, then retry launch.",
        ),
        AuthHarness::Muse => Some(
            "Sign in to Muse Code with `muse login` (or `muse auth set --api-key-stdin`) in your own terminal, or set META_API_KEY and restart the host, then retry launch.",
        ),
        AuthHarness::Omp => Some(
            "Sign in to Oh My Pi with `omp login` (or `omp setup`) in your own terminal, or set ANTHROPIC_API_KEY, ANTHROPIC_OAUTH_TOKEN, OPENAI_API_KEY, GEMINI_API_KEY, OPENROUTER_API_KEY, XAI_API_KEY, or DEEPSEEK_API_KEY (or another provider key forwarded in [harnesses.omp].environment) and restart the host, then retry launch.",
        ),
        AuthHarness::Copilot => Some(
            "Sign in to GitHub Copilot with `copilot login` in your own terminal (or set COPILOT_GITHUB_TOKEN or GH_TOKEN, or configure a BYOK provider with COPILOT_PROVIDER_BASE_URL and COPILOT_MODEL) and restart the host, then retry launch.",
        ),
        AuthHarness::Devin => Some(
            "Sign in to Devin with `devin auth login` (or `devin auth login --force-manual-token-flow` over SSH) in your own terminal, then retry launch.",
        ),
        AuthHarness::Cline => {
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
        }
        AuthHarness::Droid => {
            if forwarded_env
                .iter()
                .any(|v| v.eq_ignore_ascii_case("FACTORY_API_KEY"))
            {
                Some(
                    "Sign in to Factory Droid with `droid` in your own terminal (or set FACTORY_API_KEY and restart the host), then retry launch.",
                )
            } else {
                Some(
                    "Sign in to Factory Droid with `droid` in your own terminal, then retry launch.",
                )
            }
        }
        AuthHarness::DeepSeek => {
            if forwarded_env
                .iter()
                .any(|v| v.eq_ignore_ascii_case("DEEPSEEK_API_KEY"))
            {
                Some(
                    "Set DEEPSEEK_API_KEY and restart the host (or configure credentials in `dsh web` under Models), then retry launch.",
                )
            } else {
                Some(
                    "Configure your DeepSeek credentials in `dsh web` under Models, then retry launch.",
                )
            }
        }
        AuthHarness::Amp => {
            if forwarded_env
                .iter()
                .any(|v| v.eq_ignore_ascii_case("AMP_API_KEY"))
            {
                Some(
                    "Sign in to Amp with `amp login` (or `amp-acp --setup`) in your own terminal, or set AMP_API_KEY and restart the host, then retry launch.",
                )
            } else {
                Some(
                    "Sign in to Amp with `amp login` (or `amp-acp --setup`) in your own terminal, then retry launch.",
                )
            }
        }
    }
}

pub(super) fn is_open_auth_failure(err: &SeError) -> bool {
    err.body
        .message()
        .starts_with("Cannot read ACP authentication:")
        || crate::acp::is_auth_failure(err)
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

    fn settings_with_factory_key(val: &str) -> InvocationSettings {
        InvocationSettings {
            environment: vec!["FACTORY_API_KEY".into()],
            values: BTreeMap::from([("FACTORY_API_KEY".into(), val.into())]),
            ..Default::default()
        }
    }

    #[test]
    fn non_grok_harnesses_with_xai_key_never_select_grok_auth() {
        let settings = settings_with_xai_key();
        let unrelated = vec!["oauth-personal".into(), "openai-api-key".into()];
        assert_eq!(
            select_env_auth_method(None, &unrelated, &settings),
            crate::acp::OpenAuth::None
        );
        assert_eq!(
            select_env_auth_method(None, &[], &settings),
            crate::acp::OpenAuth::None
        );
    }

    #[test]
    fn grok_advertised_methods_select_advertised_or_unadvertised_xai_key() {
        let settings = settings_with_xai_key();
        assert_eq!(
            select_env_auth_method(None, &["grok.com".into()], &settings),
            crate::acp::OpenAuth::AllowUnadvertised("xai.api_key")
        );
        assert_eq!(
            select_env_auth_method(None, &["xai.api_key".into(), "grok.com".into()], &settings),
            crate::acp::OpenAuth::Advertised("xai.api_key")
        );
    }

    #[test]
    fn factory_api_key_requires_advertised_method_and_non_empty_value() {
        let settings = settings_with_factory_key("fk-test-token");
        let empty = settings_with_factory_key("");
        let unrelated = vec!["device-pairing".into()];
        let droid = vec!["device-pairing".into(), "factory-api-key".into()];
        assert_eq!(
            select_env_auth_method(Some("droid"), &unrelated, &settings),
            crate::acp::OpenAuth::None
        );
        assert_eq!(
            select_env_auth_method(Some("droid"), &droid, &empty),
            crate::acp::OpenAuth::None
        );
        assert_eq!(
            select_env_auth_method(Some("droid"), &droid, &settings),
            crate::acp::OpenAuth::Advertised("factory-api-key")
        );
    }

    #[test]
    fn configured_droid_never_selects_other_provider_auth_methods() {
        let conflicting = InvocationSettings {
            environment: vec!["GEMINI_API_KEY".into(), "XAI_API_KEY".into()],
            values: BTreeMap::from([
                ("GEMINI_API_KEY".into(), "gem-test".into()),
                ("XAI_API_KEY".into(), "xai-test".into()),
            ]),
            ..Default::default()
        };
        let advertised = vec![
            "gemini-api-key".into(),
            "xai.api_key".into(),
            "factory-api-key".into(),
        ];
        assert_eq!(
            select_env_auth_method(Some("droid"), &advertised, &conflicting),
            crate::acp::OpenAuth::None
        );
        let mut with_factory = conflicting;
        with_factory.environment.push("FACTORY_API_KEY".into());
        with_factory
            .values
            .insert("FACTORY_API_KEY".into(), "fk-test".into());
        assert_eq!(
            select_env_auth_method(Some("droid"), &advertised, &with_factory),
            crate::acp::OpenAuth::Advertised("factory-api-key")
        );
    }

    #[test]
    fn configured_cline_remedy_wins_over_conflicting_advertised_auth_methods() {
        let adv = vec!["copilot-login".into()];
        let no_key = open_auth_remedy(Some("cline"), &adv, &[]).unwrap_or("");
        assert!(no_key.contains("cline auth") && !no_key.contains("CLINE_API_KEY"));
        let with_key =
            open_auth_remedy(Some("cline"), &adv, &["CLINE_API_KEY".into()]).unwrap_or("");
        assert!(with_key.contains("cline auth") && with_key.contains("CLINE_API_KEY"));
    }

    #[test]
    fn configured_droid_remedy_wins_over_conflicting_advertised_auth_methods() {
        let adv = vec!["copilot-login".into()];
        let no_key = open_auth_remedy(Some("droid"), &adv, &[]).unwrap_or("");
        assert!(no_key.contains("`droid`") && !no_key.contains("FACTORY_API_KEY"));
        let with_key =
            open_auth_remedy(Some("droid"), &adv, &["FACTORY_API_KEY".into()]).unwrap_or("");
        assert!(with_key.contains("`droid`") && with_key.contains("FACTORY_API_KEY"));
        let inferred = open_auth_remedy(None, &["factory-api-key".into()], &[]).unwrap_or("");
        assert!(inferred.contains("`droid`") && !inferred.contains("FACTORY_API_KEY"));
    }

    #[test]
    fn configured_deepseek_remedy_and_env_auth_isolation() {
        let adv = vec!["gemini-api-key".into(), "factory-api-key".into()];
        let no_key = open_auth_remedy(Some("deepseek"), &adv, &[]).unwrap_or("");
        assert!(no_key.contains("`dsh web`") && !no_key.contains("DEEPSEEK_API_KEY"));
        let with_key =
            open_auth_remedy(Some("deepseek"), &adv, &["DEEPSEEK_API_KEY".into()]).unwrap_or("");
        assert!(with_key.contains("DEEPSEEK_API_KEY") && with_key.contains("`dsh web`"));
        let settings = settings_with_factory_key("fk-test");
        assert_eq!(
            select_env_auth_method(Some("deepseek"), &adv, &settings),
            crate::acp::OpenAuth::None
        );
    }

    #[test]
    fn configured_amp_remedy_and_strict_setup_env_auth_isolation() {
        let adv = vec!["copilot-login".into(), "setup".into()];
        let no_key = open_auth_remedy(Some("amp"), &adv, &[]).unwrap_or("");
        assert!(no_key.contains("amp login") && !no_key.contains("AMP_API_KEY"));
        let with_key = open_auth_remedy(Some("amp"), &adv, &["AMP_API_KEY".into()]).unwrap_or("");
        assert!(with_key.contains("amp login") && with_key.contains("AMP_API_KEY"));
        let amp_settings = InvocationSettings {
            environment: vec!["AMP_API_KEY".into()],
            values: BTreeMap::from([("AMP_API_KEY".into(), "amp-test-key".into())]),
            ..Default::default()
        };
        assert_eq!(
            select_env_auth_method(Some("amp"), &adv, &amp_settings),
            crate::acp::OpenAuth::Advertised("setup")
        );
        // Unconfigured or other harnesses advertising "setup" must never pick Amp auth.
        assert_eq!(
            select_env_auth_method(None, &adv, &amp_settings),
            crate::acp::OpenAuth::None
        );
        assert_eq!(
            select_env_auth_method(Some("droid"), &adv, &amp_settings),
            crate::acp::OpenAuth::None
        );
        // Configured amp must never pick another provider's method even if keys are forwarded.
        let other = settings_with_factory_key("fk-test");
        assert_eq!(
            select_env_auth_method(
                Some("amp"),
                &["factory-api-key".into(), "setup".into()],
                &other
            ),
            crate::acp::OpenAuth::None
        );
    }
}
