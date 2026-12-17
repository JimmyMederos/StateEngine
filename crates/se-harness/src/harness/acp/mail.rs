//! A successful pipe write is an offer; canonical input capture settles delivery.
use super::*;
pub struct InputFailure {
    pub error: SeError,
    pub completed_bytes: Option<u32>,
}
impl AcpHarness {
    pub async fn offer_mail(
        &self,
        binding: &HarnessBinding,
        conversation: &ProviderSessionId,
        text: &Body,
        key: &str,
        cx: CallContext,
    ) -> std::result::Result<u64, InputFailure> {
        let unsent = |error| InputFailure {
            error,
            completed_bytes: Some(0),
        };
        let binding = bound(binding).map_err(unsent)?;
        let observed = binding.session.observe().map_err(unsent)?;
        if observed.conversation.as_deref() != Some(conversation.as_str())
            || observed.active_input.is_some()
            || observed.cancelling
        {
            return Err(unsent(error("mail requires the exact idle conversation")));
        }
        let frame_bytes = |id| {
            binding
                .session
                .prompt_frame_bytes(id, conversation.as_str(), text.as_str())
        };
        if frame_bytes(u64::MAX).map_err(unsent)? > 8192 {
            return Err(unsent(error(
                "mail frame exceeds the eight-KiB offer bound",
            )));
        }
        let id = binding
            .session
            .prompt_tracked(key.into(), text.as_str().into(), cx)
            .await
            .map_err(|f| InputFailure {
                error: f.error,
                completed_bytes: f.completed_bytes,
            })?;
        // The write has completed; a later accounting failure cannot turn it back into not-sent.
        frame_bytes(id).map_err(|error| InputFailure {
            error,
            completed_bytes: None,
        })
    }
}
