//! Atlas is compact by default, JSON when asked. Either way an answer that
//! `require_complete` rejects is an error result, as the CLI exits 2.
use super::*;
use se_types::code::AtlasFormat;
pub(super) async fn call(
    backend: &mut impl McpBackend,
    capability: Arc<Secret>,
    id: Value,
    operation: se_core::ops::AnyOp,
) -> Value {
    let Some(options) = operation.atlas_options() else {
        return bounded_rpc_error(
            id,
            -32603,
            "Atlas operation required",
            backend.response_limit(),
        );
    };
    let expected = operation.meta().family;
    let (format, explain, required) = (options.format, options.explain, options.require_complete);
    let limit = (options.byte_budget as usize).min(backend.response_limit());
    let outcome = backend.call(capability, operation).await;
    let result = match outcome {
        Ok(value) => {
            let Ok(output) = serde_json::from_value::<se_core::ops::AnyOutput>(value.clone())
            else {
                return bounded_rpc_error(
                    id,
                    -32603,
                    "Atlas backend returned an invalid typed output family",
                    limit,
                );
            };
            if output.family() == expected {
                let text = if format == AtlasFormat::Json {
                    let mut presented = value.clone();
                    crate::presentation::compact_ids(&mut presented);
                    Ok(presented.to_string())
                } else {
                    crate::compact(
                        &output,
                        limit.saturating_sub(256),
                        explain,
                        se_atlas::render::Surface::Tool,
                    )
                    .and_then(|text| {
                        text.ok_or_else(|| {
                            SeError::invalid("Atlas compact output", "the requested Atlas family")
                        })
                    })
                };
                let rejected = required && output.atlas_exit(true) != Some(0);
                match text {
                    Ok(text) => json!({"content":[{"type":"text","text":text}],"isError":rejected}),
                    Err(error) => return failure(id, &error, limit),
                }
            } else {
                return bounded_rpc_error(
                    id,
                    -32603,
                    "Atlas backend returned a different operation family",
                    limit,
                );
            }
        }
        Err(error) => return failure(id, &error, limit),
    };
    let response = success(id, result);
    if terminal_encoded_len(&response).is_ok_and(|len| len <= limit) {
        response
    } else {
        rpc_error(
            Value::Null,
            -32602,
            "Atlas response exceeds the requested wire budget; narrow the query or increase byte_budget (at most 262144)",
        )
    }
}
fn failure(id: Value, error: &SeError, limit: usize) -> Value {
    let response = match error_value(error) {
        Ok(value) => success(
            id,
            json!({"content":[{"type":"text","text":value.to_string()}],"isError":true}),
        ),
        Err(_) => rpc_error(id, -32603, "Atlas error encoding failed"),
    };
    if terminal_encoded_len(&response).is_ok_and(|len| len <= limit) {
        response
    } else {
        rpc_error(
            Value::Null,
            -32602,
            "Atlas error exceeds the requested wire budget; retry with a larger byte_budget",
        )
    }
}
fn bounded_rpc_error(id: Value, code: i32, message: &str, limit: usize) -> Value {
    let refusal = rpc_error(id, code, message);
    if terminal_encoded_len(&refusal).is_ok_and(|len| len <= limit) {
        refusal
    } else {
        rpc_error(Value::Null, code, message)
    }
}
