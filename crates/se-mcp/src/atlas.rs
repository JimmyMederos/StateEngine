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
    let is_remote = operation.is_remote();
    let expected = operation.meta().family;
    let (format, explain, required) = (options.format, options.explain, options.require_complete);
    let max_allowed = if is_remote {
        se_types::remote::REMOTE_ATLAS_MAX_BUDGET_BYTES
    } else {
        se_types::code::ATLAS_MAX_BYTES
    };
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
                let rendered = if format == AtlasFormat::Json {
                    let mut presented = value.clone();
                    crate::presentation::compact_ids(&mut presented);
                    Ok((
                        se_types::terminal::json(&presented.to_string()).into_owned(),
                        false,
                    ))
                } else {
                    crate::compact_checked(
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
                match rendered {
                    Ok((text, truncated)) => {
                        let rejected =
                            required && (truncated || output.atlas_exit(true) != Some(0));
                        json!({"content":[{"type":"text","text":text}],"isError":rejected})
                    }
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
            &format!(
                "Atlas response exceeds the requested wire budget; narrow the query or increase byte_budget (at most {max_allowed})"
            ),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_atlas_tool_hidden_from_guest_and_advertised_to_bound_agents() -> Result<()> {
        let guest = crate::tools(true, crate::Audience::Guest)?;
        let guest_names: Vec<&str> = guest["tools"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|t| t.get("name").and_then(Value::as_str))
            .collect();
        assert!(
            !guest_names.contains(&"stateengine_remote_atlas"),
            "guest tools/list must never advertise remote tools: {guest_names:?}"
        );

        let agent = crate::tools(false, crate::Audience::Agent)?;
        let tool = agent["tools"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|t| t.get("name").and_then(Value::as_str) == Some("stateengine_remote_atlas"))
            .ok_or_else(|| SeError::invalid("test", "missing stateengine_remote_atlas"))?;
        let required: Vec<&str> = tool["inputSchema"]["required"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            required.contains(&"host") && required.contains(&"request"),
            "required fields must keep host and request: {required:?}"
        );
        Ok(())
    }

    #[test]
    fn remote_atlas_sanitizes_ansi_and_bidi_in_compact_and_json() -> Result<()> {
        let prj = se_types::ProjectId::from_parts(1, [1; 10])?;
        let root = se_types::code::RootId::from_parts(2, [2; 10])?;
        let index = se_types::code::IndexSummary {
            project: prj,
            root,
            epoch: None,
            generation: None,
            state: se_types::code::IndexState::Disabled,
            coverage: se_types::code::Coverage::default(),
            memory: None,
            worktree: None,
        };
        let dirty = "evil \x1b[31mred\x1b[0m \u{202e}bidi\u{0085}c1";
        let output: se_core::ops::AnyOutput =
            se_types::remote::RemoteAtlasBody::Map(se_types::remote::RemoteAtlasMapOutput {
                answer: se_types::code::Answer {
                    index,
                    snapshot_advanced: false,
                    epoch_retired: false,
                    data: se_types::Read::Unknown { what: dirty.into() },
                },
            })
            .into();
        let compact = crate::compact(&output, 4096, false, se_atlas::render::Surface::Tool)?
            .ok_or_else(|| SeError::invalid("test", "expected compact text"))?;
        assert!(!compact.contains('\x1b'), "ANSI leaked: {compact:?}");
        assert!(!compact.contains('\u{202e}'), "BiDi leaked: {compact:?}");
        assert!(!compact.contains('\u{0085}'), "C1 leaked: {compact:?}");

        let json_val = serde_json::to_value(crate::presented(&output))
            .map_err(|e| SeError::invalid("test", &e.to_string()))?;
        let json_escaped = se_types::terminal::json(&json_val.to_string()).into_owned();
        assert!(
            !json_escaped.contains('\u{202e}'),
            "BiDi leaked in JSON: {json_escaped:?}"
        );
        assert!(
            !json_escaped.contains('\u{0085}'),
            "C1 leaked in JSON: {json_escaped:?}"
        );
        Ok(())
    }

    #[test]
    fn remote_atlas_mcp_refuses_record_only_search_kinds_and_overbudget_sanitized_compact()
    -> Result<()> {
        let prj = se_types::ProjectId::from_parts(3, [3; 10])?;
        for kind in ["message", "working", "edit", "commit", "turn"] {
            let err = se_core::ops::decode_tool(
                "stateengine_remote_atlas",
                json!({
                    "host": "box",
                    "request": {
                        "project": prj,
                        "query": {
                            "kind": "find",
                            "query": "secret",
                            "search_kind": kind,
                            "require_complete": true
                        }
                    }
                }),
            )
            .err()
            .ok_or_else(|| SeError::invalid("test", "expected MCP record-only kind refusal"))?;
            assert!(
                err.to_string().contains("project records are excluded"),
                "{kind}: {err}"
            );
        }

        let root = se_types::code::RootId::from_parts(4, [4; 10])?;
        let index = se_types::code::IndexSummary {
            project: prj,
            root,
            epoch: None,
            generation: None,
            state: se_types::code::IndexState::Disabled,
            coverage: se_types::code::Coverage::default(),
            memory: None,
            worktree: None,
        };
        let dirty = "\u{202e}".repeat(64);
        let output: se_core::ops::AnyOutput =
            se_types::remote::RemoteAtlasBody::Map(se_types::remote::RemoteAtlasMapOutput {
                answer: se_types::code::Answer {
                    index,
                    snapshot_advanced: false,
                    epoch_retired: false,
                    data: se_types::Read::Unknown { what: dirty },
                },
            })
            .into();
        let local = se_core::ops::remote::remote_atlas_local_output(match &output {
            se_core::ops::AnyOutput::RemoteAtlas(v) => &v.value,
            _ => return Err(SeError::invalid("test", "expected RemoteAtlas")),
        });
        let raw_len = crate::compact(&local, 4096, false, se_atlas::render::Surface::Tool)?
            .ok_or_else(|| SeError::invalid("test", "expected local compact"))?
            .len();
        let err = crate::compact(
            &output,
            raw_len.saturating_sub(1),
            false,
            se_atlas::render::Surface::Tool,
        )
        .err()
        .ok_or_else(|| SeError::invalid("test", "expected AtlasResourceBudget refusal"))?;
        assert_eq!(err.code(), se_types::Code::AtlasResourceBudget, "{err}");
        Ok(())
    }
}
