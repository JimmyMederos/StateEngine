//! The Atlas tool as an agent calls it: paging inputs decode, hints name tool
//! parameters rather than CLI commands, and the wire budget is measured on the
//! terminal-escaped reply.
use se_core::ops::{
    AnyOp, AnyOutput, AskAnswer, AskReply, AtlasAskOutput, AtlasFindOutput, AtlasInspectOutput,
    ReadAs, decode_operation, decode_tool, mcp_tools,
};
use se_mcp::{McpBackend, McpReply, dispatch};
use se_types::{
    Read, Result, Secret,
    code::{
        Answer, CacheEpoch, CodePointer, Coverage, FileCoverage, FileId, Generation, IndexState,
        IndexSummary, InspectCandidate, InspectFocus, InspectSection, Outline, OutlineSymbol,
        Position, QueryText, RelativePath, RootId, SnapshotFreshness, Span, SymbolId, SymbolKind,
    },
};
use serde_json::{Value, json};
use std::sync::Arc;

type Check = std::result::Result<(), Box<dyn std::error::Error>>;

struct Fixed {
    output: Value,
    limit: usize,
}

impl McpBackend for Fixed {
    async fn check_session(&mut self, _: Arc<Secret>) -> Result<()> {
        Ok(())
    }
    async fn call(&mut self, _: Arc<Secret>, operation: AnyOp) -> Result<Value> {
        operation.validate()?;
        Ok(self.output.clone())
    }
    fn response_limit(&self) -> usize {
        self.limit
    }
}

fn index() -> std::result::Result<IndexSummary, Box<dyn std::error::Error>> {
    Ok(IndexSummary {
        project: se_types::ProjectId::from_parts(1, [1; 10])?,
        root: RootId::from_parts(1, [2; 10])?,
        epoch: Some(CacheEpoch::from_parts(1, [3; 10])?),
        generation: Some(Generation(1)),
        state: IndexState::Current,
        coverage: Coverage::default(),
        memory: None,
        worktree: None,
    })
}

fn answer<T>(data: Read<T>) -> std::result::Result<Answer<Read<T>>, Box<dyn std::error::Error>> {
    Ok(Answer {
        index: index()?,
        snapshot_advanced: false,
        epoch_retired: false,
        data,
    })
}

/// `reply` as the tool answers one question with it.
fn asked(
    question: &str,
    reply: AskReply,
) -> std::result::Result<AnyOutput, Box<dyn std::error::Error>> {
    Ok(AtlasAskOutput {
        answers: vec![AskAnswer {
            question: QueryText::new(question)?,
            read_as: ReadAs::Name,
            missing: None,
            reply,
        }],
    }
    .into())
}

fn span(line: u32) -> Span {
    let at = Position {
        line,
        byte_column: 0,
    };
    Span {
        start: at,
        end: at,
        start_byte: 0,
        end_byte: 0,
    }
}

async fn call(
    backend: &mut Fixed,
    tool: &str,
    arguments: Value,
) -> std::result::Result<Value, Box<dyn std::error::Error>> {
    let request = json!({"jsonrpc":"2.0","id":7,"method":"tools/call",
        "params":{"name":tool,"arguments":arguments}});
    let capability = Arc::new(Secret::new(vec![9; 32])?);
    match dispatch(&serde_json::to_vec(&request)?, Some(capability), backend).await {
        McpReply::Json(reply) => Ok(reply),
        McpReply::Accepted => Err("no reply".into()),
    }
}

fn encoded_len(value: &Value) -> std::result::Result<usize, Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    se_types::terminal::write_json(&mut bytes, value)?;
    Ok(bytes.len())
}

#[test]
fn the_tool_takes_paging_inputs_and_the_commands_keep_their_rules() -> Check {
    let tools = mcp_tools()?;
    let ask = tools
        .iter()
        .find(|tool| tool.name == "stateengine_atlas")
        .ok_or("stateengine_atlas absent")?;
    for field in ["section", "cursor"] {
        assert!(
            ask.input_schema["properties"].get(field).is_some(),
            "{field} is not advertised"
        );
    }
    let AnyOp::AtlasAsk(input) = decode_tool(
        "stateengine_atlas",
        json!({"query":"alpha","section":"refs","cursor":"r1_20-"}),
    )?
    else {
        return Err("not a question".into());
    };
    assert_eq!(input.section, Some(InspectSection::Refs));
    assert!(input.options.cursor.is_some());
    let AnyOp::AtlasInspect(input) = decode_operation(
        "atlas.inspect",
        json!({"target":"alpha","section":"refs","cursor":"r1_20-","include_body":false}),
        None,
    )?
    else {
        return Err("not an inspect input".into());
    };
    assert!(!input.include_body && input.options.cursor.is_some());
    let unnamed = json!({"target":"alpha","cursor":"r1_20-"});
    assert!(decode_operation("atlas.inspect", unnamed, None).is_err());
    assert!(decode_operation("atlas.map", json!({}), None).is_ok());
    assert!(decode_operation("atlas.map", json!({"limit":5}), None).is_err());
    Ok(())
}

#[tokio::test]
async fn inspect_hints_name_tool_parameters_never_cli_commands() -> Check {
    let path = RelativePath::new("src/wide.rs")?;
    let symbols = (1..=400)
        .map(|line| OutlineSymbol {
            id: SymbolId([u8::try_from(line % 251).unwrap_or(0); 32]),
            parent: None,
            name: format!("declaration_number_{line}"),
            kind: SymbolKind::Function,
            span: span(line),
            members: None,
        })
        .collect();
    let outline = Outline {
        link: false,
        file: CodePointer {
            file: FileId([4; 16]),
            path: path.clone(),
            span: None,
            content_hash: None,
            freshness: SnapshotFreshness::Current,
        },
        language: None,
        coverage: FileCoverage::Indexed,
        symbols,
        records: Vec::new(),
        complete: true,
        next: None,
    };
    let candidate = |line| InspectCandidate {
        name: "wide".into(),
        kind: Some(SymbolKind::Function),
        path: path.clone(),
        lines: (line, line),
        sig: Some("pub fn wide()".into()),
        container: None,
        uses: None,
        blocks: Vec::new(),
        more_blocks: 0,
        apart: false,
    };
    fn unknown<T>() -> std::result::Result<Answer<Read<T>>, Box<dyn std::error::Error>> {
        answer(Read::Unknown {
            what: "fixture".into(),
        })
    }
    let inspected = AtlasInspectOutput {
        focus: Some(InspectFocus::Candidates {
            items: vec![candidate(1), candidate(9)],
            capped: false,
            members: 0,
        }),
        outline: Some(answer(Read::Present { value: outline })?),
        refs: Some(unknown()?),
        impact: Some(unknown()?),
        changes: Some(unknown()?),
    };
    let output = asked("wide", AskReply::Inspect(Box::new(inspected)))?;
    let mut backend = Fixed {
        output: serde_json::to_value(&output)?,
        limit: 32768,
    };
    let reply = call(&mut backend, "stateengine_atlas", json!({"query":"wide"})).await?;
    let text = reply["result"]["content"][0]["text"]
        .as_str()
        .ok_or("no text")?;
    assert!(text.contains("\n2 definitions of wide; "), "{text}");
    assert!(text.contains("(section \"outline\")"), "{text}");
    assert!(!text.contains("--section"), "{text}");
    assert!(!text.contains("se atlas"), "{text}");
    Ok(())
}

#[tokio::test]
async fn the_wire_budget_counts_terminal_escapes() -> Check {
    // Each U+202E is three raw bytes but a six-byte escape on the wire.
    let found = AtlasFindOutput {
        answer: answer(Read::Unknown {
            what: "\u{202e}".repeat(2000),
        })?,
    };
    let output = asked("wide", found.into_reply())?;
    let raw = serde_json::to_vec(&output)?.len();
    let limit = 9000;
    assert!(raw < limit - 512, "fixture must fit before escaping: {raw}");
    let mut backend = Fixed {
        output: serde_json::to_value(&output)?,
        limit,
    };
    for format in ["json", "compact"] {
        let reply = call(
            &mut backend,
            "stateengine_atlas",
            json!({"query":"wide","format":format}),
        )
        .await?;
        // Never a reply past the cap, whichever way the answer is refused.
        assert!(
            encoded_len(&reply)? <= limit,
            "{format}: reply over the wire cap"
        );
        let refused = reply["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("wire budget"));
        let failed = reply["result"]["isError"] == true;
        assert!(
            refused || failed,
            "{format}: an over-budget answer was sent: {reply}"
        );
        if format == "json" {
            assert!(refused, "the escaped JSON reply cannot fit: {reply}");
        }
    }
    Ok(())
}
