//! The Owner's private project instructions reach a seat through MCP
//! `initialize`: appended as one delimited section when configured, absent
//! without changing a byte otherwise, named when unloadable, and never past
//! the transport's reply budget.
use se_core::ops::AnyOp;
use se_mcp::{McpBackend, McpReply, dispatch, prompt};
use se_types::{Result, SeError, Secret};
use serde_json::{Value, json};
use std::sync::Arc;

type Check = std::result::Result<(), Box<dyn std::error::Error>>;

struct Backend {
    role: fn() -> Result<Option<String>>,
    instructions: fn() -> Result<Option<String>>,
    limit: usize,
    anonymous_guest: bool,
}

impl McpBackend for Backend {
    fn allows_anonymous_guest(&self) -> bool {
        self.anonymous_guest
    }
    async fn check_session(&mut self, _capability: Arc<Secret>) -> Result<()> {
        Ok(())
    }
    async fn call(&mut self, _capability: Arc<Secret>, _operation: AnyOp) -> Result<Value> {
        Ok(json!({}))
    }
    fn response_limit(&self) -> usize {
        self.limit
    }
    async fn initialize_agent_role(
        &mut self,
        _capability: Option<Arc<Secret>>,
    ) -> Result<Option<String>> {
        (self.role)()
    }
    async fn initialize_project_instructions(
        &mut self,
        _capability: Option<Arc<Secret>>,
    ) -> Result<Option<String>> {
        (self.instructions)()
    }
}

async fn initialize(
    backend: &mut impl McpBackend,
) -> std::result::Result<Value, Box<dyn std::error::Error>> {
    let request = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#;
    let capability = Arc::new(Secret::new(vec![7; 32])?);
    match dispatch(request, Some(capability), backend).await {
        McpReply::Json(reply) => Ok(reply),
        McpReply::Accepted => Err("initialize was not answered".into()),
    }
}

fn instructions(reply: &Value) -> Option<&str> {
    reply
        .pointer("/result/instructions")
        .and_then(Value::as_str)
}

#[tokio::test]
async fn configured_instructions_are_one_delimited_section_and_absence_changes_nothing() -> Check {
    let mut absent = Backend {
        role: || Ok(None),
        instructions: || Ok(None),
        limit: 65_536,
        anonymous_guest: false,
    };
    let reply = initialize(&mut absent).await?;
    assert_eq!(
        instructions(&reply),
        Some(prompt::seat_operating_prompt(false).as_str())
    );

    let mut blank = Backend {
        role: || Ok(None),
        instructions: || Ok(Some(" \n\t\n".into())),
        limit: 65_536,
        anonymous_guest: false,
    };
    let reply = initialize(&mut blank).await?;
    assert_eq!(
        instructions(&reply),
        Some(prompt::seat_operating_prompt(false).as_str())
    );

    let mut configured = Backend {
        role: || Ok(None),
        instructions: || Ok(Some("\nRun the full gate before review.\n\n".into())),
        limit: 65_536,
        anonymous_guest: false,
    };
    let reply = initialize(&mut configured).await?;
    let expected = format!(
        "{}\n\n## Project operator instructions\n\nRun the full gate before review.",
        prompt::seat_operating_prompt(false)
    );
    assert_eq!(instructions(&reply), Some(expected.as_str()));
    Ok(())
}

#[tokio::test]
async fn an_unloadable_file_is_named_to_the_seat_instead_of_dropped() -> Check {
    let mut backend = Backend {
        role: || Ok(None),
        instructions: || {
            Err(SeError::invalid(
                "project instructions file",
                "a readable file",
            ))
        },
        limit: 65_536,
        anonymous_guest: false,
    };
    let reply = initialize(&mut backend).await?;
    let text = instructions(&reply).ok_or("initialize carried no instructions")?;
    let section = text
        .split_once("## Project operator instructions\n\n")
        .map(|(_, section)| section)
        .ok_or("no project instructions section")?;
    assert!(section.starts_with("This project's instructions could not be loaded: "));
    assert!(section.contains("project instructions file"));
    Ok(())
}

#[tokio::test]
async fn instructions_past_the_reply_budget_refuse_initialize_rather_than_truncate() -> Check {
    let mut backend = Backend {
        role: || Ok(None),
        instructions: || Ok(Some("x".repeat(64 * 1024))),
        limit: 16 * 1024,
        anonymous_guest: false,
    };
    let reply = initialize(&mut backend).await?;
    assert_eq!(instructions(&reply), None);
    assert_eq!(
        reply.pointer("/error/code").and_then(Value::as_i64),
        Some(-32603)
    );
    backend.limit = 256 * 1024;
    let reply = initialize(&mut backend).await?;
    assert!(instructions(&reply).is_some_and(|text| text.ends_with(&"x".repeat(64 * 1024))));
    Ok(())
}

#[tokio::test]
async fn unbound_initialize_distinguishes_stdio_guest_from_http_anonymous() -> Check {
    let request = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#;
    let mut stdio = Backend {
        role: || Ok(None),
        instructions: || Ok(None),
        limit: 65_536,
        anonymous_guest: true,
    };
    let McpReply::Json(stdio_reply) = dispatch(request, None, &mut stdio).await else {
        return Err("stdio initialize was not answered".into());
    };
    let stdio_text = instructions(&stdio_reply).ok_or("missing stdio instructions")?;
    assert!(stdio_text.starts_with(prompt::UNBOUND_STDIO_GUEST_NOTE));
    assert!(!stdio_text.contains(prompt::UNBOUND_HTTP_NOTE));

    let mut http = Backend {
        role: || Ok(None),
        instructions: || Ok(None),
        limit: 65_536,
        anonymous_guest: false,
    };
    let McpReply::Json(http_reply) = dispatch(request, None, &mut http).await else {
        return Err("http initialize was not answered".into());
    };
    let http_text = instructions(&http_reply).ok_or("missing http instructions")?;
    assert!(http_text.starts_with(prompt::UNBOUND_HTTP_NOTE));
    assert!(!http_text.contains("`stateengine_status` and `stateengine_help` work now"));
    Ok(())
}

#[tokio::test]
async fn an_unloadable_agent_role_is_named_to_the_seat_instead_of_dropped() -> Check {
    let mut backend = Backend {
        role: || {
            Err(SeError::invalid(
                "saved agent role",
                "corrupt principal record",
            ))
        },
        instructions: || Ok(None),
        limit: 65_536,
        anonymous_guest: false,
    };
    let reply = initialize(&mut backend).await?;
    let text = instructions(&reply).ok_or("initialize carried no instructions")?;
    assert!(
        text.starts_with("## Agent role\n\n"),
        "agent role section must precede operating prompt: {text}"
    );
    let section = text
        .strip_prefix("## Agent role\n\n")
        .ok_or("no agent role section")?;
    assert!(
        section.starts_with("This agent's saved role could not be loaded: "),
        "unexpected role section: {section}"
    );
    assert!(section.contains("saved agent role"), "{section}");
    assert!(section.contains("corrupt principal record"), "{section}");
    Ok(())
}

#[tokio::test]
async fn one_local_read_supplies_both_sections_without_a_host() -> Check {
    struct Local(usize);
    impl McpBackend for Local {
        fn local_initialization(&mut self) -> Option<se_mcp::Initialization> {
            self.0 += 1;
            Some(se_mcp::Initialization {
                atlas: false,
                role: Ok(Some("saved role".into())),
                project: Ok(Some("saved instructions".into())),
            })
        }
        fn response_limit(&self) -> usize {
            65536
        }
        async fn check_session(&mut self, _: Arc<Secret>) -> Result<()> {
            panic!("unexpected host check")
        }
        async fn call(&mut self, _: Arc<Secret>, _: AnyOp) -> Result<Value> {
            panic!("unexpected host call")
        }
    }
    let mut local = Local(0);
    let reply = initialize(&mut local).await?;
    let text = instructions(&reply).ok_or("no instructions")?;
    assert!(text.contains("saved role") && text.contains("saved instructions"));
    assert_eq!(local.0, 1);
    Ok(())
}
