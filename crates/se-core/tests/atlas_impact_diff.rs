//! An impact diff reads the same from a tool call and the command line, and
//! its refusals name neither surface's spelling.
use se_core::ops::{AtlasImpact, ImpactPlan};
use serde_json::{Value, json};

type Check = Result<(), Box<dyn std::error::Error>>;

fn plan(input: Value) -> Result<ImpactPlan, Box<dyn std::error::Error>> {
    Ok(serde_json::from_value::<AtlasImpact>(input)?.plan()?)
}

fn base(input: Value) -> Result<String, Box<dyn std::error::Error>> {
    match plan(input)? {
        ImpactPlan::Diff(diff) => Ok(diff.base),
        ImpactPlan::Target(query) => Err(format!("not a diff: {query:?}").into()),
    }
}

#[test]
fn a_diff_is_true_or_a_base_revision() -> Check {
    assert_eq!(base(json!({"diff": true}))?, "HEAD");
    assert_eq!(base(json!({"diff": "HEAD"}))?, "HEAD");
    assert_eq!(base(json!({"diff": "main"}))?, "main");
    for absent in [json!(false), Value::Null] {
        let input = json!({"target": {"Auto": "alpha"}, "diff": absent});
        assert!(matches!(plan(input)?, ImpactPlan::Target(_)));
    }
    Ok(())
}

#[test]
fn diff_refusals_fit_either_surface_and_name_a_recovery() -> Check {
    for (input, what, recovery) in [
        (
            json!({"diff": ""}),
            "Atlas impact diff base",
            "pass HEAD for the current commit",
        ),
        (
            json!({"diff": "HEAD..main"}),
            "Atlas impact diff base",
            "without ranges",
        ),
        (
            json!({"diff": true, "target": {"Auto": "alpha"}}),
            "Atlas impact target together with diff",
            "not both",
        ),
        (
            json!({"diff": true, "cursor": "r1"}),
            "Atlas impact diff with a cursor",
            "without a cursor",
        ),
    ] {
        let Err(refusal) = plan(input.clone()) else {
            return Err(format!("{input} was accepted").into());
        };
        let refusal = refusal.to_string();
        assert!(refusal.contains(what), "{refusal}");
        assert!(refusal.contains(recovery), "{refusal}");
        assert!(!refusal.contains("--"), "a CLI flag spelling: {refusal}");
    }
    Ok(())
}
