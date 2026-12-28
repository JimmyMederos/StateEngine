//! What `se agent import` refuses, repeats, and admits it could not keep.
use crate::home::*;
use serde_json::{Value, json};
use std::fs;

/// Protects: a taken name changes nothing; the same request returns the agent
/// it created; the same key for anything else is refused.
#[test]
fn an_import_never_overwrites_and_repeats_safely() -> Check {
    let home = Home::new("taken-home")?;
    home.json(&[
        "agent",
        "add",
        "resident",
        "--provider",
        "claude",
        "--role",
        "Lives here",
    ])?;
    let mut arriving = bundle("resident");
    arriving["agent"]["role"] = json!("Wants in");
    arriving["working_note"] =
        json!({"text": "arriving", "saved_at_us": 1_760_000_000_000_000_i64});
    arriving["history"] = conversation(4, "words");
    let file = save(&home, "resident.json", &arriving)?;
    let mut other = arriving.clone();
    other["agent"]["role"] = json!("Someone else");
    let other = save(&home, "other.json", &other)?;

    let before = (home.events()?, home.agent("resident")?);
    let taken = home.refused(&["agent", "import", &file])?;
    assert_eq!(
        (&taken["code"], &taken["committed"]),
        (&json!("agent-name-conflict"), &json!("no")),
        "{taken}"
    );
    assert!(taken["remedy"].to_string().contains("--name"), "{taken}");
    assert_eq!((home.events()?, home.agent("resident")?), before);

    for hosted in [false, true] {
        if hosted {
            home.up()?;
        }
        let name = if hosted { "hosted" } else { "direct" };
        let args = ["agent", "import", &file, "--name", name, "--key", name];
        let first = home.json(&args)?;
        assert_eq!(
            (&first["outcome"], &first["turns"]),
            (&json!("imported"), &json!(4))
        );
        let events = home.events()?;
        let again = home.json(&args)?;
        assert_eq!(again["outcome"], "existing", "{again}");
        assert_eq!(again["agent"]["id"], first["agent"]["id"]);
        assert_eq!(again["commit"]["event_id"], first["commit"]["event_id"]);
        for changed in [
            ["agent", "import", &file, "--name", "renamed", "--key", name],
            ["agent", "import", &other, "--name", name, "--key", name],
        ] {
            let refused = home.refused(&changed)?;
            assert_eq!(refused["code"], "idempotency-key-reused", "{refused}");
        }
        assert_eq!(home.events()?, events);
    }
    assert_eq!(home.names()?, ["main", "resident", "direct", "hosted"]);
    assert_eq!(home.agent("direct")?["role"], "Wants in");
    assert_eq!(home.said("direct")?.len(), 4);
    Ok(())
}

/// Protects: whatever this version cannot keep is named, and what this home
/// still needs is said before the first launch, never guessed.
#[test]
fn an_import_names_what_it_could_not_keep() -> Check {
    let home = Home::new("newer-home")?;
    let mut newer = bundle("pioneer");
    newer["agent"]["profile"] = json!("lab");
    newer["agent"]["permission"] = json!("bypass");
    newer["agent"]["harness"] = json!("lab-harness");
    newer["agent"]["provider"] = json!("acp");
    newer["agent"]["mood"] = json!("curious");
    newer["agent"]["empty"] = json!(null);
    newer["avatar"] = json!({"kind": "image"});
    newer["history"] = conversation(4, "words");
    let history = &mut newer["history"];
    history["sessions"][0]["branch"] = json!("main");
    for turn in history["turns"].as_array_mut().ok_or("turns")? {
        turn["emotion"] = json!("\u{1b}[31mjoy");
    }
    let sessions = history["sessions"].as_array_mut().ok_or("sessions")?;
    let mut alien = sessions[0].clone();
    alien["provider"] = json!("martian");
    sessions.push(alien);
    let turns = history["turns"].as_array_mut().ok_or("turns")?;
    turns.push(json!({
        "session": 0, "at_us": 1_760_000_009_000_000_i64, "role": "assistant",
        "published": {
            "conversation": "conversation", "harness": "fixture", "model_provider": "fixture",
            "model": "fixture-1", "turn": "published-1", "occurred_at_us": 1_760_000_009_000_000_i64,
            "prose": { "text": "said", "tone": "warm" },
        },
    }));
    let mut lost = turns[0].clone();
    lost["session"] = json!(1);
    turns.push(lost.clone());
    lost["session"] = json!(0);
    lost["role"] = json!("oracle");
    turns.push(lost);
    let file = save(&home, "newer.json", &newer)?;

    let imported = home.json(&["agent", "import", &file])?;
    let unsupported = imported["unsupported"].as_array().ok_or("unsupported")?;
    let counted: Vec<_> = unsupported
        .iter()
        .map(|field| {
            (
                text(&field["path"]),
                field["count"].as_u64().unwrap_or_default(),
            )
        })
        .collect();
    let expected = [
        ("agent.mood", 1),
        ("avatar", 1),
        ("history.sessions[].branch", 2),
        ("history.turns[].emotion", 6),
        ("history.turns[].published.prose.tone", 1),
        ("history.sessions[]", 1),
        ("history.turns[]", 1),
        ("history.turns[]", 1),
    ];
    assert_eq!(
        counted,
        expected.map(|(path, count)| (path.to_owned(), count)),
        "{imported}"
    );
    assert_eq!(
        (&imported["turns"], &imported["sessions"]),
        (&json!(5), &json!(1))
    );
    let warnings = imported["warnings"].to_string();
    assert!(
        warnings.contains("se agent configure pioneer --harness")
            && warnings.contains("`lab` is not defined"),
        "{warnings}"
    );
    let plain = home.plain(&["agent", "import", &file, "--name", "second"])?;
    assert!(
        plain.contains("Not kept from the bundle:") && plain.contains("agent.mood (1)"),
        "{plain}"
    );

    // The bundle's word never grants a permission this home did not define.
    let profile = |home: &Home| -> Fallible<Value> {
        let events = home.events()?;
        let saved = events.iter().find(|event| {
            event["kind"] == "profile.saved" && event["payload"]["agent"]["name"] == "pioneer"
        });
        Ok(saved.ok_or("profile")?["payload"]["profile"].clone())
    };
    assert_eq!(
        profile(&home)?["permission"],
        "ReadOnly",
        "{}",
        profile(&home)?
    );
    home.add_harness("lab-harness")?;
    home.refused(&["launch", "pioneer", "--detach"])?;
    home.json(&["agent", "configure", "pioneer", "--profile", "default"])?;
    home.json(&["launch", "pioneer", "--detach"])?;
    Ok(())
}

/// Protects: only a bounded, regular, well-formed bundle is read, and a bad
/// one is refused before anything is written.
#[test]
fn an_import_reads_only_a_real_bundle() -> Check {
    let home = Home::new("wary-home")?;
    let good = save(&home, "good.json", &bundle("honest"))?;
    let large = home.file("large.json");
    fs::write(&large, vec![b' '; 960 * 1024 + 1])?;
    let folder = home.root.path().display().to_string();
    let mut broken = vec![large, folder, home.file("missing.json")];
    #[cfg(unix)]
    {
        let link = home.file("link.json");
        std::os::unix::fs::symlink(&good, &link)?;
        let pipe = home.file("pipe.json");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&pipe)
                .status()?
                .success()
        );
        broken.extend([link, pipe]);
    }
    let change = |path: &str, edit: &dyn Fn(&mut Value)| -> Fallible<String> {
        let mut value = bundle("honest");
        value["history"] = conversation(2, "words");
        edit(&mut value);
        save(&home, path, &value)
    };
    broken.extend([
        change("version.json", &|it| {
            it["schema"] = json!("se.agent-bundle/v2")
        })?,
        change("other.json", &|it| it["schema"] = json!("se.handoff/v1"))?,
        change("name.json", &|it| it["agent"]["name"] = json!("-bad\nname"))?,
        change("provider.json", &|it| {
            it["agent"]["provider"] = json!("martian")
        })?,
        change("place.json", &|it| {
            it["history"]["turns"][0]["session"] = json!(7)
        })?,
        change("time.json", &|it| {
            it["history"]["turns"][0]["at_us"] = json!(-1)
        })?,
        change("shape.json", &|it| it["agent"] = json!([]))?,
        // Values without names could say one thing to whoever checks a
        // permission and another to whoever saves it.
        change("unnamed.json", &|it| {
            it["agent"] = json!([
                "honest",
                null,
                "claude",
                null,
                null,
                null,
                {},
                "default",
                "workspace-write"
            ]);
        })?,
        change("note.json", &|it| {
            it["working_note"] = json!({"text": "x".repeat(16 * 1024 + 1), "saved_at_us": 1});
        })?,
        change("deep.json", &|it| {
            it["deep"] = (0..40).fold(json!(1), |inner, _| json!([inner]));
        })?,
    ]);
    let events = home.events()?;
    for hosted in [false, true] {
        if hosted {
            home.up()?;
        }
        for path in &broken {
            let refused = home.refused(&["agent", "import", path])?;
            assert_eq!(refused["committed"], "no", "{path}: {refused}");
        }
    }
    assert_eq!(home.events()?, events);
    let version = home.refused(&["agent", "import", &home.file("version.json")])?;
    assert_eq!(version["code"], "feature-unavailable", "{version}");
    assert!(
        version["remedy"].to_string().contains("Update StateEngine"),
        "{version}"
    );

    let piped = home.json_from(&fs::read(&good)?, &["agent", "import", "-"])?;
    assert_eq!(piped["agent"]["name"], "honest");
    assert_eq!(home.names()?, ["main", "honest"]);
    Ok(())
}

/// Protects: however much of a bundle is unknown and however long its labels
/// are, a running host's reply to the committed import still fits.
#[test]
fn a_committed_import_always_gets_its_reply() -> Check {
    let home = Home::new("crowded-home")?;
    let mut crowded = bundle("crowd");
    let long = "\\\"".repeat(20_000);
    for label in ["project_id", "project", "agent_id", "exported_at"] {
        crowded["source"][label] = json!(long);
    }
    for at in 0..200 {
        crowded[format!("{at} {}", "\"".repeat(400))] = json!(1);
    }
    crowded["history"] = conversation(1000, "words");
    let turns = crowded["history"]["turns"].as_array_mut().ok_or("turns")?;
    for (at, turn) in turns.iter_mut().enumerate().skip(10) {
        turn["role"] = json!(format!("{at} {}", "\"".repeat(80)));
    }
    let file = save(&home, "crowded.json", &crowded)?;
    home.up()?;
    let imported = home.json(&["agent", "import", &file])?;
    assert_eq!(
        (&imported["outcome"], &imported["turns"]),
        (&json!("imported"), &json!(10))
    );
    let unsupported = imported["unsupported"].as_array().ok_or("unsupported")?;
    assert_eq!(unsupported.len(), 65);
    let counted: u64 = unsupported
        .iter()
        .filter_map(|field| field["count"].as_u64())
        .sum();
    assert_eq!(counted, 200 + 990, "{unsupported:?}");
    Ok(())
}
