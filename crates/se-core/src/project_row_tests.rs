//! The project-row fold over every lifecycle shape a recovery can meet.
use super::*;
use se_store::Expected;
use se_types::{NativePath, ProjectId};

type Check = Result<(), Box<dyn std::error::Error>>;
type Body = EventBody<String>;

fn ids() -> Result<(ProjectId, HumanId), Box<dyn std::error::Error>> {
    let project = ProjectId::from_parts(1_700_000_100_000, [7; 10])?;
    let owner = "hu_01a20a75-0000-7000-8000-000000000002".parse()?;
    Ok((project, owner))
}

/// A native absolute root on every platform, under the system temp folder.
fn root(name: &str) -> Result<Root, Box<dyn std::error::Error>> {
    let path = std::env::temp_dir().join(name);
    Ok(Root {
        canonical_key: path.to_string_lossy().as_bytes().to_vec(),
        path: NativePath::from_local(path)?,
    })
}

fn registered() -> Result<Body, Box<dyn std::error::Error>> {
    let (project, owner) = ids()?;
    Ok(EventBody::ProjectRegistered {
        project,
        name: "demo".into(),
        roots: vec![root("se-demo-before")?],
        owner,
        history_from: None,
        expected: Expected::Absent,
    })
}

#[test]
fn moved_project_keeps_owner_name_and_new_root() -> Check {
    let (project, owner) = ids()?;
    let moved: Body = EventBody::ProjectMoved {
        project,
        name: "demo".into(),
        from: vec![root("se-demo-before")?],
        to: root("se-demo-after")?,
        head: None,
        branch: None,
        expected: Expected::Absent,
    };
    match fold(&registered()?, &moved)? {
        ProjectRow::Repository {
            project: id,
            owner: found,
            name,
            roots,
        } => {
            assert_eq!(id, ids()?.0);
            assert_eq!(found, owner);
            assert_eq!(name, "demo");
            assert_eq!(roots.len(), 1);
            assert_eq!(roots[0].canonical_key, root("se-demo-after")?.canonical_key);
        }
        other => return Err(format!("moved project folded as {other:?}").into()),
    }
    Ok(())
}

#[test]
fn coordination_home_folds_with_its_owner() -> Check {
    let (home, owner) = ids()?;
    let created: Body = EventBody::CoordinationHomeCreated {
        home,
        name: "Chief of Staff".into(),
        owner: owner.clone(),
        expected: Expected::Absent,
    };
    let row = fold(&created, &created)?;
    assert_eq!(row.owner(), &owner);
    assert!(
        matches!(row, ProjectRow::CoordinationHome { ref name, .. } if name == "Chief of Staff")
    );
    Ok(())
}

#[test]
fn removed_project_keeps_owner_and_contradictions_refuse() -> Check {
    let (project, owner) = ids()?;
    let removed: Body = EventBody::ProjectRemoved {
        project: project.clone(),
        expected: Expected::Absent,
        witnesses: Vec::new(),
        preserved: Vec::new(),
    };
    let row = fold(&registered()?, &removed)?;
    assert!(matches!(row, ProjectRow::Removed { owner: ref found } if *found == owner));
    let home: Body = EventBody::CoordinationHomeCreated {
        home: project,
        name: "Chief of Staff".into(),
        owner,
        expected: Expected::Absent,
    };
    assert!(fold(&registered()?, &home).is_err());
    assert!(fold(&home, &registered()?).is_err());
    assert!(fold(&removed, &removed).is_err());
    Ok(())
}
