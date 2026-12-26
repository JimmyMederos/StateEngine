//! The definitions a name stands for: declarations first, then a type's
//! fields and enum values, then the headings and keys of documents and data.
use crate::index::{
    Result,
    extract::{
        Grammar, SymbolKind,
        declared::{norm_segment, parse_qualified, qualifiers_match},
        generic::spelling,
        rust::macros::CallArg,
    },
    store::{ReadSnapshot, Reader},
};
use crate::query::made::{Judge, Verdict};
use crate::query::target::{
    FileRef, LESSER_KINDS, MAX_DEFINITIONS, MAX_SCANNED_DEFINITIONS, MEMBER_KINDS, Owner,
    SYMBOL_SELECT, SymbolRef, ancestor_names, attach_owners, symbol_row,
};
use rusqlite::params;
use std::collections::HashSet;

/// Every definition of a name, by path then line, up to [`MAX_DEFINITIONS`];
/// the flag says more exist. Qualified names (`module::symbol`, `Type::method`,
/// `pkg.mod.Class.method`) narrow by parent-symbol chain and file/module path.
pub(crate) fn symbols_named(
    snapshot: &ReadSnapshot<'_>,
    text: &str,
) -> Result<(Vec<SymbolRef>, bool)> {
    named_among(snapshot, None, text)
}

/// The definitions of a name in one file.
pub(in crate::query) fn named_in_file(
    snapshot: &ReadSnapshot<'_>,
    file: &FileRef,
    text: &str,
) -> Result<(Vec<SymbolRef>, bool)> {
    named_among(snapshot, Some(file.id), text)
}

fn named_among(
    snapshot: &ReadSnapshot<'_>,
    file: Option<i64>,
    text: &str,
) -> Result<(Vec<SymbolRef>, bool)> {
    // PHP parts a namespace with `\`.
    let joined = text.trim_start_matches('\\').replace('\\', "::");
    let (qualifiers, name) = parse_qualified(&joined);
    let mut found = named_as(snapshot, file, &qualifiers, name)?;
    if found.0.is_empty() && !qualifiers.is_empty() {
        found = named_as(snapshot, file, &qualifiers, &format!("r#{name}"))?;
    }
    if found.0.is_empty() && !qualifiers.is_empty() {
        // `plot.growth` in R is a name in one piece.
        found = named_as(snapshot, file, &[], text)?;
    }
    if found.0.is_empty() {
        return named_in_full(snapshot, file, text);
    }
    if !qualifiers.is_empty() {
        // `task Driver::stop` gives a body to what `class Driver` declares.
        for symbol in named_in_full(snapshot, file, text)?.0 {
            let listed = Grammar::detect(&symbol.file.path).listed().is_some();
            if listed && found.0.iter().all(|known| known.id != symbol.id) {
                found.0.push(symbol);
            }
        }
        found.0.truncate(MAX_DEFINITIONS);
    }
    Ok(found)
}

/// The definitions whose own header writes the scope or sigil `text` does:
/// `s:save` in Vim, `shop::pay` in Lisp, `$count`.
fn named_in_full(
    snapshot: &ReadSnapshot<'_>,
    file: Option<i64>,
    text: &str,
) -> Result<(Vec<SymbolRef>, bool)> {
    let Some(name) = spelling::plain(text) else {
        for text in spelling::decorated(text) {
            let found = named_as(snapshot, file, &[], &text)?;
            if !found.0.is_empty() {
                return Ok(found);
            }
        }
        return Ok((Vec::new(), false));
    };
    let (mut found, capped) = named_as(snapshot, file, &[], name)?;
    let header = |symbol: &SymbolRef| symbol.sig.clone().unwrap_or_default();
    found.retain(|symbol| spelling::declares(&header(symbol), text));
    if found
        .iter()
        .any(|symbol| spelling::writes(&header(symbol), text))
    {
        found.retain(|symbol| spelling::writes(&header(symbol), text));
    }
    Ok((found, capped))
}

fn named_as(
    snapshot: &ReadSnapshot<'_>,
    file: Option<i64>,
    qualifiers: &[&str],
    name: &str,
) -> Result<(Vec<SymbolRef>, bool)> {
    let Some(token) = (!name.is_empty())
        .then(|| snapshot.token_id(&name.to_lowercase()))
        .transpose()?
        .flatten()
    else {
        return Ok((Vec::new(), false));
    };
    let mut named = Named {
        snapshot,
        file,
        token,
        qualifiers,
        name,
        judge: Judge::default(),
        declared: Tiers::default(),
        members: Tiers::default(),
        data: Tiers::default(),
        guesses: Tiers::default(),
        cut: false,
    };
    named.scan(false)?;
    if !named.qualifiers.is_empty() || named.declared.exact_name.is_empty() {
        named.scan(true)?;
    }
    let cut = named.cut;
    let mut found = named.best();
    let capped = cut || found.len() > MAX_DEFINITIONS;
    found.truncate(MAX_DEFINITIONS);
    attach_owners(snapshot, &mut found)?;
    Ok((found, capped))
}

/// One name being looked up.
struct Named<'a> {
    snapshot: &'a ReadSnapshot<'a>,
    file: Option<i64>,
    token: i64,
    qualifiers: &'a [&'a str],
    name: &'a str,
    judge: Judge,
    declared: Tiers,
    /// Fields and enum values.
    members: Tiers,
    /// Headings, keys and items.
    data: Tiers,
    /// Names passed to a macro nothing indexed defines: worth an answer only
    /// when nothing else has one.
    guesses: Tiers,
    /// More definitions exist than one answer judges.
    cut: bool,
}

/// Definitions of a name by how exactly they match what was asked.
#[derive(Default)]
struct Tiers {
    /// Both the name and its qualifiers are spelled exactly so.
    exact: Vec<SymbolRef>,
    exact_name: Vec<SymbolRef>,
    any: Vec<SymbolRef>,
}

impl Tiers {
    fn add(&mut self, symbol: SymbolRef, name: &str, qualified: bool) {
        if symbol.name == name && qualified {
            self.exact.push(symbol);
        } else if symbol.name == name && self.exact_name.len() <= MAX_DEFINITIONS {
            self.exact_name.push(symbol);
        } else if self.any.len() <= MAX_DEFINITIONS {
            self.any.push(symbol);
        }
    }

    fn full(&self, qualified: bool) -> bool {
        self.exact.len() > MAX_DEFINITIONS
            || (!qualified && self.exact_name.len() > MAX_DEFINITIONS)
    }
}

impl Named<'_> {
    /// The best matches. A declaration wins over a member spelled as exactly,
    /// and an exact spelling over either in another case.
    fn best(self) -> Vec<SymbolRef> {
        let (mut declared, members) = (self.declared, self.members);
        let (data, guesses) = (self.data, self.guesses);
        // `Store.get` may be one type's method and another's property.
        if !declared.exact.is_empty() {
            let own: HashSet<i64> = declared.exact.iter().map(|s| s.file.id).collect();
            let other = |symbol: &SymbolRef| !own.contains(&symbol.file.id);
            declared
                .exact
                .extend(members.exact.iter().filter(|s| other(s)).cloned());
        }
        [
            declared.exact,
            members.exact,
            data.exact,
            declared.exact_name,
            members.exact_name,
            data.exact_name,
            declared.any,
            members.any,
            data.any,
            guesses.exact,
            guesses.exact_name,
            guesses.any,
        ]
        .into_iter()
        .find(|tier| !tier.is_empty())
        .unwrap_or_default()
    }

    /// Judge the declarations of the name, or the `lesser` kinds that share it.
    fn scan(&mut self, lesser: bool) -> Result<()> {
        let scan = MAX_SCANNED_DEFINITIONS as i64 + 1;
        let qualified = !self.qualifiers.is_empty();
        let context = if qualified {
            "AND ((s.parent IS NOT NULL AND (vp.tok = ?4
                OR (length(vp.tok) >= length(?4) + 2 AND substr(vp.tok, -length(?4) - 2) = '::' || ?4)
                OR (length(vp.tok) >= length(?4) + 1 AND substr(vp.tok, -length(?4) - 1) = '.' || ?4)))
              OR (s.parent IS NULL AND (?5 = '' OR s.accuracy >= 16
                OR instr(lower(replace(f.path, '-', '_')), ?5) > 0)))"
        } else {
            "AND ?4 IS NOT NULL AND ?5 IS NOT NULL"
        };
        let sql = format!(
            "SELECT s.id, s.key, v.tok, s.sig, s.kind, s.line, s.end_line,
                f.id, f.path, f.key, f.lang, f.flags, f.hash, s.parent, s.accuracy
                FROM sym s JOIN vocab v ON v.id = s.name JOIN files f ON f.id = s.file
                LEFT JOIN sym p ON p.id = s.parent LEFT JOIN vocab vp ON vp.id = p.name
                WHERE s.name=?1 AND (?3 IS NULL OR s.file=?3)
                  AND (COALESCE(s.kind, 0) IN {LESSER_KINDS}) = ?6 {context}
                ORDER BY s.kind NOT IN {MEMBER_KINDS}, f.path, s.line, s.id LIMIT ?2"
        );
        let last = self.qualifiers.last().copied().unwrap_or("");
        let normal = norm_segment(last);
        let needle = if last.eq_ignore_ascii_case("crate") || !normal.is_ascii() {
            ""
        } else {
            normal.as_str()
        };
        let snapshot = self.snapshot;
        let mut select = snapshot.connection().prepare_cached(&sql)?;
        let mut rows = select.query(params![
            self.token,
            scan,
            self.file,
            last.to_lowercase(),
            needle,
            lesser
        ])?;
        let mut scanned = 0usize;
        while let Some(row) = rows.next()? {
            let mut symbol = symbol_row(row)?;
            let parent: Option<i64> = row.get(13)?;
            let made = row.get::<_, Option<i64>>(14)?.and_then(CallArg::from_code);
            scanned += 1;
            let full = if lesser {
                self.members.full(qualified) || self.data.full(qualified)
            } else {
                self.declared.full(qualified)
            };
            if scanned > MAX_SCANNED_DEFINITIONS || full {
                self.cut = true;
                break;
            }
            let mut ancestors = if qualified {
                ancestor_names(snapshot, parent)?
            } else {
                Vec::new()
            };
            let mut guess = false;
            if let Some(arg) = made {
                let sig = symbol.sig.as_deref().unwrap_or("");
                match self
                    .judge
                    .verdict(snapshot.connection(), &symbol.file.path, sig, arg)?
                {
                    Verdict::Uses => continue,
                    Verdict::Declares { kind, owner } => {
                        symbol.kind = Some(kind);
                        ancestors.extend(owner.clone());
                        symbol.owner = owner.map(|name| Owner {
                            name,
                            line: symbol.line,
                            end_line: symbol.end_line,
                        });
                    }
                    Verdict::Unknown if arg.index > 0 => continue,
                    Verdict::Unknown if symbol.kind == Some(SymbolKind::Function) => continue,
                    Verdict::Unknown => guess = true,
                }
            }
            let mut exact = false;
            if qualified {
                let path = &symbol.file.path;
                let Some(same_case) = qualifiers_match(self.qualifiers, path, &ancestors) else {
                    continue;
                };
                exact = same_case;
            }
            let tier = if guess {
                &mut self.guesses
            } else if symbol.is_member() {
                &mut self.members
            } else if lesser {
                &mut self.data
            } else {
                &mut self.declared
            };
            tier.add(symbol, self.name, exact);
        }
        Ok(())
    }
}

/// The other declarations and members a name stands for, beside the ones an
/// answer is about.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Namesakes {
    /// The first few, by path then line.
    pub shown: Vec<SymbolRef>,
    pub total: usize,
    /// How many of them are fields or enum values.
    pub members: usize,
}

pub(super) fn is_data(symbol: &SymbolRef) -> bool {
    use SymbolKind::{Item, Key, Section};
    matches!(symbol.kind, Some(Section | Key | Item))
}

/// Namesakes listed for one answer.
const MAX_NAMESAKES: usize = 3;

/// What else the name of the resolved `symbols` stands for: the fields, enum
/// values and data keys spelled so, those of the same file first, and for one
/// of those the declarations too, however they are cased. An answer about a
/// declaration never lists the others itself, and one about a member may
/// count uses that belong to another.
pub fn namesakes(reader: &Reader, symbols: &[SymbolRef]) -> Result<Namesakes> {
    let Some(first) = symbols.first() else {
        return Ok(Namesakes::default());
    };
    let snapshot = reader.snapshot()?;
    let Some(token) = snapshot.token_id(&first.name.to_lowercase())? else {
        return Ok(Namesakes::default());
    };
    let sql = format!(
        "{SYMBOL_SELECT} WHERE s.name=?1 AND (?2 OR s.kind IN {LESSER_KINDS})
           AND COALESCE(s.accuracy, 0) < 16 AND COALESCE(s.kind, 0) != ?3
         ORDER BY s.kind IN {LESSER_KINDS}, s.file != ?4, s.kind NOT IN {MEMBER_KINDS},
           f.path, s.line, s.id LIMIT ?5"
    );
    let mut select = snapshot.connection().prepare_cached(&sql)?;
    let rows = select.query_map(
        params![
            token,
            first.is_member() || is_data(first),
            SymbolKind::Impl.code(),
            first.file.id,
            MAX_SCANNED_DEFINITIONS as i64
        ],
        symbol_row,
    )?;
    let mut out = Namesakes::default();
    for row in rows {
        let symbol = row?;
        let spelled = symbol.name == first.name || !(symbol.is_member() || is_data(&symbol));
        if !spelled || symbols.iter().any(|known| known.id == symbol.id) {
            continue;
        }
        out.total += 1;
        out.members += usize::from(symbol.is_member());
        if out.shown.len() < MAX_NAMESAKES {
            out.shown.push(symbol);
        }
    }
    drop(select);
    attach_owners(&snapshot, &mut out.shown)?;
    Ok(out)
}
