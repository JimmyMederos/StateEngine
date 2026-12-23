//! Target extents let callers choose a bounded read without embedding source.
use super::*;

pub(super) fn location(path: &RelativePath, span: Option<Span>) -> String {
    let mut output = escape(path.as_str());
    if let Some(span) = span {
        output.push_str(&format!(":{}", extent(span)));
    }
    output
}

/// The lines a span covers and, when measured, its size: `12-20 (240 B)`.
pub(super) fn extent(span: Span) -> String {
    // A measured extent ends exclusively, so an end at column zero is on the
    // next line. A line-only span has no measured bytes and names its last
    // line itself.
    let measured = span.end_byte > span.start_byte;
    let last = if measured && span.end.byte_column == 0 && span.end.line > span.start.line {
        span.end.line - 1
    } else {
        span.end.line
    };
    let mut output = span.start.line.to_string();
    if last > span.start.line {
        output.push_str(&format!("-{last}"));
    }
    // An empty byte range is an extent nobody measured, not zero bytes, so it
    // shows no size at all; JSON keeps the raw span.
    if measured {
        output.push_str(&format!(" ({} B)", span.end_byte - span.start_byte));
    }
    output
}

pub(super) fn pointer(value: &CodePointer) -> String {
    location(&value.path, value.span) + freshness(value.freshness)
}

/// What a reader must know of a file that may have changed since it was read.
pub(super) fn freshness(value: SnapshotFreshness) -> &'static str {
    match value {
        SnapshotFreshness::Current => "",
        SnapshotFreshness::Stale => " [stale]",
        SnapshotFreshness::Unknown => " [unverified revision]",
    }
}
