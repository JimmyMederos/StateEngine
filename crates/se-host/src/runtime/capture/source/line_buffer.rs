//! Bounded streaming JSONL line accumulator that elides large base64 `"data"`
//! payloads strictly inside Claude `image`/`document` `"source"` objects so >4 MiB
//! screenshots advance capture cleanly without altering ordinary tool inputs or
//! permitting oversized non-media fields. A line within 4 MiB keeps every byte.
use se_types::{Result, SeError};

pub(super) const LINE: usize = 4 * 1024 * 1024;
/// Hard ceiling for a Claude JSONL line carrying embedded base64 image/document payloads.
const MEDIA_LINE_MAX: usize = 32 * 1024 * 1024;
/// Prefix kept inside a confirmed base64 `"data"` string before elision starts.
const MEDIA_DATA_KEEP: usize = 64 * 1024;
/// Threshold for eliding `"data"` inside a Claude media `"source"` object if
/// `"data"` appears before `"type": "base64"`.
const MEDIA_UNCONFIRMED_START: usize = LINE - 256 * 1024;
const MAX_JSON_DEPTH: usize = 64;
/// The kind of a logged request. It repeats the images of its message.
const REQUEST: &str = "api-request-blob";

/// Whether a line is only the zero bytes a power cut leaves where a record
/// was never written. There is nothing in it to read, now or later.
pub(super) fn never_written(line: &[u8]) -> bool {
    line.iter().all(|byte| matches!(byte, 0 | b'\n'))
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum KeyTag {
    Root,
    ArrayElem,
    Message,
    Content,
    Source,
    Other,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum PendingKey {
    None,
    Type,
    Message,
    Content,
    Source,
    Data,
    Other,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum TypeTag {
    None,
    User,
    /// The request a message went out with, which Claude logs beside it.
    Request,
    ToolResult,
    Media,
    Base64,
    Tainted,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum MemberPhase {
    ExpectKey,
    AfterKey,
    AwaitingValue,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ElidedChild {
    None,
    Source,
    MediaBlock,
    Other,
}

#[derive(Clone, Copy)]
struct ObjectFrame {
    key: KeyTag,
    kind: TypeTag,
    phase: MemberPhase,
    pending_key: PendingKey,
    elided_data: bool,
    elided_child: ElidedChild,
}

impl ObjectFrame {
    fn new(key: KeyTag) -> Self {
        Self {
            key,
            kind: TypeTag::None,
            phase: MemberPhase::ExpectKey,
            pending_key: PendingKey::None,
            elided_data: false,
            elided_child: ElidedChild::None,
        }
    }
}

#[derive(Clone, Copy)]
enum Frame {
    Array { key: KeyTag, elided_child: bool },
    Object(ObjectFrame),
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum EscapeState {
    None,
    PushedBackslash,
    HeldBackslash,
}

#[derive(Clone, Copy)]
struct DataState {
    escape: EscapeState,
    len: usize,
    base64: bool,
    field_elided: bool,
}

#[derive(Clone, Copy, Default)]
enum ScanMode {
    #[default]
    Outside,
    InKey {
        escaped: bool,
        overflow: bool,
    },
    InTypeValue {
        escaped: bool,
        overflow: bool,
    },
    InString {
        escaped: bool,
    },
    InDataValue(DataState),
}

#[derive(Default)]
pub(super) struct LineBuffer {
    buf: Vec<u8>,
    /// Every byte of a line something was elided from, while it is within the
    /// limit: only the end of the line tells whether it needed any elision.
    whole: Vec<u8>,
    raw_len: usize,
    str_buf: Vec<u8>,
    stack: Vec<Frame>,
    depth_overflow: usize,
    mode: ScanMode,
    stripped_media: bool,
    invalid_elision: bool,
}

impl LineBuffer {
    pub(super) fn clear(&mut self) {
        self.buf.clear();
        self.whole.clear();
        self.raw_len = 0;
        self.str_buf.clear();
        self.stack.clear();
        self.depth_overflow = 0;
        self.mode = ScanMode::Outside;
        self.stripped_media = false;
        self.invalid_elision = false;
    }

    pub(super) fn is_empty(&self) -> bool {
        self.raw_len == 0
    }

    pub(super) fn raw_len(&self) -> usize {
        self.raw_len
    }

    /// The line read, blank where it was never written.
    pub(super) fn bytes(&self) -> &[u8] {
        if never_written(&self.buf) {
            return &[];
        }
        if self.keeps_whole() {
            return &self.whole;
        }
        &self.buf
    }

    fn keeps_whole(&self) -> bool {
        self.stripped_media && self.raw_len <= LINE
    }

    /// Leave `bytes` out of the elided line.
    fn elide(&mut self, bytes: &[u8]) {
        if !self.stripped_media {
            self.stripped_media = true;
            if self.keeps_whole() {
                self.whole.clone_from(&self.buf);
            }
        }
        if self.keeps_whole() {
            self.whole.extend_from_slice(bytes);
        }
    }

    /// Push one raw byte. Returns `Ok(true)` when a complete `\n`-terminated line
    /// has been buffered and validated against size bounds.
    pub(super) fn push(&mut self, byte: u8, label: &str) -> Result<bool> {
        self.raw_len = self
            .raw_len
            .checked_add(1)
            .ok_or_else(|| SeError::too_large(label, MEDIA_LINE_MAX, usize::MAX))?;
        if self.raw_len > MEDIA_LINE_MAX {
            return Err(SeError::too_large(label, MEDIA_LINE_MAX, self.raw_len));
        }
        if self.raw_len > LINE && !self.whole.is_empty() {
            self.whole = Vec::new();
        }
        match self.mode {
            ScanMode::InDataValue(state) => self.push_in_data_value(byte, label, state)?,
            ScanMode::InKey { escaped, overflow } => {
                self.push_in_key(byte, label, escaped, overflow)?
            }
            ScanMode::InTypeValue { escaped, overflow } => {
                self.push_in_type_value(byte, label, escaped, overflow)?
            }
            ScanMode::InString { escaped } => {
                self.push_buf(byte, label)?;
                if escaped {
                    self.mode = ScanMode::InString { escaped: false };
                } else if byte == b'\\' {
                    self.mode = ScanMode::InString { escaped: true };
                } else if byte == b'"' {
                    self.finish_value_in_object();
                    self.mode = ScanMode::Outside;
                }
            }
            ScanMode::Outside => self.push_outside(byte, label)?,
        }
        if byte != b'\n' {
            return Ok(false);
        }
        // A line within the limit is taken whatever it is, with all its bytes:
        // refusing it would stop the capture for good.
        if self.raw_len > LINE
            && (self.invalid_elision
                || !(self.stripped_media && has_claude_base64_media(&self.buf)))
        {
            return Err(SeError::too_large(label, LINE, self.raw_len));
        }
        Ok(true)
    }

    fn is_claude_media_source_path(&self) -> bool {
        if self.depth_overflow > 0 {
            return false;
        }
        matches!(
            self.stack.as_slice(),
            [
                Frame::Object(ObjectFrame {
                    key: KeyTag::Root,
                    ..
                }),
                Frame::Object(ObjectFrame {
                    key: KeyTag::Message,
                    ..
                }),
                Frame::Array {
                    key: KeyTag::Content,
                    ..
                },
                Frame::Object(ObjectFrame {
                    key: KeyTag::ArrayElem,
                    ..
                }),
                Frame::Object(ObjectFrame {
                    key: KeyTag::Source,
                    ..
                }),
            ] | [
                Frame::Object(ObjectFrame {
                    key: KeyTag::Root,
                    ..
                }),
                Frame::Object(ObjectFrame {
                    key: KeyTag::Message,
                    ..
                }),
                Frame::Array {
                    key: KeyTag::Content,
                    ..
                },
                Frame::Object(ObjectFrame {
                    key: KeyTag::ArrayElem,
                    ..
                }),
                Frame::Array {
                    key: KeyTag::Content,
                    ..
                },
                Frame::Object(ObjectFrame {
                    key: KeyTag::ArrayElem,
                    ..
                }),
                Frame::Object(ObjectFrame {
                    key: KeyTag::Source,
                    ..
                }),
            ]
        )
    }

    fn current_source_has_base64(&self) -> bool {
        self.depth_overflow == 0
            && matches!(
                self.stack.last(),
                Some(Frame::Object(frame)) if frame.kind == TypeTag::Base64
            )
    }

    fn finish_value_in_object(&mut self) {
        if self.depth_overflow == 0
            && let Some(Frame::Object(frame)) = self.stack.last_mut()
            && frame.phase == MemberPhase::AwaitingValue
        {
            frame.phase = MemberPhase::AfterKey;
            frame.pending_key = PendingKey::None;
        }
    }

    fn push_in_key(
        &mut self,
        byte: u8,
        label: &str,
        escaped: bool,
        mut overflow: bool,
    ) -> Result<()> {
        self.push_buf(byte, label)?;
        if escaped {
            self.mode = ScanMode::InKey {
                escaped: false,
                overflow: true,
            };
        } else if byte == b'\\' {
            self.taint_current_object();
            self.mode = ScanMode::InKey {
                escaped: true,
                overflow: true,
            };
        } else if byte == b'"' {
            let pending = if overflow {
                PendingKey::Other
            } else {
                match self.str_buf.as_slice() {
                    b"type" => PendingKey::Type,
                    b"message" => PendingKey::Message,
                    b"content" => PendingKey::Content,
                    b"source" => PendingKey::Source,
                    b"data" => PendingKey::Data,
                    _ => PendingKey::Other,
                }
            };
            if self.depth_overflow == 0
                && let Some(Frame::Object(frame)) = self.stack.last_mut()
            {
                frame.phase = MemberPhase::AfterKey;
                frame.pending_key = pending;
            }
            self.mode = ScanMode::Outside;
        } else if self.str_buf.len() < 16 {
            self.str_buf.push(byte);
        } else {
            overflow = true;
            self.mode = ScanMode::InKey {
                escaped: false,
                overflow,
            };
        }
        Ok(())
    }

    fn push_in_type_value(
        &mut self,
        byte: u8,
        label: &str,
        escaped: bool,
        mut overflow: bool,
    ) -> Result<()> {
        self.push_buf(byte, label)?;
        if escaped {
            self.mode = ScanMode::InTypeValue {
                escaped: false,
                overflow: true,
            };
        } else if byte == b'\\' {
            self.mode = ScanMode::InTypeValue {
                escaped: true,
                overflow: true,
            };
        } else if byte == b'"' {
            if self.depth_overflow == 0
                && let Some(Frame::Object(frame)) = self.stack.last_mut()
                && frame.kind != TypeTag::Tainted
            {
                frame.kind = if overflow {
                    TypeTag::None
                } else {
                    match self.str_buf.as_slice() {
                        b"user" => TypeTag::User,
                        kind if kind == REQUEST.as_bytes() => TypeTag::Request,
                        b"tool_result" => TypeTag::ToolResult,
                        b"image" | b"document" => TypeTag::Media,
                        b"base64" => TypeTag::Base64,
                        _ => TypeTag::None,
                    }
                };
            }
            self.finish_value_in_object();
            self.mode = ScanMode::Outside;
        } else if self.str_buf.len() < 16 {
            self.str_buf.push(byte);
        } else {
            overflow = true;
            self.mode = ScanMode::InTypeValue {
                escaped: false,
                overflow,
            };
        }
        Ok(())
    }

    fn push_in_data_value(&mut self, byte: u8, label: &str, mut state: DataState) -> Result<()> {
        let confirmed = self.current_source_has_base64();
        if state.escape != EscapeState::None {
            let held = state.escape == EscapeState::HeldBackslash;
            if byte == b'/' && state.base64 {
                if held {
                    state.field_elided = true;
                    self.elide(b"\\/");
                } else {
                    self.push_buf(b'/', label)?;
                }
            } else {
                if state.field_elided {
                    self.invalid_elision = true;
                }
                state.base64 = false;
                if held {
                    self.push_buf(b'\\', label)?;
                }
                self.push_buf(byte, label)?;
            }
            state.escape = EscapeState::None;
            state.len += 1;
            self.mode = ScanMode::InDataValue(state);
            return Ok(());
        }
        if byte == b'"' {
            self.push_buf(byte, label)?;
            if state.field_elided
                && self.depth_overflow == 0
                && let Some(Frame::Object(frame)) = self.stack.last_mut()
            {
                frame.elided_data = true;
            }
            self.finish_value_in_object();
            self.mode = ScanMode::Outside;
            return Ok(());
        }
        if byte == b'\\' {
            let elide_pair = state.base64
                && ((confirmed && state.len + 2 > MEDIA_DATA_KEEP)
                    || (!confirmed && self.buf.len() + 2 > MEDIA_UNCONFIRMED_START));
            if !elide_pair {
                self.push_buf(b'\\', label)?;
            }
            state.escape = if elide_pair {
                EscapeState::HeldBackslash
            } else {
                EscapeState::PushedBackslash
            };
            state.len += 1;
            self.mode = ScanMode::InDataValue(state);
            return Ok(());
        }
        state.len += 1;
        let is_b64 =
            byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=' | b'-' | b'_');
        if state.base64 && is_b64 {
            let elide_now = (confirmed && state.len > MEDIA_DATA_KEEP)
                || (!confirmed && self.buf.len() >= MEDIA_UNCONFIRMED_START);
            if elide_now {
                state.field_elided = true;
                self.elide(&[byte]);
            } else {
                self.push_buf(byte, label)?;
            }
        } else {
            if state.field_elided {
                self.invalid_elision = true;
            }
            state.base64 = false;
            self.push_buf(byte, label)?;
        }
        self.mode = ScanMode::InDataValue(state);
        Ok(())
    }

    fn taint_current_object(&mut self) {
        if self.depth_overflow == 0
            && let Some(Frame::Object(frame)) = self.stack.last_mut()
        {
            frame.kind = TypeTag::Tainted;
        }
    }

    fn consume_non_string_value(&mut self) {
        if self.depth_overflow == 0
            && let Some(Frame::Object(frame)) = self.stack.last_mut()
            && frame.phase == MemberPhase::AwaitingValue
        {
            if frame.pending_key == PendingKey::Type && frame.kind != TypeTag::Tainted {
                frame.kind = TypeTag::None;
            }
            frame.phase = MemberPhase::AfterKey;
            frame.pending_key = PendingKey::None;
        }
    }

    fn next_container_key(&mut self) -> KeyTag {
        if self.depth_overflow > 0 {
            return KeyTag::Other;
        }
        match self.stack.last_mut() {
            None => KeyTag::Root,
            Some(Frame::Array { .. }) => KeyTag::ArrayElem,
            Some(Frame::Object(frame)) => {
                let tag = if frame.phase == MemberPhase::AwaitingValue {
                    if frame.pending_key == PendingKey::Type && frame.kind != TypeTag::Tainted {
                        frame.kind = TypeTag::None;
                    }
                    match frame.pending_key {
                        PendingKey::Message => KeyTag::Message,
                        PendingKey::Content => KeyTag::Content,
                        PendingKey::Source => KeyTag::Source,
                        _ => KeyTag::Other,
                    }
                } else {
                    KeyTag::Other
                };
                frame.phase = MemberPhase::AfterKey;
                frame.pending_key = PendingKey::None;
                tag
            }
        }
    }

    fn push_outside(&mut self, byte: u8, label: &str) -> Result<()> {
        self.push_buf(byte, label)?;
        match byte {
            b'"' => {
                if self.depth_overflow == 0
                    && let Some(Frame::Object(frame)) = self.stack.last()
                {
                    if frame.phase == MemberPhase::ExpectKey {
                        self.str_buf.clear();
                        self.mode = ScanMode::InKey {
                            escaped: false,
                            overflow: false,
                        };
                        return Ok(());
                    }
                    if frame.phase == MemberPhase::AwaitingValue
                        && frame.pending_key == PendingKey::Type
                    {
                        self.str_buf.clear();
                        self.mode = ScanMode::InTypeValue {
                            escaped: false,
                            overflow: false,
                        };
                        return Ok(());
                    }
                    if frame.phase == MemberPhase::AwaitingValue
                        && frame.pending_key == PendingKey::Data
                        && self.is_claude_media_source_path()
                    {
                        self.mode = ScanMode::InDataValue(DataState {
                            escape: EscapeState::None,
                            len: 0,
                            base64: true,
                            field_elided: false,
                        });
                        return Ok(());
                    }
                }
                self.mode = ScanMode::InString { escaped: false };
            }
            b'{' => {
                let key = self.next_container_key();
                if self.depth_overflow > 0 || self.stack.len() >= MAX_JSON_DEPTH {
                    self.depth_overflow += 1;
                } else {
                    self.stack.push(Frame::Object(ObjectFrame::new(key)));
                }
            }
            b'[' => {
                let key = self.next_container_key();
                if self.depth_overflow > 0 || self.stack.len() >= MAX_JSON_DEPTH {
                    self.depth_overflow += 1;
                } else {
                    self.stack.push(Frame::Array {
                        key,
                        elided_child: false,
                    });
                }
            }
            b'}' => self.pop_object(),
            b']' => {
                if self.depth_overflow > 0 {
                    self.depth_overflow -= 1;
                } else if let Some(Frame::Array { elided_child, .. }) = self.stack.pop()
                    && elided_child
                {
                    self.mark_parent_elided_child(ElidedChild::MediaBlock);
                }
            }
            b':' => {
                if self.depth_overflow == 0
                    && let Some(Frame::Object(frame)) = self.stack.last_mut()
                {
                    frame.phase = MemberPhase::AwaitingValue;
                }
            }
            b',' => {
                if self.depth_overflow == 0
                    && let Some(Frame::Object(frame)) = self.stack.last_mut()
                {
                    frame.phase = MemberPhase::ExpectKey;
                    frame.pending_key = PendingKey::None;
                }
            }
            _ if !byte.is_ascii_whitespace() => self.consume_non_string_value(),
            _ => {}
        }
        Ok(())
    }

    fn mark_parent_elided_child(&mut self, child: ElidedChild) {
        match self.stack.last_mut() {
            Some(Frame::Object(parent)) => {
                if parent.elided_child == ElidedChild::None || parent.elided_child == child {
                    parent.elided_child = child;
                } else {
                    self.invalid_elision = true;
                }
            }
            Some(Frame::Array { elided_child, .. }) => *elided_child = true,
            None => {}
        }
    }

    fn pop_object(&mut self) {
        if self.depth_overflow > 0 {
            self.depth_overflow -= 1;
            return;
        }
        let Some(Frame::Object(closed)) = self.stack.pop() else {
            return;
        };
        let depth = self.stack.len();
        if closed.elided_data {
            if closed.key != KeyTag::Source || closed.kind != TypeTag::Base64 {
                self.invalid_elision = true;
            } else {
                self.mark_parent_elided_child(ElidedChild::Source);
            }
        }
        if closed.elided_child != ElidedChild::None {
            let valid = match (depth, closed.elided_child) {
                (5, ElidedChild::Source) => closed.kind == TypeTag::Media,
                (3, ElidedChild::Source) => closed.kind == TypeTag::Media,
                (3, ElidedChild::MediaBlock) => closed.kind == TypeTag::ToolResult,
                (1, _) => closed.key == KeyTag::Message && closed.kind != TypeTag::Tainted,
                (0, _) => matches!(closed.kind, TypeTag::User | TypeTag::Request),
                _ => false,
            };
            if !valid {
                self.invalid_elision = true;
            } else if depth > 0 {
                self.mark_parent_elided_child(ElidedChild::Other);
            }
        }
    }

    fn push_buf(&mut self, byte: u8, label: &str) -> Result<()> {
        self.buf.push(byte);
        if self.keeps_whole() {
            self.whole.push(byte);
        }
        if self.buf.len() > LINE {
            return Err(SeError::too_large(label, LINE, self.raw_len));
        }
        Ok(())
    }
}

fn is_base64_media_block(block: &serde_json::Value) -> bool {
    matches!(
        block.get("type").and_then(serde_json::Value::as_str),
        Some("image" | "document")
    ) && block
        .get("source")
        .and_then(|s| s.get("type"))
        .and_then(serde_json::Value::as_str)
        == Some("base64")
}

fn has_claude_base64_media(buf: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(buf) else {
        return false;
    };
    let kind = value.get("type").and_then(serde_json::Value::as_str);
    if !matches!(kind, Some("user" | REQUEST)) {
        return false;
    }
    let Some(blocks) = value
        .get("message")
        .and_then(|m| m.get("content"))
        .and_then(serde_json::Value::as_array)
    else {
        return false;
    };
    blocks.iter().any(|block| {
        if is_base64_media_block(block) {
            return true;
        }
        block.get("type").and_then(serde_json::Value::as_str) == Some("tool_result")
            && block
                .get("content")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|parts| parts.iter().any(is_base64_media_block))
    })
}
