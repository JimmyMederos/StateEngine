//! What a symbol is, and how far an outline of it can be trusted.

/// What a symbol declares; stored as `sym.kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SymbolKind {
    Module = 1,
    Function = 2,
    Method = 3,
    Struct = 4,
    Enum = 5,
    Interface = 6,
    Impl = 7,
    Class = 8,
    Type = 9,
    Const = 10,
    Variable = 11,
    Macro = 12,
    Namespace = 13,
    Section = 14,
    Table = 15,
    Key = 16,
    Item = 17,
    Target = 18,
    Stage = 19,
    Test = 20,
    /// One value of an enum or sum type, held by that type.
    Variant = 21,
    /// A named field or property, held by its type.
    Field = 22,
}

impl SymbolKind {
    pub fn code(self) -> i64 {
        self as i64
    }

    /// The kind stored as `code`, if this version knows it.
    pub fn from_code(code: i64) -> Option<Self> {
        const ALL: [SymbolKind; 22] = [
            SymbolKind::Module,
            SymbolKind::Function,
            SymbolKind::Method,
            SymbolKind::Struct,
            SymbolKind::Enum,
            SymbolKind::Interface,
            SymbolKind::Impl,
            SymbolKind::Class,
            SymbolKind::Type,
            SymbolKind::Const,
            SymbolKind::Variable,
            SymbolKind::Macro,
            SymbolKind::Namespace,
            SymbolKind::Section,
            SymbolKind::Table,
            SymbolKind::Key,
            SymbolKind::Item,
            SymbolKind::Target,
            SymbolKind::Stage,
            SymbolKind::Test,
            SymbolKind::Variant,
            SymbolKind::Field,
        ];
        ALL.into_iter().find(|kind| kind.code() == code)
    }

    /// The lowercase name shown to users.
    pub fn name(self) -> &'static str {
        match self {
            Self::Module => "module",
            Self::Function => "function",
            Self::Method => "method",
            Self::Struct => "struct",
            Self::Enum => "enum",
            Self::Interface => "interface",
            Self::Impl => "impl",
            Self::Class => "class",
            Self::Type => "type",
            Self::Const => "const",
            Self::Variable => "variable",
            Self::Macro => "macro",
            Self::Namespace => "namespace",
            Self::Section => "section",
            Self::Table => "table",
            Self::Key => "key",
            Self::Item => "item",
            Self::Target => "target",
            Self::Stage => "stage",
            Self::Test => "test",
            Self::Variant => "variant",
            Self::Field => "field",
        }
    }

    /// A part of a type's own declaration rather than a declaration of its
    /// own: outlines, hubs and rankings put these after everything else.
    pub fn is_member(self) -> bool {
        matches!(self, Self::Variant | Self::Field)
    }

    pub(super) fn holds_methods(self) -> bool {
        matches!(
            self,
            Self::Class | Self::Struct | Self::Interface | Self::Impl | Self::Enum
        )
    }
}

/// How far an outline can be trusted; stored as `sym.accuracy`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Accuracy {
    /// Keyword-led recognition of code; macros and metaprogramming are missed.
    Heuristic = 1,
    /// Exact for the format's own structure (headings, tables, keys).
    Syntactic = 2,
}
