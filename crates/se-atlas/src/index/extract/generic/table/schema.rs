//! Interface definitions, schemas and query languages.
use super::{
    C_LIKE, HASH, LexSpec, Role, Shape, Spec, SymbolKind::*, def, feature::*, none, one,
    trait_of::*,
};

pub(super) static ROWS: &[Spec] = &[
    Spec {
        tag: "protobuf",
        ext: "proto proto3 protodevel",
        lex: C_LIKE,
        name_chars: "",
        mods: "optional required repeated stream",
        forms: &[
            none("syntax|option|reserved|extensions|edition"),
            one("package @. ;", Namespace),
            def("message|group @", Struct),
            def("extend @.", Impl),
            def("enum @", Enum),
            def("service @", Interface),
            def("rpc @", Method),
            def("oneof @", Struct),
            one("map <> @ =", Field),
            one("@. @ =", Field),
            one(". @. @ =", Field),
        ],
        imports: &["import ~public|weak @\""],
        roots: "proto protos src",
        traits: ENUM_BODY,
        ..Spec::NONE
    },
    Spec {
        tag: "thrift",
        ext: "thrift",
        lex: LexSpec {
            line: &["//", "#"],
            features: HASH_AFTER_SPACE,
            ..C_LIKE
        },
        mods: "oneway required optional",
        forms: &[
            one("namespace @ @.", Namespace),
            def("struct|union|exception @", Struct),
            def("enum @", Enum),
            def("service @", Interface),
            one("typedef @. ~<> @", Type),
            one("const @. ~<> @ =", Const),
            one("@_ : ~required|optional @. ~<> @ ,|;|=|(|<eol>", Field),
            one("@. ~<> @ (", Method),
        ],
        imports: &["include|cpp_include @\""],
        traits: ENUM_BODY | DIGIT_NAMES,
        ..Spec::NONE
    },
    Spec {
        tag: "capnp",
        ext: "capnp",
        lex: LexSpec {
            features: 0,
            ..HASH
        },
        forms: &[
            none("using|$|\\@"),
            def("struct @", Struct),
            def("interface @", Interface),
            def("enum @", Enum),
            def("annotation @", Interface),
            def("group|union @", Struct),
            one("const @", Const),
            one("@ \\@ @_ (", Method),
            one("@ \\@ @_ ... :", Field),
            one("@ \\@ @_ ;", Variant),
            one("@ : group|union", Field),
        ],
        imports: &["... import @\""],
        traits: DIGIT_NAMES,
        ..Spec::NONE
    },
    Spec {
        tag: "flatbuffers",
        ext: "fbs",
        lex: C_LIKE,
        forms: &[
            one("namespace @.", Namespace),
            def("table|struct @", Struct),
            def("enum @", Enum),
            def("union @", Enum),
            def("rpc_service @", Interface),
            one("root_type @", Key),
            one("@ :", Field),
        ],
        imports: &["include @\""],
        traits: ENUM_BODY,
        ..Spec::NONE
    },
    Spec {
        tag: "avro-idl",
        ext: "avdl",
        lex: C_LIKE,
        forms: &[
            def("protocol @", Interface),
            def("record|error|fixed @", Struct),
            def("enum @", Enum),
        ],
        imports: &["import idl|protocol|schema @\""],
        traits: ENUM_BODY | TYPED_FUNCTIONS | DECORATORS,
        ..Spec::NONE
    },
    Spec {
        tag: "graphql",
        ext: "graphql gql graphqls",
        lex: LexSpec {
            quotes: b"\"",
            features: HASH_AFTER_SPACE | TRIPLE,
            ..HASH
        },
        mods: "extend",
        forms: &[
            def("type|input @", Struct),
            def("interface @", Interface),
            def("enum @", Enum),
            one("union @", Type),
            one("scalar @", Type),
            one("directive \\@ @", Function),
            def("query|mutation|subscription @", Function),
            def("fragment @ on", Function),
            one("@ () :", Field),
            one("@ ( ", Field),
            one("@ :", Field),
        ],
        traits: ENUM_BODY,
        ..Spec::NONE
    },
    Spec {
        tag: "prisma",
        ext: "prisma",
        lex: LexSpec {
            quotes: b"\"",
            ..C_LIKE
        },
        forms: &[
            none("\\@"),
            def("model|type|view @ {", Struct),
            def("enum @ {", Enum),
            def("datasource|generator @ {", Module),
            one("@ @_", Field),
        ],
        traits: ENUM_BODY,
        ..Spec::NONE
    },
    Spec {
        tag: "smithy",
        ext: "smithy",
        lex: LexSpec {
            quotes: b"\"",
            features: TRIPLE,
            ..C_LIKE
        },
        forms: &[
            one("namespace @.", Namespace),
            def("structure|union|map|list|set @", Struct),
            def("service|resource @", Interface),
            def("operation @", Function),
            def("enum|intEnum @", Enum),
            one(
                "string|integer|boolean|timestamp|blob|long|double|float @",
                Type,
            ),
            one("@ :", Field),
        ],
        imports: &["use @."],
        traits: ENUM_BODY | DECORATORS,
        ..Spec::NONE
    },
    Spec {
        tag: "wit",
        ext: "wit witx",
        lex: LexSpec {
            quotes: b"",
            features: NESTED,
            ..C_LIKE
        },
        name_chars: "-",
        forms: &[
            one("package @.", Module),
            def("interface @", Interface),
            def("world @", Interface),
            def("record|resource|flags @", Struct),
            def("variant|enum @", Enum),
            one("type @ =", Type),
            one("~export|import @ : ~async func", Function),
            one("@ : @_", Field),
        ],
        imports: &["use @. ~.{"],
        traits: ENUM_BODY | DECORATORS | SHARES_FOLDER,
        ..Spec::NONE
    },
    Spec {
        tag: "interface-definition",
        ext: "idl aidl webidl midl fidl",
        lex: C_LIKE,
        mods: "partial oneway callback dispinterface",
        forms: &[
            def("interface|dictionary @", Interface),
            def("module|library|coclass @", Module),
            def("parcelable|struct|union @", Struct),
            def("enum @", Enum),
            one("typedef ... @ ;", Type),
            one("package @.", Namespace),
        ],
        imports: &["import @\"", "import @.", "#include @\""],
        traits: ENUM_BODY | TYPED_FUNCTIONS | DECORATORS,
        ..Spec::NONE
    },
    Spec {
        tag: "asn1",
        ext: "asn1 asn",
        lex: LexSpec {
            line: &["--"],
            quotes: b"\"",
            ..LexSpec::PLAIN
        },
        name_chars: "-",
        forms: &[
            none("begin|end"),
            def("@A ::= SEQUENCE|SET|CHOICE|ENUMERATED", Struct),
            one("@A ::=", Type),
            one("@A DEFINITIONS", Module),
        ],
        role: Role::Data,
        ..Spec::NONE
    },
    Spec {
        tag: "grammar",
        ext: "pest peg pegjs g4 lark ebnf bnf abnf lalrpop grammar",
        lex: LexSpec {
            line: &["//"],
            blocks: &[("/*", "*/")],
            quotes: b"\"'",
            ..LexSpec::PLAIN
        },
        name_chars: "-",
        shape: Shape::Semicolon,
        forms: &[
            none("import|options|return|if"),
            one("grammar @", Module),
            def("@ ~() ::=|:=|=|:|<-", Function),
        ],
        imports: &["import @"],
        ..Spec::NONE
    },
];
