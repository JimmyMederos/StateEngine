//! Interface definitions, schemas and query languages.
use super::{C_LIKE, HASH, LexSpec, Spec, SymbolKind::*, def, feature::*, none, one, trait_of::*};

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
];
