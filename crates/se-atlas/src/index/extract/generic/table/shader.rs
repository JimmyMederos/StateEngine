//! Code that runs on a GPU. CUDA, Metal and OpenCL are C++ and C with more
//! words, so the built-in rules read them.
use super::{
    C_LIKE, Grammar, LexSpec, Spec, SymbolKind::*, def, feature::*, none, one, trait_of::*,
};

pub(super) static ROWS: &[Spec] = &[
    Spec {
        tag: "cuda",
        ext: "cu cuh",
        like: Some(Grammar::Cpp),
        family: "cpp",
        ..Spec::NONE
    },
    Spec {
        tag: "metal",
        ext: "metal",
        like: Some(Grammar::Cpp),
        family: "cpp",
        ..Spec::NONE
    },
    Spec {
        tag: "opencl",
        ext: "opencl ocl clcpp",
        like: Some(Grammar::C),
        family: "cpp",
        ..Spec::NONE
    },
    Spec {
        tag: "glsl",
        ext: "glsl vert frag geom comp tesc tese vs fsh vsh gsh rgen rchit rmiss rahit glslv glslf",
        lex: C_LIKE,
        mods: "const uniform in out inout varying attribute flat smooth highp mediump lowp precise centroid readonly \
            writeonly buffer shared",
        forms: &[
            none("return|precision"),
            def("struct @", Struct),
            one("#define @", Macro),
            def(
                "layout () ~uniform|in|out|buffer|readonly|writeonly ~readonly|writeonly|buffer @ {",
                Struct,
            ),
            def("uniform @ {", Struct),
            one("layout () ... @ =|;", Variable),
            one("uniform|varying|attribute|in|out ... @ =|;|[", Variable),
            one("const @ @ ~[] =", Const),
        ],
        imports: &["#include|#import|#pragma ... @\"", "#include @<"],
        traits: TYPED_FUNCTIONS,
        ..Spec::NONE
    },
    Spec {
        tag: "hlsl",
        ext: "hlsl hlsli fx fxh cginc usf ush shader compute",
        lex: C_LIKE,
        mods: "static const inline groupshared uniform extern precise",
        forms: &[
            none("return"),
            def("struct|class @", Struct),
            def("interface @", Interface),
            def("cbuffer|tbuffer @", Struct),
            def("technique|technique10|technique11|pass @", Section),
            def("Shader @\"", Class),
            one("#define @", Macro),
            one("typedef ... @ ;", Type),
            one(
                "Texture2D|TextureCube|Texture3D|SamplerState|StructuredBuffer|RWStructuredBuffer|RWTexture2D ~<> @",
                Variable,
            ),
            one("static ~const @ @ =", Const),
        ],
        imports: &["#include @\""],
        traits: TYPED_FUNCTIONS | DECORATORS,
        ..Spec::NONE
    },
    Spec {
        tag: "wgsl",
        ext: "wgsl wesl",
        lex: LexSpec {
            quotes: b"",
            features: NESTED,
            ..C_LIKE
        },
        forms: &[
            def("fn @", Function),
            def("struct @", Struct),
            one("var ~<> @", Variable),
            one("const|override @", Const),
            one("alias|type @", Type),
            one("@ : @_", Field),
        ],
        imports: &["#import @.", "import @."],
        traits: DECORATORS,
        ..Spec::NONE
    },
];
