/// Best-effort operator diagnostic on stderr. Unlike `eprintln!`, a closed or
/// broken stderr (a detached host, an exited reader) never panics: the line has
/// no other destination, so dropping it is the only outcome left.
macro_rules! diagnostic {
    ($($arg:tt)*) => {{
        use ::std::io::Write as _;
        let _ = ::std::writeln!(::std::io::stderr().lock(), $($arg)*);
    }};
}
