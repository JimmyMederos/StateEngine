//! Method names that values of the standard types have. A repository method
//! that shares one of them says nothing about a receiver whose type is
//! unknown: `rows.push(..)` is a vector far more often than the one type here
//! with a `push` of its own.
use crate::index::extract::Grammar;

const RUST: &str = "\
    abs abs_diff accept add add_assign all and and_then any append arg args as_bytes as_deref \
    as_deref_mut as_fd as_mut as_mut_ptr as_nanos as_micros as_millis as_os_str as_path as_ptr \
    as_raw_fd as_ref as_secs as_secs_f64 as_slice as_str await back binary_search bind borrow \
    borrow_mut build by_ref bytes canonicalize capacity cast ceil chain char_indices chars \
    checked_add checked_div checked_mul checked_sub chunks clamp clear clone clone_from cloned cmp \
    code collect components concat connect contains contains_key context copied count create \
    create_new current_dir cycle debug_struct decode dedup default deref deref_mut difference \
    display div downcast downcast_ref downgrade drain drop duration_since elapsed encode end \
    ends_with entry enumerate env env_clear env_remove envs eq eq_ignore_ascii_case err execute \
    exists exp expect expect_err extend extend_from_slice extension fetch_add fetch_sub fetch_update \
    field file_name file_stem file_type fill filter filter_map find find_map finish first first_mut \
    flat_map flatten floor flush fmt fold for_each from from_str front ge get get_mut get_or_init \
    get_or_insert get_or_insert_with gt handle has_root hash id index index_mut insert \
    insert_str intersection into into_bytes into_inner into_iter into_keys into_owned into_string \
    into_values is_absolute is_alphanumeric is_char_boundary is_dir is_empty is_err is_file is_finished \
    is_none is_none_or is_ok is_ok_and is_ready is_relative is_some is_some_and is_symlink is_zero \
    iter iter_mut join key keys kill kind last last_mut le len lines load local_addr lock lt map \
    map_err map_or map_or_else matches max max_by max_by_key metadata min min_by min_by_key \
    mode modified mul ne neg new next next_back not notify_all notify_one now nth ok ok_or \
    ok_or_else open options or or_default or_else or_insert or_insert_with output parent parse \
    partial_cmp partition path peek peekable permissions pid pin poll poll_next poll_recv pop pop_back \
    pop_front port position prepare push push_back push_front push_str query query_map query_row \
    raw_os_error read read_dir read_exact read_line read_to_end read_to_string recv recv_timeout \
    rem remove repeat replace reserve reset resize retain rev reverse rfind rotate_left round rows \
    rposition rsplit rsplit_once run saturating_add saturating_mul saturating_sub scan seek send set \
    set_len set_permissions shutdown size skip skip_while sleep sort sort_by sort_by_key \
    sort_unstable sort_unstable_by source spawn splice split split_at split_first split_last split_off \
    split_once split_whitespace splitn start starts_with status stderr stdin stdout step_by stop store \
    strip_prefix strip_suffix sub sub_assign success sum swap swap_remove sync_all symmetric_difference \
    take take_while tell text then then_some then_with tick timeout to_ascii_lowercase \
    to_ascii_uppercase to_bytes to_lowercase to_os_string to_owned to_path_buf to_str to_string \
    to_string_lossy to_uppercase to_vec transpose trim trim_end trim_end_matches trim_matches \
    trim_start trim_start_matches truncate try_borrow try_clone try_from try_into try_lock try_recv \
    try_send try_wait union unwrap unwrap_err unwrap_or unwrap_or_default unwrap_or_else update \
    upgrade value values values_mut wait wait_timeout wait_with_output wake windows with_capacity \
    with_extension with_file_name wrapping_add wrapping_mul wrapping_sub write write_all write_fmt \
    write_str zip";

const PYTHON: &str = "\
    add append as_integer_ratio bit_count buffer cancel capitalize casefold cast center clear close \
    closed conjugate copy count cursor decode deque difference difference_update discard done \
    encode end endswith exception execute exists expandtabs extend extendleft fileno find finditer \
    findall flush format format_map fromhex fromkeys fullmatch get getvalue group groupdict groups \
    hex index info insert intersection intersection_update is_dir is_file isalnum isalpha isascii \
    isatty isdecimal isdigit isdisjoint isidentifier islower isnumeric isprintable isspace \
    issubset issuperset istitle isupper items iterdir join keys kill ljust lower lstrip maketrans \
    match mode most_common move_to_end name next open partition poll pop popitem popleft put \
    read readable readinto readline readlines release acquire remove removeprefix removesuffix \
    replace result reverse rfind rindex rjust rotate rpartition rsplit rstrip run search seek \
    seekable send set set_result setdefault shape size sort span split splitlines start startswith \
    stop strip sub swapcase symmetric_difference tell terminate throw title to_bytes tobytes \
    tolist total_seconds touch translate truncate union unlink update upper value values wait \
    writable write writelines zfill";

const SCRIPT: &str = "\
    abort add addEventListener all allSettled any append appendChild apply at bind blur call catch \
    charAt charCodeAt clear click clone close codePointAt concat copyWithin create debug delete \
    destroy disconnect dispatchEvent emit end endsWith entries error every exec fill filter finally \
    find findIndex findLast findLastIndex flat flatMap focus forEach format from get getAttribute \
    getItem getTime has hasOwnProperty includes indexOf info isArray item join json keys kill \
    lastIndexOf length listen localeCompare log map match matchAll max min next now of off on once \
    open padEnd padStart parse pause pipe pop push put querySelector querySelectorAll race read \
    reduce reduceRight reject remove removeChild removeEventListener removeItem repeat replace \
    replaceAll reset resolve resume return reverse run search send set setAttribute setItem setTimeout \
    shift size slice some sort splice split start startsWith stop stringify subarray substring \
    subscribe test text then throw toFixed toISOString toJSON toLocaleString toLowerCase toString \
    toUpperCase trace trim trimEnd trimStart type unref unshift update value valueOf values wait \
    warn write";

/// Whether some standard type of the language has a method of this name.
pub(super) fn standard(grammar: Grammar, name: &str) -> bool {
    let holds = |list: &str| list.split_ascii_whitespace().any(|known| known == name);
    match grammar {
        Grammar::Rust => holds(RUST),
        Grammar::Python => holds(PYTHON),
        Grammar::TypeScript | Grammar::JavaScript => holds(SCRIPT),
        // The first letter's case is all that sets most others apart.
        _ => {
            let mut letters = name.chars();
            let lower: String = letters
                .next()
                .into_iter()
                .flat_map(char::to_lowercase)
                .chain(letters)
                .collect();
            [RUST, PYTHON, SCRIPT]
                .iter()
                .any(|list| list.split_ascii_whitespace().any(|known| known == lower))
        }
    }
}
