//! Method names that values of the standard types have. A repository method
//! that shares one of them says nothing about a receiver whose type is
//! unknown: `rows.push(..)` is a vector far more often than the one type here
//! with a `push` of its own.

const STANDARD: &str = "\
    abort abs abs_diff accept acquire add add_assign addEventListener all allSettled and and_then \
    any append appendChild apply arg args as_bytes as_deref as_deref_mut as_fd as_integer_ratio \
    as_micros as_millis as_mut as_mut_ptr as_nanos as_os_str as_path as_ptr as_raw_fd as_ref \
    as_secs as_secs_f64 as_slice as_str at await back binary_search bind bit_count blur borrow \
    borrow_mut buffer build by_ref bytes call cancel canonicalize capacity capitalize casefold \
    cast catch ceil center chain char_indices charAt charCodeAt chars checked_add checked_div \
    checked_mul checked_sub chunks clamp clear click clone clone_from cloned close closed cmp code \
    codePointAt collect components concat conjugate connect contains contains_key context copied \
    copy copyWithin count create create_new current_dir cursor cycle debug debug_struct decode \
    dedup default delete deque deref deref_mut destroy difference difference_update discard \
    disconnect dispatchEvent display div done downcast downcast_ref downgrade drain drop \
    duration_since elapsed emit encode end ends_with endsWith endswith entries entry enumerate env \
    env_clear env_remove envs eq eq_ignore_ascii_case err error every exception exec execute \
    exists exp expandtabs expect expect_err extend extend_from_slice extendleft extension \
    fetch_add fetch_sub fetch_update field file_name file_stem file_type fileno fill filter \
    filter_map finally find find_map findall findIndex finditer findLast findLastIndex finish \
    first first_mut flat flat_map flatMap flatten floor flush fmt focus fold for_each forEach \
    format format_map from from_str fromhex fromkeys front fullmatch ge get get_mut get_or_init \
    get_or_insert get_or_insert_with getAttribute getItem getTime getvalue group groupdict groups \
    gt handle has has_root hash hasOwnProperty hex id includes index index_mut indexOf info insert \
    insert_str intersection intersection_update into into_bytes into_inner into_iter into_keys \
    into_owned into_string into_values is_absolute is_alphanumeric is_char_boundary is_dir \
    is_empty is_err is_file is_finished is_none is_none_or is_ok is_ok_and is_ready is_relative \
    is_some is_some_and is_symlink is_zero isalnum isalpha isArray isascii isatty isdecimal \
    isdigit isdisjoint isidentifier islower isnumeric isprintable isspace issubset issuperset \
    istitle isupper item items iter iter_mut iterdir join json key keys kill kind last last_mut \
    lastIndexOf le len length lines listen ljust load local_addr localeCompare lock log lower \
    lstrip lt maketrans map map_err map_or map_or_else match matchAll matches max max_by \
    max_by_key metadata min min_by min_by_key mode modified most_common move_to_end mul name ne \
    neg new next next_back not notify_all notify_one now nth of off ok ok_or ok_or_else on once \
    open options or or_default or_else or_insert or_insert_with output padEnd padStart parent \
    parse partial_cmp partition path pause peek peekable permissions pid pin pipe poll poll_next \
    poll_recv pop pop_back pop_front popitem popleft port position prepare push push_back \
    push_front push_str put query query_map query_row querySelector querySelectorAll race \
    raw_os_error read read_dir read_exact read_line read_to_end read_to_string readable readinto \
    readline readlines recv recv_timeout reduce reduceRight reject release rem remove removeChild \
    removeEventListener removeItem removeprefix removesuffix repeat replace replaceAll reserve \
    reset resize resolve result resume retain return rev reverse rfind rindex rjust rotate \
    rotate_left round rows rpartition rposition rsplit rsplit_once rstrip run saturating_add \
    saturating_mul saturating_sub scan search seek seekable send set set_len set_permissions \
    set_result setAttribute setdefault setItem setTimeout shape shift shutdown size skip \
    skip_while sleep slice some sort sort_by sort_by_key sort_unstable sort_unstable_by source \
    span spawn splice split split_at split_first split_last split_off split_once split_whitespace \
    splitlines splitn start starts_with startsWith startswith status stderr stdin stdout step_by \
    stop store stringify strip strip_prefix strip_suffix sub sub_assign subarray subscribe \
    substring success sum swap swap_remove swapcase symmetric_difference sync_all take take_while \
    tell terminate test text then then_some then_with throw tick timeout title to_ascii_lowercase \
    to_ascii_uppercase to_bytes to_lowercase to_os_string to_owned to_path_buf to_str to_string \
    to_string_lossy to_uppercase to_vec tobytes toFixed toISOString toJSON tolist toLocaleString \
    toLowerCase toString total_seconds touch toUpperCase trace translate transpose trim trim_end \
    trim_end_matches trim_matches trim_start trim_start_matches trimEnd trimStart truncate \
    try_borrow try_clone try_from try_into try_lock try_recv try_send try_wait type union unlink \
    unref unshift unwrap unwrap_err unwrap_or unwrap_or_default unwrap_or_else update upgrade \
    upper value valueOf values values_mut wait wait_timeout wait_with_output wake warn windows \
    with_capacity with_extension with_file_name wrapping_add wrapping_mul wrapping_sub writable \
    write write_all write_fmt write_str writelines zfill zip";

/// Whether some standard type has a method of this name, whichever case the
/// language writes its first letter in.
pub(super) fn standard(name: &str) -> bool {
    let mut letters = name.chars();
    let first = letters.next().into_iter().flat_map(char::to_lowercase);
    let lower: String = first.chain(letters).collect();
    STANDARD
        .split_ascii_whitespace()
        .any(|known| known == lower)
}
