#!/bin/sh
# Standalone Linux/macOS installation. Removal belongs to the native se uninstall operation.
set -eu
umask 077
fail() { printf 'Install refused: %s\n' "$*" >&2; exit 1; }
hash_input() {
    if [ "$macos" -eq 1 ]; then shasum -a 256; else sha256sum; fi
}
file_digest() { sum=$(hash_input < "$1") || return "$?"; printf '%s' "${sum%% *}"; }
byte_count() {
    count=$(LC_ALL=C wc -c < "$1") || return 1
    count=$(printf '%s' "$count" | LC_ALL=C tr -d '[:space:]') || return 1
    case $count in ''|*[!0-9]*) return 1 ;; esac
    printf '%s\n' "$count"
}
# Flush exact paths with the bundled per-file fsync on every platform. A system `sync FILE` is
# not a per-file flush everywhere: uutils coreutils (Ubuntu 26.04) calls the global sync(), which
# waits on every filesystem's writeback while the installation claim is held.
flush() { "$bundle/se" __install-sync "$@"; }
json_string() { printf '"'; printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; printf '"'; }
json_block() {
    awk 'BEGIN { printf "\"" } { for (i=1; i<=length($0); i++) { c=substr($0,i,1); if (c=="\\" || c=="\"") printf "\\"; printf "%s",c } printf "\\n" } END { printf "\"" }' "$1"
}
plain_path() {
    path=$1
    case "$path" in /*) ;; *) fail "installation path must be absolute: $path" ;; esac
    case "$path" in *'
'*) fail 'installation paths must not contain line breaks' ;; esac
    if printf '%s' "$path" | LC_ALL=C grep -q '[[:cntrl:]]'; then fail 'installation paths must not contain control characters'; fi
    while [ "$path" != / ]; do
        [ ! -L "$path" ] || fail "symbolic-link path component: $path"
        if [ -e "$path" ] && [ "$path" != "$1" ]; then
            [ -d "$path" ] || fail "parent path is not a directory: $path"
        fi
        path=$(dirname "$path")
    done
}
# ZDOTDIR must be a real, non-linked directory tree; otherwise zsh never
# reads dotfiles from it and the manual remedy names the real file.
zdot_plain() {
    path=$1
    case "$path" in /*) ;; *) return 1 ;; esac
    case "$path" in *'
'*) return 1 ;; esac
    if printf '%s' "$path" | LC_ALL=C grep -q '[[:cntrl:]]'; then return 1; fi
    [ -d "$path" ] || return 1
    while [ "$path" != / ]; do
        [ ! -L "$path" ] || return 1
        if [ -e "$path" ] && [ "$path" != "$1" ]; then
            [ -d "$path" ] || return 1
        fi
        path=$(dirname "$path")
    done
    return 0
}
# A tree with non-normal components is not accepted; those spellings use the
# manual instruction path instead of exiting.
zdot_components_ok() {
    rest=${1#/}
    while [ -n "$rest" ]; do
        part=${rest%%/*}
        case "$part" in ''|.|..) return 1 ;; esac
        case "$rest" in */*) rest=${rest#*/} ;; *) rest='' ;; esac
    done
    return 0
}
# All input and destination checks precede creation of installation directories.
macos=0
case "$(uname -s):$(uname -m)" in
    Linux:x86_64) archive_target=x86_64-unknown-linux-gnu ;;
    Darwin:arm64) macos=1; archive_target=aarch64-apple-darwin ;;
    Darwin:x86_64) macos=1; archive_target=x86_64-apple-darwin ;;
    *) fail 'this archive requires native Linux x86_64 or macOS arm64/x86_64' ;;
esac
native_held=0
if [ "$#" -ge 1 ] && [ "$1" = --native-held ]; then
    native_held=1
    shift
fi
recover=0
no_modify_path=0
inherit_path_edits=''
while [ "$#" -ge 1 ]; do
    case "$1" in
    --recover) recover=1 ;;
    --no-modify-path) no_modify_path=1 ;;
    --inherit-path-edits)
        [ "$#" -ge 2 ] || fail 'usage: sh ./install.sh [--recover] [--no-modify-path] [--inherit-path-edits JSON]'
        inherit_path_edits=$2
        shift
        ;;
    *) fail 'usage: sh ./install.sh [--recover] [--no-modify-path] [--inherit-path-edits JSON]' ;;
    esac
    shift
done
bundle=$(CDPATH='' cd -P "$(dirname "$0")" && pwd)
links=$(find "$bundle" -type l -print)
[ -z "$links" ] || fail 'extract the archive without symbolic links'
if LC_ALL=C grep -v -q '^[0-9a-f]\{64\}  [A-Za-z0-9_./+-]\{1,\}$' "$bundle/SHA256SUMS"; then fail 'invalid checksum inventory'; fi
actual_files=$(cd "$bundle" && find . -type f -print)
actual_files=$(printf '%s\n' "$actual_files" | sed 's|^\./||')
actual_files=$(printf '%s\n' "$actual_files" | LC_ALL=C sort)
expected_files=$(sed 's/^[0-9a-f]\{64\}  //' "$bundle/SHA256SUMS")
expected_files=$(printf '%s\nSHA256SUMS\n' "$expected_files" | LC_ALL=C sort)
[ "$actual_files" = "$expected_files" ] || fail 'archive contains unlisted or duplicate files'
while IFS= read -r entry || [ -n "$entry" ]; do
    expected_digest=${entry%% *}
    relative=${entry#*  }
    case "/$relative/" in *"/../"*|*"/./"*|*"//"*) fail 'non-normal archive checksum path' ;; esac
    [ "$(file_digest "$bundle/$relative")" = "$expected_digest" ] || fail "archive checksum differs: $relative"
done < "$bundle/SHA256SUMS"
field() { sed -n "s/^  \"$1\": \"\([^\"]*\)\",\{0,1\}$/\1/p" "$bundle/manifest.json"; }
[ "$(field target)" = "$archive_target" ] || fail 'archive target does not match this installer'
[ "$(field variant)" = standalone ] && [ "$(field trust)" = unsigned ] || fail 'unsupported archive variant'
case ${HOME-} in /*) ;; *) fail 'HOME must be an absolute user-home path' ;; esac
bin=$HOME/.local/bin
assets=$HOME/.local/share/stateengine/installation
if [ "$macos" -eq 1 ]; then data=${SE_HOME:-$HOME/Library/Application Support/StateEngine}
else data=${SE_HOME:-${XDG_STATE_HOME:-$HOME/.local/state}/stateengine}; fi
record=$data/standalone-install.json
partial=$data/standalone-install.partial
replace_state=$data/standalone-install.replace.json
plain_path "$partial"
plain_path "$replace_state"
orig_recover=$recover
orig_no_modify=$no_modify_path
if [ "$recover" -eq 1 ]; then
    if [ ! -d "$partial" ]; then
        if [ -f "$replace_state" ]; then
            recover=0
        else
            fail "partial installation is absent: $partial"
        fi
    fi
else [ ! -e "$partial" ] || fail "partial installation at $partial; resume with: sh \"$bundle/install.sh\" --recover"; fi
# A current archive can remove a proved older installation without asking the
# old image to read newer data. Native owner, file custody and quiet-runtime
# checks precede effects; the claims span removal and this fresh installer.
# Pass only the caller's explicit --no-modify-path flag; __install-replace reads
# any durable replace.json authoritatively under the held native claim.
plain_path "$record"
if [ "$recover" -eq 0 ] && [ "$native_held" -eq 0 ] && [ -e "$record" ]; then
    replace_flags=''
    if [ "$orig_no_modify" -eq 1 ]; then replace_flags=' --no-modify-path'; fi
    "$bundle/se" __install-replace "$data"$replace_flags || fail 'current-archive replacement did not complete; preserve the reported paths and resolve its refusal before retrying'
    exit 0
fi
inherited_fish_path=''
inherited_fish_sha256=''
inherited_dirs=''
if [ -f "$replace_state" ]; then
    custody=$("$bundle/se" __install-replace-custody "$data") || fail "replacement custody at $replace_state is invalid or stale; remove '$replace_state' if no replacement is in progress, then retry"
    if [ -n "$custody" ]; then
        while IFS= read -r line; do
            case "$line" in
            no_modify_path=1) no_modify_path=1 ;;
            no_modify_path=0) ;;
            inherited_path_edits=*) [ -n "$inherit_path_edits" ] || inherit_path_edits=${line#inherited_path_edits=} ;;
            inherited_fish_path=*) inherited_fish_path=${line#inherited_fish_path=} ;;
            inherited_fish_sha256=*) inherited_fish_sha256=${line#inherited_fish_sha256=} ;;
            inherited_dir=*)
                dir_val=${line#inherited_dir=}
                if [ -n "$dir_val" ]; then
                    if [ -n "$inherited_dirs" ]; then inherited_dirs="$inherited_dirs
$dir_val"
                    else inherited_dirs=$dir_val; fi
                fi
                ;;
            esac
        done <<CUSTODY
$custody
CUSTODY
        if [ "$orig_recover" -eq 0 ] && [ "$native_held" -eq 0 ] && [ "$orig_no_modify" -eq 0 ] && [ "$no_modify_path" -eq 1 ]; then
            printf 'Note: preserving --no-modify-path from prior interrupted replacement (%s)\n' "$replace_state" >&2
        fi
    fi
fi
for destination in "$bin/se" "$assets" "$record"; do
    plain_path "$destination"
    if [ "$recover" -eq 1 ]; then
        : # The protected journal and original archive are checked under the native claim.
    elif [ "$native_held" -eq 1 ] && [ "$destination" = "$assets" ]; then
        [ -d "$assets" ] || fail "native installation assets directory is absent: $assets"
    else [ ! -e "$destination" ] || fail "existing installation path is preserved; run se uninstall before reinstalling: $destination"; fi
done
if [ "$recover" -eq 0 ] && command -v se >/dev/null 2>&1; then fail "another se command is already on PATH: $(command -v se)"; fi
# PATH wiring is best effort: unsupported shells and symlinked configuration files
# install the binary cleanly and print manual instructions instead of aborting.
manual_path=0
profiles=''
fish_file=''
zdot=''
# A profile entry is a fresh-run profile name or a resume's saved full target path.
profile_base() { printf '%s' "${1##*/}"; }
# zsh dotfiles live under an eligible ZDOTDIR when one is exported.
profile_path() {
    case "$1" in
    /*) printf '%s' "$1"; return 0 ;;
    .zprofile|.zshrc)
        if [ -n "$zdot" ]; then printf '%s' "$zdot/$1"; else printf '%s' "$HOME/$1"; fi
        return 0
        ;;
    esac
    printf '%s' "$HOME/$1"
}
if [ "$no_modify_path" -eq 1 ]; then
    manual_path=1
else
    case ${SHELL-} in
    */fish)
        fish_file=${XDG_CONFIG_HOME:-$HOME/.config}/fish/conf.d/stateengine.fish
        if [ -L "$fish_file" ]; then
            fish_file=''
            manual_path=1
        else
            plain_path "$fish_file"
            [ "$recover" -eq 1 ] || [ ! -e "$fish_file" ] || fail "existing fish configuration is preserved: $fish_file"
        fi
        ;;
    ''|*/sh|*/bash|*/dash|*/ksh|*/zsh)
        profiles='.profile'
        if [ -e "$HOME/.bash_profile" ] || [ -L "$HOME/.bash_profile" ]; then profiles="$profiles
.bash_profile"
        elif [ -e "$HOME/.bash_login" ] || [ -L "$HOME/.bash_login" ]; then profiles="$profiles
.bash_login"; fi
        case ${SHELL-} in
        */bash) profiles="$profiles
.bashrc" ;;
        */zsh)
            if [ -n "${ZDOTDIR-}" ] && [ "${ZDOTDIR-}" != "$HOME" ]; then
                case "$ZDOTDIR" in
                "$HOME"/*)
                    if zdot_components_ok "$ZDOTDIR" && zdot_plain "$ZDOTDIR"; then zdot=$ZDOTDIR; else manual_path=1; fi
                    ;;
                *) manual_path=1 ;;
                esac
            fi
            profiles="$profiles
.zprofile
.zshrc"
            ;;
        esac
        ;;
    *)
        manual_path=1
        ;;
    esac
    if [ "$manual_path" -eq 0 ]; then
        while IFS= read -r name; do
            [ -n "$name" ] || continue
            if [ -L "$(profile_path "$name")" ]; then manual_path=1; break; fi
        done <<PROFILES
$profiles
PROFILES
    fi
    if [ "$manual_path" -eq 1 ]; then profiles=''; fish_file=''; fi
fi
profile_metadata() {
profile_digests=''
while IFS= read -r name; do
    [ -n "$name" ] || continue
    profile=$(profile_path "$name")
    plain_path "$profile"
    if [ -e "$profile" ]; then
        [ -f "$profile" ] && [ -r "$profile" ] && [ -w "$profile" ] || fail "login profile is unreadable or not writable: $profile"
        if grep -q -F '# >>> StateEngine PATH >>>' "$profile"; then fail "unrecorded PATH block is preserved: $profile"; fi
        prior=$(file_digest "$profile")
        prior_bytes=$(byte_count "$profile") || fail "cannot count login profile bytes: $profile"
    else prior=absent; prior_bytes=0; fi
    profile_digests="$profile_digests$name
$prior
$prior_bytes
"
done <<PROFILES
$profiles
PROFILES
}
if [ "$recover" -eq 0 ]; then profile_metadata; fi
# The inventory contains only safe relative names, so this list needs no path splitting.
asset_files='manifest.json build.json NOTICE.txt notices.tar uninstall.sh'
remote_files=$(sed -n 's/^[0-9a-f]\{64\}  \(remote-images\/[^ ]*\)$/\1/p' "$bundle/SHA256SUMS")
asset_files="$asset_files $remote_files"
asset_destination() {
    case "$1" in remote-images/*) printf '%s/%s' "$bin" "$1" ;; *) printf '%s/%s' "$assets" "$1" ;; esac
}
# Native preparation rejects unsafe existing homes, creates absent homes with
# the same protection as init, and retains the account-wide installation claim.
if [ "$native_held" -eq 0 ]; then
    set -- __install-hold --prepare-program --home "$data"
    while IFS= read -r name; do
        [ -n "$name" ] || continue
        set -- "$@" --profile "$(profile_path "$name")"
    done <<PROFILES
$profiles
PROFILES
    if [ -n "$fish_file" ]; then set -- "$@" --fish-directory "$(dirname "$fish_file")"; fi
    if [ -n "${XDG_STATE_HOME-}" ]; then set -- "$@" --xdg-state-home "$XDG_STATE_HOME"; fi
    if [ -n "${XDG_CONFIG_HOME-}" ]; then set -- "$@" --xdg-config-home "$XDG_CONFIG_HOME"; fi
    # Retain the public caller while the native holder watches its lifetime.
child_flags=--native-held
if [ "$recover" -eq 1 ]; then child_flags="$child_flags --recover"; fi
if [ "$no_modify_path" -eq 1 ]; then child_flags="$child_flags --no-modify-path"; fi
"$bundle/se" "$@" -- /bin/sh "$bundle/install.sh" $child_flags
    exit "$?"
fi
# This reads custody from the native channel only after verifying the inherited
# account-wide kernel claim. A worker marker or environment list grants nothing.
created_directories=$("$bundle/se" __install-home-check "$data") || fail 'native installation claim or directory custody is absent'
owner=$(id -u)
stage=''
temp_payload=''
done_install=0
publish_file() {
    # Recovery resumes only bytes owned by the matching protected journal.
    if [ "$recover" -eq 1 ] && [ -e "$2" ]; then
        plain_path "$2"
        [ -f "$2" ] && cmp -s "$1" "$2" || fail "partial destination changed; preserved: $2"
        flush "$2" "$(dirname "$2")"
        return
    fi
    # Copy and flush on the destination filesystem, then claim without replace.
    temp_payload=$(mktemp "$(dirname "$2")/.se-publish-XXXXXXXX")
    cp "$1" "$temp_payload"
    chmod "$3" "$temp_payload"
    flush "$temp_payload"
    # link(2) through the bundled binary: the claim refuses atomically against
    # any existing destination, of any kind; no precheck can own the interval.
    "$bundle/se" __install-publish "$temp_payload" "$2" || { rm "$temp_payload"; temp_payload=''; fail "destination appeared during installation: $2"; }
    if [ ! -f "$2" ] || [ ! "$2" -ef "$temp_payload" ]; then
        rm "$temp_payload"; temp_payload=''
        fail "destination appeared during installation: $2"
    fi
    rm "$temp_payload"
    temp_payload=''
    flush "$2" "$(dirname "$2")"
}
# Stream only the original prefix; neither profile bytes nor secrets reach disk.
# Record the producer's status separately: a successful hash cannot hide a short read.
prefix_digest() {
    hash_scratch=$(mktemp -d "$stage/.hash-XXXXXXXX") || return 1
    hash_status=0
    (
        copy_status=0
        if [ "$macos" -eq 1 ]; then
            dd if="$1" bs=1 count="$2" 2>/dev/null || copy_status=$?
        else head -c "$2" "$1" || copy_status=$?; fi
        printf '%s\n' "$copy_status" > "$hash_scratch/status"
    ) | hash_input > "$hash_scratch/result" || hash_status=$?
    copy_status=$(cat "$hash_scratch/status") || return 1
    [ "$copy_status" -eq 0 ] && [ "$hash_status" -eq 0 ] || return 1
    hash_value=$(cat "$hash_scratch/result") || return 1
    rm "$hash_scratch/status" "$hash_scratch/result" || return 1
    rmdir "$hash_scratch" || return 1
    printf '%s' "${hash_value%% *}"
}

profile_append_matches() {
    profile=$(profile_path "$1")
    [ ! -L "$profile" ] && [ -f "$profile" ] || return 1
    prior=$(cat "$stage/$(profile_base "$1").digest") || return 1
    prior_bytes=$(cat "$stage/$(profile_base "$1").bytes") || return 1
    current_bytes=$(byte_count "$profile") || return 1
    block_bytes=$(byte_count "$stage/path-block") || return 1
    appended_bytes=$((current_bytes - prior_bytes))
    [ "$appended_bytes" -ge 0 ] && [ "$appended_bytes" -le "$block_bytes" ] || return 1
    if [ "$prior" != absent ]; then
        prefix=$(prefix_digest "$profile" "$prior_bytes") || return 1
        [ "$prefix" = "$prior" ] || return 1
    else [ "$prior_bytes" -eq 0 ] || return 1; fi
    if [ "$macos" -eq 0 ]; then
        cmp -s -n "$appended_bytes" -i "$prior_bytes":0 "$profile" "$stage/path-block"
        return $?
    fi
    compare_scratch=$(mktemp -d "$stage/.compare-XXXXXXXX") || return 1
    compare_status=0
    (
        copy_status=0
        dd if="$stage/path-block" bs=1 count="$appended_bytes" 2>/dev/null || copy_status=$?
        printf '%s\n' "$copy_status" > "$compare_scratch/status"
    ) | cmp -s - "$profile" 0 "$prior_bytes" || compare_status=$?
    copy_status=$(cat "$compare_scratch/status") || return 1
    [ "$copy_status" -eq 0 ] || compare_status=1
    rm "$compare_scratch/status" || return 1
    rmdir "$compare_scratch" || return 1
    return "$compare_status"
}
remove_stale_temps() {
    plain_path "$1"
    [ -d "$1" ] || return 0
    [ -r "$1" ] && [ -x "$1" ] || fail "cannot inspect stale installation scratch: $1"
    for stale in "$1/$2"????????; do
        [ -f "$stale" ] && [ ! -L "$stale" ] || continue
        suffix=${stale##*/}
        suffix=${suffix#"$2"}
        case "$suffix" in *[!0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz]*) continue ;; esac
        if [ "$macos" -eq 1 ]; then stale_owner=$(stat -f %u "$stale")
        else stale_owner=$(stat -c %u "$stale"); fi
        [ -n "$stale_owner" ] || fail "cannot read stale installation scratch owner: $stale"
        [ "$stale_owner" = "$owner" ] || continue
        rm "$stale" || fail "cannot remove owned stale installation scratch: $stale"
    done
}
report_install() {
    printf 'Installed se at %s\n' "$bin/se"
    printf 'Run this command now in this terminal to verify the installation:\n  '
    # Single-quote the literal path, including homes containing spaces or apostrophes.
    printf "'%s' --version\n" "$(printf '%s' "$bin/se" | sed "s/'/'\"'\"'/g")"
if [ "$manual_path" -eq 1 ]; then
    printf 'No shell configuration file was modified. To use se by name, add this exact line to the listed file:\n'
    case ${SHELL-} in
    */fish) printf 'File: ~/.config/fish/config.fish\n  set -gx PATH "$HOME/.local/bin" $PATH\n' ;;
    */zsh) if [ -n "${ZDOTDIR-}" ]; then printf 'File: %s/.zshrc\n  export PATH="$HOME/.local/bin:$PATH"\n' "$ZDOTDIR"; else printf 'File: ~/.zshrc\n  export PATH="$HOME/.local/bin:$PATH"\n'; fi ;;
    */csh|*/tcsh) printf 'File: ~/.tcshrc (or ~/.cshrc)\n  set path = ($HOME/.local/bin $path)\n' ;;
    */elvish) printf 'File: ~/.config/elvish/rc.elv\n  use builtin; var builtin:paths = ($env:HOME + "/.local/bin" +~ $builtin:paths)\n' ;;
    */nu) printf "File: \$nu.env-path (Nushell env config, e.g. ~/.config/nushell/env.nu)\n  \$env.PATH = (\$env.PATH | split row (char esep) | prepend (\$env.HOME | path join '.local' 'bin'))\n" ;;
    */xonsh) printf 'File: ~/.config/xonsh/rc.xsh\n  import os; os.environ["PATH"] = os.path.expanduser("~/.local/bin") + os.pathsep + os.environ.get("PATH", "")\n' ;;
    *) printf 'File: ~/.profile (interactive bash: ~/.bashrc)\n  export PATH="$HOME/.local/bin:$PATH"\n' ;;
    esac
    printf 'Run the same line now in this terminal to use se by name here.\n'
else
    printf 'To use se by name here, add its directory to this terminal PATH:\n'
    case ${SHELL-} in
    */fish) printf '  set -gx PATH "$HOME/.local/bin" $PATH\n' ;;
    *) printf '  export PATH="$HOME/.local/bin:$PATH"\n' ;;
    esac
    printf 'New login terminals load the saved PATH change automatically.\n'
fi
}
cleanup() {
    exit_code=$?
    trap - EXIT HUP INT TERM
    set +e
    if [ "$done_install" -eq 0 ]; then
        [ -z "$stage" ] || printf 'Partial installation preserved at %s\nResume with: sh "%s/install.sh" --recover\n' "$stage" "$bundle" >&2
        exit "$exit_code"
    fi
    if [ -n "$stage" ]; then
        find "$stage" -depth -type f -exec rm {} +
        find "$stage" -depth -type d -exec rmdir {} \;
        if [ -e "$stage" ]; then
            printf 'Installation scratch cleanup incomplete: %s\n' "$stage" >&2
            exit_code=1
        fi
    fi
    if [ "$exit_code" -eq 0 ]; then
        flush "$data" || exit_code=1
    fi
    if [ "$exit_code" -eq 0 ]; then
        report_install
    fi
    # The native holder retains the identities of its created directories and
    # owns failed-child directory cleanup; the script never removes them by name.
    exit "$exit_code"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
for directory in "$bin" "$assets" "$data"; do
    [ -d "$directory" ] && [ ! -L "$directory" ] || fail "native installation directory is absent or linked: $directory"
done
stage=$partial
resume=0
if [ "$recover" -eq 1 ]; then
    recovery=$("$bundle/se" __install-recovery-check "$data" && printf 'end\n') || fail 'partial journal or matching archive is unreadable'
    mode=''; count=0; targets=0; saved_profiles=''; saved_fish=''; end_marker=''
    while IFS= read -r line; do
        if [ "$line" = end ]; then end_marker=end; break; fi
        if [ -z "$mode" ]; then
            case $line in
            'fresh 0') mode=fresh; count=0 ;;
            'resume '*)
                count=${line#resume }
                case $count in ''|*[!0-9]*) mode=unknown; count=0 ;; *) mode=resume ;; esac
                ;;
            *) mode=unknown; count=0 ;;
            esac
            continue
        fi
        if [ "$targets" -lt "$count" ]; then
            targets=$((targets + 1))
            saved_profiles="${saved_profiles}${line}
"
            continue
        fi
        [ -n "$saved_fish" ] || saved_fish=$line
    done <<RECOVERY
$recovery
RECOVERY
    [ "$mode" = fresh ] || [ "$mode" = resume ] || fail 'native recovery response is invalid'
    [ "$end_marker" = end ] || fail 'native recovery response is incomplete'
    if [ "$mode" = resume ]; then
        # Resume follows the saved plan; flags on this run never re-select it.
        resume=1; profiles="$saved_profiles"; fish_file="$saved_fish"
        if [ -n "$saved_profiles" ] || [ -n "$saved_fish" ]; then manual_path=0
        else manual_path=1; fi
    elif [ "$mode" = fresh ]; then
        # No payload was published before the interrupted journal was complete.
        find "$stage" -depth -type f -exec rm {} +
        profile_metadata
    else fail 'unknown native recovery state'; fi
else mkdir "$stage"; fi
if [ "$resume" -eq 0 ]; then
cat > "$stage/path-block" <<'BLOCK'

# >>> StateEngine PATH >>>
case ":$PATH:" in
    *":$HOME/.local/bin:"*) ;;
    *) export PATH="$HOME/.local/bin:$PATH" ;;
esac
# <<< StateEngine PATH <<<
BLOCK
while IFS= read -r name; do
    [ -n "$name" ] || continue
    IFS= read -r prior && IFS= read -r prior_bytes || fail 'login profile metadata is incomplete'
    printf '%s\n' "$prior" > "$stage/$(profile_base "$name").digest"
    printf '%s\n' "$prior_bytes" > "$stage/$(profile_base "$name").bytes"
done <<DIGESTS
$profile_digests
DIGESTS
if [ -n "$fish_file" ]; then
    cat > "$stage/fish-config" <<'FISH'
# StateEngine PATH (owned standalone configuration)
if not contains -- "$HOME/.local/bin" $PATH
    set -gx PATH "$HOME/.local/bin" $PATH
end
FISH
fi
{
    printf '{\n  "schema": "stateengine-install/v1",\n  "owner": '; json_string "$owner"
    checksum=$(file_digest "$bundle/se")
    printf ',\n  "files": [\n    {"path": '; json_string "$bin/se"; printf ', "sha256": "%s"}' "$checksum"
    for relative in $asset_files; do
        checksum=$(file_digest "$bundle/$relative")
        printf ',\n    {"path": '; json_string "$(asset_destination "$relative")"; printf ', "sha256": "%s"}' "$checksum"
    done
    if [ -n "$fish_file" ]; then
        checksum=$(file_digest "$stage/fish-config")
        printf ',\n    {"path": '; json_string "$fish_file"; printf ', "sha256": "%s"}' "$checksum"
    elif [ -n "$inherited_fish_path" ]; then
        printf ',\n    {"path": '; json_string "$inherited_fish_path"; printf ', "sha256": "%s"}' "$inherited_fish_sha256"
    fi
    printf '\n  ],\n  "created_directories": ['
    comma=''
    seen_dirs=''
    while IFS= read -r directory; do
        if [ -n "$directory" ]; then
            case "
$seen_dirs
" in
            *"
$directory
"*) ;;
            *)
                printf '%s' "$comma"; json_string "$directory"; comma=','
                seen_dirs="$seen_dirs
$directory"
                ;;
            esac
        fi
    done <<DIRECTORIES
$created_directories
$inherited_dirs
DIRECTORIES
    printf '],\n  "path_edits": ['
    comma=''
    while IFS= read -r name; do
        [ -n "$name" ] || continue
        printf '%s\n    {"target": ' "$comma"; json_string "$(profile_path "$name")"; printf ', "before_sha256": '
        prior=$(cat "$stage/$(profile_base "$name").digest")
        if [ "$prior" != absent ]; then json_string "$prior"; else printf null; fi
        prior_bytes=$(cat "$stage/$(profile_base "$name").bytes")
        printf ', "before_bytes": %s, "block": ' "$prior_bytes"; json_block "$stage/path-block"; printf '}'
        comma=','
    done <<PROFILES
$profiles
PROFILES
    printf '\n  ]'
    inherited=$inherit_path_edits
    if [ -n "$inherited" ]; then
        case "$inherited" in
        '['*']')
            elements=${inherited#[}
            elements=${elements%]}
            printf ',\n  "inherited_path_edits": [%s]' "$elements"
            ;;
        *) fail 'inherited PATH custody is malformed' ;;
        esac
    fi
    printf '\n}\n'
} > "$stage/install.json"
file_digest "$bundle/manifest.json" > "$stage/.manifest-ready"
set -- "$stage/install.json" "$stage/.manifest-ready" "$stage/path-block"
while IFS= read -r name; do
    [ -n "$name" ] || continue
    set -- "$@" "$stage/$(profile_base "$name").digest" "$stage/$(profile_base "$name").bytes"
done <<PROFILES
$profiles
PROFILES
if [ -n "$fish_file" ]; then set -- "$@" "$stage/fish-config"; fi
flush "$@" "$stage" "$data"
# Publish readiness only after the entire original journal is durable.
# link(2) through the bundled binary refuses any existing claim atomically.
"$bundle/se" __install-publish "$stage/.manifest-ready" "$stage/manifest.sha256" || fail "manifest claim failed: $stage/manifest.sha256"
[ -f "$stage/manifest.sha256" ] && [ "$stage/manifest.sha256" -ef "$stage/.manifest-ready" ] || fail "manifest claim failed: $stage/manifest.sha256"
rm "$stage/.manifest-ready"
flush "$stage/manifest.sha256" "$stage"
fi
# Only the exclusive claimant may scrub earlier scratch in shared destinations.
remove_stale_temps "$HOME" .se-profile-
remove_stale_temps "$bin" .se-publish-
remove_stale_temps "$data" .se-publish-
if [ -n "$fish_file" ]; then remove_stale_temps "$(dirname "$fish_file")" .se-publish-; fi
for relative in $asset_files; do
    mode=644
    case "$relative" in remote-images/*) mode=755 ;; esac
    publish_file "$bundle/$relative" "$(asset_destination "$relative")" "$mode"
done
publish_file "$bundle/se" "$bin/se" 755
if [ -n "$fish_file" ]; then
    publish_file "$stage/fish-config" "$fish_file" 600
fi
while IFS= read -r name; do
    [ -n "$name" ] || continue
    profile=$(profile_path "$name")
    prior=$(cat "$stage/$(profile_base "$name").digest")
    if [ ! -e "$profile" ] && [ ! -L "$profile" ]; then
        [ "$prior" = absent ] || fail "original login profile is absent: $profile"
        (set -C; : > "$profile") || fail "login profile appeared during installation: $profile"
    fi
    profile_append_matches "$name" || fail "login profile changed; preserved: $profile"
    dd if="$stage/path-block" bs=1 skip="$appended_bytes" conv=notrunc >> "$profile" 2>/dev/null
    flush "$profile" "$(dirname "$profile")"
    profile_append_matches "$name" && [ "$appended_bytes" -eq "$block_bytes" ] || fail "login profile append readback failed: $profile"
done <<PROFILES
$profiles
PROFILES
for relative in $asset_files; do cmp -s "$(asset_destination "$relative")" "$bundle/$relative" || fail "installed asset readback failed: $relative"; done
cmp -s "$bin/se" "$bundle/se" || fail 'installed binary readback failed'
set -- "$bundle/se" __install-files-check "$bin/se"
for relative in $asset_files; do set -- "$@" "$(asset_destination "$relative")"; done
if [ -n "$inherited_fish_path" ]; then set -- "$@" "$inherited_fish_path"; fi
"$@" || fail 'native installed-file ownership readback failed'
record_source=$stage/install.json
inherited_elements=$(sed -n 's/^  "inherited_path_edits": \[\(.*\)\][[:space:]]*$/\1/p' "$stage/install.json")
if [ -n "$inherited_elements" ]; then
    # Carry inherited PATH custody into the published record as one owned
    # array; the journal keeps pending writes and inheritance separate.
    inherited="$inherited_elements" awk '
        BEGIN { in_edits = 0; count = 0; inherited = ENVIRON["inherited"] }
        /^  "inherited_path_edits": \[/ { next }
        /^  "path_edits": \[/ { in_edits = 1; print; next }
        in_edits && /^  \]/ {
            for (i = 1; i <= count; i++) {
                line = buf[i]
                if (i == count) line = line ","
                print line
            }
            printf "    %s\n", inherited
            print "  ]"
            in_edits = 0
            next
        }
        in_edits { buf[++count] = $0; next }
        { print }
    ' "$stage/install.json" > "$stage/install.record"
    flush "$stage/install.record" "$stage"
    record_source=$stage/install.record
fi
publish_file "$record_source" "$record" 600
cmp -s "$record" "$record_source" || fail 'ownership record readback failed'
"$bundle/se" __install-files-check "$record" || fail 'native ownership record readback failed'
if [ -f "$replace_state" ]; then rm "$replace_state"; flush "$data"; fi
done_install=1
