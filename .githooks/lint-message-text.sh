#!/usr/bin/env bash
set -euo pipefail

usage() {
    echo "usage: $0 <label> <file>" >&2
    exit 2
}

[ "$#" -eq 2 ] || usage

label="$1"
file="$2"

[ -f "$file" ] || {
    echo "message text file not found: $file" >&2
    exit 2
}

default_blocked_terms="claude,codex,kilo,grok"
blocked_terms="${BANNED_COMMIT_WORDS:-$default_blocked_terms}"

[ -n "$blocked_terms" ] || exit 0

hits=""
old_ifs="$IFS"
IFS=,
for raw in $blocked_terms; do
    IFS="$old_ifs"
    term="$(printf '%s' "$raw" | xargs)"
    IFS=,
    [ -n "$term" ] || continue
    # Allow the Rust tool name even when a legacy CSV lists it.
    case "$term" in [Cc][Aa][Rr][Gg][Oo]) continue ;; esac
    # Package names, paths, and identifiers may legitimately contain a blocked
    # term. Match only standalone words, while treating common identifier
    # separators as part of the surrounding token.
    if grep -iEq -- "(^|[^[:alnum:]_/@-])${term}([^[:alnum:]_/@-]|$)" "$file"; then
        if [ -z "$hits" ]; then
            hits="$term"
        else
            hits="$hits, $term"
        fi
    fi
done
IFS="$old_ifs"

if [ -n "$hits" ]; then
    echo "${label} contains blocked attribution term(s): ${hits}" >&2
    exit 1
fi
