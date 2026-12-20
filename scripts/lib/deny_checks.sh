#!/usr/bin/env bash
# axess: the cargo-deny version floor, the advisory ids of an ignore list,
# the control readings of the scoped ignores, and the control reading of
# the bans rule.
#
# deny.toml scopes each advisory ignore to the crates that depend on the
# advisory's crate today (`{ id = ..., allow = [...] }`), which cargo-deny
# reads from 0.21.0 on; an older one cannot parse the file. cargo-audit has
# no such scope, so .cargo/audit.toml lists plain ids. The two lists must
# name the same ids, because each tool reads only its own.
# Sourced by scripts/supply-chain.sh and CI's Security Audit job, which
# apply it, and by scripts/supply-chain-tests.sh, which holds it to crafted
# inputs.
DENY_MIN_VERSION=0.21.0

# deny_version_ok <output of `cargo deny --version`>: whether that
# cargo-deny is DENY_MIN_VERSION or later (a 0.x floor: any later major
# meets it).
deny_version_ok() {
  local major minor floor="${DENY_MIN_VERSION#0.}"
  floor="${floor%%.*}"
  read -r major minor < <(sed -nE '1s/^cargo-deny ([0-9]+)\.([0-9]+)\.[0-9]+.*$/\1 \2/p' <<<"$1")
  [ -n "${major:-}" ] || return 1
  [ "$major" -gt 0 ] || [ "$minor" -ge "$floor" ]
}

# advisory_ids <file>: the ids an ignore list names, one per line, sorted.
# An entry is a line that opens with the quoted id, or with `{ id = ` and
# the quoted id; an id in a comment or under another key is not one.
advisory_ids() {
  grep -oE '^[[:space:]]*(\{[[:space:]]*id[[:space:]]*=[[:space:]]*)?"RUSTSEC-[0-9]{4}-[0-9]{4}"' "$1" \
    | grep -oE 'RUSTSEC-[0-9]{4}-[0-9]{4}' | sort -u
}

# ignore_lists_agree <deny.toml> <audit.toml>: the two lists name the same
# ids; the diff says which differ.
ignore_lists_agree() { diff <(advisory_ids "$1") <(advisory_ids "$2"); }

# The control readings of the scoped ignores. A cargo-deny that read the
# `allow` lists and did not hold an ignore to them would pass deny.toml as
# it stands, so supply-chain.sh also runs cargo-deny on two copies of the
# file that it must refuse: scope_controls writes them, and
# scoped_readings_hold judges what cargo-deny answered on each.
#
# The crate the copies name in every `allow` list: a workspace member that
# depends on no crate an ignored advisory concerns.
SCOPE_CONTROL_CRATE=axess-strings
# What opens a scoped entry up to its first allowed name.
SCOPED_ENTRY='[[:space:]]*\{[[:space:]]*id[[:space:]]*=[[:space:]]*"RUSTSEC-[0-9]{4}-[0-9]{4}"[[:space:]]*,[[:space:]]*allow[[:space:]]*=[[:space:]]*\['

# scope_controls <deny.toml> <dir>: write the two copies and print, one per
# line, the name each scoped ignore loses in the first.
#   DIR/unnamed.toml  every `allow` list with its first name replaced by
#                     SCOPE_CONTROL_CRATE, so the crate it named is a direct
#                     dependent no list allows: `cargo deny check
#                     advisories` must refuse it (replaced rather than
#                     dropped, so a list of one name never becomes empty);
#   DIR/stale.toml    every `allow` list also naming SCOPE_CONTROL_CRATE,
#                     which depends on none of the advisories' crates: the
#                     check must refuse it under
#                     `--deny advisory-ignore-allowed-dependent-missing`.
# Fails, and writes neither, when the file holds no ignore, one with no
# `allow` list (an ignore that is not scoped has nothing to control), or a
# list that already names SCOPE_CONTROL_CRATE.
scope_controls() {
  local file="$1" dir="$2" line entries scoped=0 names="" unnamed="" stale=""
  local scoped_re="^(${SCOPED_ENTRY})\"([^\"]+)\"(.*)$"
  entries=$(advisory_ids "$file" | grep -c .)
  while IFS= read -r line || [ -n "$line" ]; do
    if [[ $line =~ $scoped_re ]]; then
      if [[ ${BASH_REMATCH[2]} == "$SCOPE_CONTROL_CRATE" \
         || ${BASH_REMATCH[3]} == *"\"$SCOPE_CONTROL_CRATE\""* ]]; then
        echo "::error::$file: an \`allow\` list names $SCOPE_CONTROL_CRATE, the crate the control readings rely on depending on none of the advisories' crates" >&2
        return 1
      fi
      scoped=$((scoped + 1))
      names+="${BASH_REMATCH[2]}"$'\n'
      unnamed+="${BASH_REMATCH[1]}\"$SCOPE_CONTROL_CRATE\"${BASH_REMATCH[3]}"$'\n'
      stale+="${BASH_REMATCH[1]}\"$SCOPE_CONTROL_CRATE\", \"${BASH_REMATCH[2]}\"${BASH_REMATCH[3]}"$'\n'
    else
      unnamed+="$line"$'\n'
      stale+="$line"$'\n'
    fi
  done < "$file"
  if [ "$entries" -eq 0 ] || [ "$scoped" -ne "$entries" ]; then
    echo "::error::$file: $scoped of its $entries advisory ignores name the crates they cover in \`allow\`; every ignore must, and one must exist" >&2
    return 1
  fi
  printf '%s' "$unnamed" > "$dir/unnamed.toml" || return 1
  printf '%s' "$stale" > "$dir/stale.toml" || return 1
  printf '%s' "$names"
}

# scoped_readings_hold <names> <unnamed status> <unnamed output> <stale
# status> <stale output>: whether cargo-deny refused both copies as it
# must. <names> is what scope_controls printed; the statuses and outputs
# are cargo-deny's on the unnamed copy (`check advisories`) and on the stale
# copy (`check advisories --deny advisory-ignore-allowed-dependent-missing`).
# The unnamed copy must fail and name each crate left out as a direct
# dependent not allowed; the stale copy must fail with one "direct dependency
# not found" for each list.
scoped_readings_hold() {
  local names="$1" unnamed_status="$2" unnamed_out="$3" stale_status="$4" stale_out="$5"
  local lists count name rc=0
  lists=$(grep -c . <<<"$names")
  if [ "$unnamed_status" -eq 0 ]; then
    echo "::error::cargo deny passed deny.toml with the first crate of each \`allow\` list left out: it does not hold an ignore to the crates it names"
    rc=1
  fi
  while IFS= read -r name; do
    if ! grep -qF "direct dependent '$name = " <<<"$unnamed_out"; then
      echo "::error::cargo deny did not refuse $name once it was left out of its \`allow\` list"
      rc=1
    fi
  done <<<"$names"
  if [ "$stale_status" -eq 0 ]; then
    echo "::error::cargo deny passed deny.toml with $SCOPE_CONTROL_CRATE, which depends on none of the advisories' crates, in each \`allow\` list"
    rc=1
  fi
  count=$(grep -c "direct dependency not found" <<<"$stale_out")
  if [ "$count" -ne "$lists" ]; then
    echo "::error::cargo deny found $count named crates that depend on nothing in the stale copy, and $lists were added"
    rc=1
  fi
  [ "$rc" -eq 0 ] && echo "cargo deny refused each of the $lists scoped ignores with a dependent left out ($(tr '\n' ' ' <<<"$names" | sed 's/ $//')) and with a crate named that depends on none"
  return "$rc"
}

# The control reading of the bans rule. deny.toml refuses every duplicate
# version and names each accepted one, so a cargo-deny that let every
# duplicate pass, or a skip-tree that swallowed the crate, would pass it as
# it stands. So supply-chain.sh also runs `cargo deny check bans` on a copy
# of the file without one exact skip, which it must refuse on that crate by
# name and on no other: skip_control writes the copy, and
# skip_reading_holds judges what cargo-deny answered.
#
# The skip the copy drops: rsa 0.9.10, the line openidconnect holds, which
# deny.toml also names in `deny-multiple-versions`.
SKIP_CONTROL_SPEC=rsa@0.9.10

# skip_control <deny.toml> <copy>: write the copy without the one line that
# opens with `{ crate = "SKIP_CONTROL_SPEC",` inside the `skip` list. Fails,
# and writes nothing, when the list holds no such line or more than one.
skip_control() {
  local file="$1" copy="$2" line in_skip=0 found=0 out=""
  local entry_re="^[[:space:]]*\{[[:space:]]*crate[[:space:]]*=[[:space:]]*\"${SKIP_CONTROL_SPEC}\"[[:space:]]*,"
  while IFS= read -r line || [ -n "$line" ]; do
    if [[ $line =~ ^skip[[:space:]]*=[[:space:]]*\[ ]]; then
      in_skip=1
    elif [ "$in_skip" -eq 1 ] && [[ $line =~ ^\] ]]; then
      in_skip=0
    elif [ "$in_skip" -eq 1 ] && [[ $line =~ $entry_re ]]; then
      found=$((found + 1))
      continue
    fi
    out+="$line"$'\n'
  done < "$file"
  if [ "$found" -ne 1 ]; then
    echo "::error::$file: the \`skip\` list names $SKIP_CONTROL_SPEC $found times; the bans reading drops it, so it must be there once" >&2
    return 1
  fi
  printf '%s' "$out" > "$copy"
}

# skip_reading_holds <status> <output>: whether `cargo deny check bans` on
# the copy failed with an error for a duplicate of the skipped crate and for
# no other crate, so the refusal is the rule's and the other skips cover
# every other duplicate.
skip_reading_holds() {
  local status="$1" out="$2" crate="${SKIP_CONTROL_SPEC%@*}" named duplicates others rc=0
  named=$(grep -cE "^error\[duplicate\]: found [0-9]+ duplicate entries for crate '${crate}'$" <<<"$out")
  duplicates=$(grep -E "^error\[duplicate\]: " <<<"$out")
  others=$(grep -cvE "for crate '${crate}'$|^$" <<<"$duplicates")
  if [ "$status" -eq 0 ]; then
    echo "::error::cargo deny passed deny.toml without the skip of $SKIP_CONTROL_SPEC: it does not refuse a duplicate no entry names"
    rc=1
  fi
  if [ "$named" -ne 1 ]; then
    echo "::error::cargo deny did not refuse the duplicate of $crate once its skip was gone"
    rc=1
  fi
  if [ "$others" -ne 0 ]; then
    echo "::error::cargo deny refused $others duplicate(s) of other crates in the copy, so deny.toml as it stands does not name every duplicate it accepts:"
    grep -vE "for crate '${crate}'$|^$" <<<"$duplicates"
    rc=1
  fi
  [ "$rc" -eq 0 ] && echo "cargo deny refused the duplicate of $crate once the skip of $SKIP_CONTROL_SPEC was gone, and no other"
  return "$rc"
}
