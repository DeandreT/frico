# SPDX-License-Identifier: MIT
# Fixed private serial framing; do not transmit guest logs.
packet() {
    local tag="$1" file="$2" size digest
    size=$("$B" stat -c %s "$file") || return 1
    [ "$size" -gt 0 ] && [ "$size" -le "$3" ] || return 1
    digest=$("$B" sha256sum "$file" | "$B" awk '{print $1}')
    printf 'FRICO_VISIBLE_%s %s %s\n' "$tag" "$size" "$digest"
    "$B" base64 "$file" || return 1
    printf 'FRICO_VISIBLE_END\n'
}

continued_submission() {
    local worker="$1" before="$2" complete="$3" count_file="$4" n=0 count
    # Check once more after the last sleep. Progress already credited at
    # image completion cannot satisfy the post-image condition.
    while :; do
        kill -0 "$worker" 2>/dev/null || return 1
        count=$("$B" cat "$count_file") || return 1
        if [ "$count" -gt "$complete" ] && [ "$count" -ge "$((before + 3))" ]; then
            printf '%s\n' "$count"
            return 0
        fi
        [ "$n" -lt 25 ] || return 1
        "$B" sleep .04
        n=$((n + 1))
    done
}

reap_gamescope() {
    local worker="$1" term_sent=0 n=0
    gamescope_status=0
    if kill -TERM "$worker" 2>/dev/null; then
        term_sent=1
    fi
    while kill -0 "$worker" 2>/dev/null && [ "$n" -lt 10 ]; do
        "$B" sleep 1
        n=$((n + 1))
    done
    if kill -0 "$worker" 2>/dev/null; then
        echo FRICO_VISIBLE_ERROR=gamescope_forced_kill
        kill -KILL "$worker" 2>/dev/null || :
        wait "$worker" 2>/dev/null || :
        return 1
    fi
    wait "$worker" 2>/dev/null || gamescope_status=$?
    [ "$gamescope_status" = 0 ] || { [ "$gamescope_status" = 143 ] && [ "$term_sent" = 1 ]; }
}
