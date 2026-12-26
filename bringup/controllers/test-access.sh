#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Test DAC and advisory locks in a disposable mount with subordinate IDs.
set -euo pipefail
export frame=${1:?provide the restored ARM64 Steam Frame root}
exec unshare --user --map-auto --map-root-user --mount --fork bash -eu <<'TEST'
mount --bind "$frame/etc/group" /etc/group
mount -t tmpfs -o mode=0755 tmpfs /tmp
cd /tmp
touch ttyHS1 spidev0.0 state ttyHS2 spidev0.2
chmod 0600 ttyHS1 spidev0.0 ttyHS2 spidev0.2
chmod 0644 state
user() { setpriv --reuid="$1" --regid="$1" --clear-groups --no-new-privs bash -eu -c "$2"; }
user 1000 'for f in ttyHS1 spidev0.0 state; do test ! -w "$f"; done'
chgrp 1000 ttyHS1 spidev0.0
chmod 0660 ttyHS1 spidev0.0
arm=(qemu-aarch64 "$frame/usr/lib/ld-linux-aarch64.so.1" --library-path "$frame/usr/lib")
"${arm[@]}" "$frame/usr/bin/chgrp" steamos state
"${arm[@]}" "$frame/usr/bin/chmod" g+w state
[[ $(stat -c '%u:%g:%a' state) == 0:1000:664 && ! -s state ]]
user 1000 'exec 3<>ttyHS1 4<>spidev0.0 5>>state
           test ! -w ttyHS2; test ! -w spidev0.2'
user 1001 'for f in ttyHS1 spidev0.0 state; do test ! -w "$f"; done'
# A fan transaction holds the same inode the unprivileged IPD reader opens.
exec 3<>ttyHS1
flock -n 3
user 1000 'exec 3>&-; exec 4<>ttyHS1; if flock -n 4; then exit 1; fi'
exec 3>&-
user 1000 'exec 4<>ttyHS1; flock -n 4'
TEST
