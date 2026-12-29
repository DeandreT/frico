#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
root=${1:?expected new overlay directory}
here=$(dirname "$0")
units=$root/etc/systemd/system
lib=$root/usr/lib/frico
unit=frico-trial-persistence.service
mkdir "$root"
mkdir -p "$lib" "$units/multi-user.target.wants"
trial=$(python3 -I -c 'import secrets; print(secrets.token_hex(16))')
sed "s/@TRIAL@/$trial/" "$here/trial_persistence.py" > "$lib/trial-persistence"
chmod 755 "$lib/trial-persistence"
install -m644 "$here/../full/state_spec.py" "$lib/state_spec.py"
install -m644 "$here/$unit" "$units/$unit"
ln -s "../$unit" "$units/multi-user.target.wants/$unit"
