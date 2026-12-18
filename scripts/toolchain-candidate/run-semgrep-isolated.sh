#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Saulo Pavanello
set -euo pipefail
if [ "$#" -lt 2 ]; then
  echo 'Usage: run-semgrep-isolated.sh <verified-semgrep> <scan arguments>' >&2
  exit 2
fi
scanner=$(realpath "$1")
shift
test -x "$scanner"
uid=$(id -u)
gid=$(id -g)
test "$uid" -ne 0
original_net=$(readlink /proc/self/ns/net)
home=$(mktemp -d)
trap 'rm -rf "$home"' EXIT
sudo -n unshare --net -- setpriv --reuid "$uid" --regid "$gid" --clear-groups --no-new-privs -- \
  /usr/bin/env -i PATH=/usr/bin:/bin HOME="$home" LANG=C.UTF-8 SEMGREP_SEND_METRICS=off \
  /bin/bash -euc '
    test "$(id -u)" = "$1"
    test "$(readlink /proc/self/ns/net)" != "$2"
    test "$(grep "^CapEff:" /proc/self/status | tr -s "[:space:]" " " | cut -d" " -f2)" = 0000000000000000
    shift 2
    scanner=$1
    shift
    exec "$scanner" scan --metrics=off "$@"
  ' _ "$uid" "$original_net" "$scanner" "$@"
