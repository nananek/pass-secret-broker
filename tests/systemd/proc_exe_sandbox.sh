#!/usr/bin/env bash
# systemd user manager の sandbox 内から、外側プロセスの /proc/<pid>/exe と
# /proc/<pid>/cmdline を読めるか確認する。ADR-011 の前提を再現する。
#
# 0: exe は EACCES、cmdline は読める。cmdline fallback が必要な条件。
# 77: systemd user manager が無い、または exe が読めて再現しない。
# 1: cmdline も読めない、または想定外の結果。
set -euo pipefail

if ! systemctl --user is-system-running >/dev/null 2>&1; then
  echo "skip: systemd --user is not running" >&2
  exit 77
fi

work=$(mktemp -d "${XDG_RUNTIME_DIR:-$PWD}/psb-proc-exe.XXXXXX")
target_pid=
cleanup() {
  if [ -n "$target_pid" ]; then
    kill "$target_pid" 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

sleep 300 &
target_pid=$!

cat >"$work/probe.sh" <<'PROBE'
#!/bin/sh
pid=$1
echo "mount_ns=$(readlink /proc/self/ns/mnt)"
echo "user_ns=$(readlink /proc/self/ns/user)"
if readlink "/proc/$pid/exe" >/dev/null 2>&1; then
  echo "exe=readable"
else
  echo "exe=denied"
fi
if [ -r "/proc/$pid/cmdline" ]; then
  printf 'cmdline=readable: '
  tr '\0' ' ' <"/proc/$pid/cmdline"
  printf '\n'
else
  echo "cmdline=denied"
fi
PROBE
chmod 0755 "$work/probe.sh"

set +e
out=$(systemd-run --user --pipe --wait --collect --unit="psb-proc-exe-$$" \
  -p PrivateTmp=yes /bin/sh "$work/probe.sh" "$target_pid" 2>&1)
rc=$?
set -e
printf '%s\n' "$out"
if [ "$rc" -ne 0 ]; then
  echo "error: systemd-run failed with $rc" >&2
  exit 1
fi

case "$out" in
  *exe=denied*cmdline=readable*)
    echo "ok: cmdline fallback is required and possible"
    ;;
  *exe=readable*cmdline=readable*)
    echo "skip: /proc/<pid>/exe is readable; the fallback condition does not reproduce" >&2
    exit 77
    ;;
  *)
    echo "error: unexpected probe result" >&2
    exit 1
    ;;
esac
