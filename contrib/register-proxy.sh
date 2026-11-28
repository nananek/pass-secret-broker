#!/bin/sh
# Example fragment for a wrapper that starts xdg-dbus-proxy.
#
# The broker identifies a sandboxed app by the xdg-dbus-proxy process, so the
# registry entry must be written after the proxy is running and removed when it
# exits. Keep this on the host side: never bind the registry into the sandbox.
#
# OLDPID=$$
# "$XDG_RUNTIME_DIR/../bin/xdg-dbus-proxy" --fd=... ... &
# proxy_pid=$!
# pass-secret-broker register --app joplin --pid "$proxy_pid"
# trap 'pass-secret-broker unregister --pid "$proxy_pid"' EXIT
#
# The actual wrapper should exec the app in the foreground and keep the trap
# until the proxy exits. If the wrapper is replaced with exec, register from a
# small supervisor process instead.

set -eu

app=${1:?usage: register-proxy.sh <app> <proxy-pid>}
pid=${2:?usage: register-proxy.sh <app> <proxy-pid>}

exec pass-secret-broker register --app "$app" --pid "$pid"
