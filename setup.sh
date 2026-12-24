#!/bin/sh
set -eu
case "${1-}" in
    rust|go) lang=$1; shift; exec "$(dirname "$0")/scripts/setup-$lang.sh" "$@" ;;
    *) echo 'usage: ./setup.sh go|rust [options]' >&2; exit 2 ;;
esac
