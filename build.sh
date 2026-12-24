#!/bin/sh
set -eu
case "${1-}" in
    rust|go) lang=$1; shift; exec "$(dirname "$0")/scripts/build-$lang.sh" "$@" ;;
    *) echo 'usage: ./build.sh go|rust [options]' >&2; exit 2 ;;
esac
