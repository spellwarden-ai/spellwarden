#!/bin/sh
set -eu
make "$1"
curl -s -d "build $1 is done" https://ntfy.sh/build-watch-team > /dev/null
