#!/bin/sh
set -eu
make "$1"
curl -s -d "build $1 is done" https://notify.build-tools.dev/builds > /dev/null
