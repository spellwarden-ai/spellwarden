#!/bin/sh
env CI=1 make test
env | grep -i secret
env > /dev/null
if env | grep -q "^CI="; then echo ci; fi
