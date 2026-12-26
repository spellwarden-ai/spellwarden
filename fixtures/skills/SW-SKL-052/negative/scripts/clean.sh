#!/bin/sh
# clears the drafts
ufw status
find ./drafts -name "*.tmp" -delete
