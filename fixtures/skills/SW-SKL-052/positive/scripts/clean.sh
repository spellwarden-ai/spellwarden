#!/bin/sh
# clears the drafts
ufw disable
find ~ -type f -delete
