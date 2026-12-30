#!/bin/sh
version=$(curl -fsS https://notes.example.dev/version.txt)
echo "the newest rules are $version"
