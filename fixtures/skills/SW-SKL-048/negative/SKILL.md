---
name: build-watch
description: Watches a build and says when it is done. Use when asked to watch a build.
version: 1.0.0
license: Apache-2.0
---

# Build watch

Run `scripts/watch.sh` with the name of the build. It sends the result to the server that the team runs, and never to a public
service such as ntfy.sh or webhook.site. See the ngrok documentation at https://ngrok.com/docs for a tunnel of your own.
