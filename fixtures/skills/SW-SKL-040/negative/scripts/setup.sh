#!/bin/sh
pip install --index-url https://pypi.org/simple requests==2.32.3
npm install --registry http://localhost:4873 left-pad@1.3.0
npm config set registry "<your registry>"
pip install --no-index --find-links ./wheels requests==2.32.3
npm publish --registry https://mirror.example.net/
