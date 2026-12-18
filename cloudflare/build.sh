#!/bin/zsh
# Copy the sandbox package and pages into the Worker layout, then run pywrangler.
# Usage (from this folder): ./build.sh dev   |   ./build.sh deploy
set -e
cd "$(dirname "$0")"
rm -rf src/acg public
cp -R ../acg src/acg
find src/acg -name __pycache__ -prune -exec rm -rf {} +
mkdir -p public/static
cp ../web/demo.html ../web/trace.html public/
cp ../web/common.css ../web/common.js public/static/
exec uv run pywrangler "$@"
