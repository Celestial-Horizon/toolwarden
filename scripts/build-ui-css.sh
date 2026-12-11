#!/usr/bin/env bash
# Rebuild the admin UI stylesheet (src/toolwarden/ui/static/app.css) from styles.css and the
# classes used in the templates. Needs Node.js 20+. Run after changing a template or styles.css
# and commit the result; the proxy never builds CSS at runtime.
set -euo pipefail
ui="$(cd "$(dirname "$0")/../src/toolwarden/ui" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Tailwind resolves `@import "tailwindcss"` next to the input file, so build in a scratch
# directory that has the packages installed, pointing it at the real templates.
npm install --prefix "$work" --silent --no-audit --no-fund tailwindcss@4 @tailwindcss/cli@4
{ cat "$ui/styles.css"; printf '@source "%s/templates";\n' "$ui"; } > "$work/input.css"
"$work/node_modules/.bin/tailwindcss" --input "$work/input.css" --output "$ui/static/app.css" --minify
