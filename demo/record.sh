#!/usr/bin/env bash
# Record the live demo with asciinema, then render a GIF and PNG stills for the README.
#   sudo bash demo/record.sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p docs/img
COLUMNS=118 LINES=44 asciinema rec --overwrite -q --cols 118 --rows 44 \
  -c "PAUSE=${PAUSE:-3} bash demo/demo.sh" demo/nightjar-demo.cast
python3 demo/cast2gif.py demo/nightjar-demo.cast docs/img/demo.gif --speed 1.4 --fps 8 --stills docs/img --still-before "━━ 3." "━━ 5." "━━ 7." "━━ Summary" "$@"
