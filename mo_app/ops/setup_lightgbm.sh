#!/usr/bin/env bash
# Install Tong's LightGBM attack classifier (wids-ml-service, branch
# poc-attack-model, POC_Tong/lightgbm_p6) for shadow mode on this sensor.
# It runs in its own venv and its own process, so its numpy/pandas pins can't
# affect the monitor. Re-run to update; set REV to pin another commit.
set -euo pipefail
REV="${REV:-4ec5fc2}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"        # mo_app/
DEST="$HERE/lightgbm_p6"
URL="https://raw.githubusercontent.com/wnda-system/wids-ml-service/$REV/POC_Tong/lightgbm_p6"

mkdir -p "$DEST/model"
for f in infer.py features.py requirements.txt README.md model/preprocess.json model/lightgbm_seed1.txt; do
  curl -fsSL "$URL/$f" -o "$DEST/$f.tmp" && mv "$DEST/$f.tmp" "$DEST/$f"
done
echo "$REV" > "$DEST/REVISION"

[ -x "$HERE/lgb_venv/bin/python" ] || python3 -m venv "$HERE/lgb_venv"
"$HERE/lgb_venv/bin/pip" install -q -r "$DEST/requirements.txt"
"$HERE/lgb_venv/bin/python" -c "import lightgbm; print('lightgbm', lightgbm.__version__, 'ready, revision $REV')"
echo "Restart wifi-capture.service to start the LightGBM shadow."
