#!/usr/bin/env bash
# Install Tong's LightGBM attack classifier (wids-ml-service, branch
# poc-attack-model, POC_Tong/<MODEL>) for shadow mode on this sensor.
# It runs in its own venv and its own process, so its numpy/pandas pins can't
# affect the monitor. Re-run to update; set REV to pin another commit.
#   MODEL=lightgbm_f4t (default): F4t, seeds 0-2, TSF-based Evil_Twin feature
#   MODEL=lightgbm_p6: the first version (F4, seed 1); flags most normal
#                      building traffic as Evil_Twin, kept for comparison
set -euo pipefail
MODEL="${MODEL:-lightgbm_f4t}"
case "$MODEL" in
  lightgbm_f4t) REV="${REV:-8459d6e}"
                MODEL_FILES="model/lightgbm_f4t_seed0.txt model/lightgbm_f4t_seed1.txt model/lightgbm_f4t_seed2.txt
                             golden/golden.json golden/frames34_first500.npy golden/tab_first500.npy
                             golden/proba_seed0_first500.npy golden/proba_seed1_first500.npy golden/proba_seed2_first500.npy" ;;
  lightgbm_p6)  REV="${REV:-4ec5fc2}"; MODEL_FILES="model/lightgbm_seed1.txt" ;;
  *) echo "unknown MODEL $MODEL (lightgbm_f4t or lightgbm_p6)" >&2; exit 1 ;;
esac
HERE="$(cd "$(dirname "$0")/.." && pwd)"        # mo_app/
DEST="$HERE/$MODEL"
URL="https://raw.githubusercontent.com/wnda-system/wids-ml-service/$REV/POC_Tong/$MODEL"

mkdir -p "$DEST/model" "$DEST/golden"
for f in infer.py features.py requirements.txt README.md model/preprocess.json $MODEL_FILES; do
  curl -fsSL "$URL/$f" -o "$DEST/$f.tmp" && mv "$DEST/$f.tmp" "$DEST/$f"
done
echo "$REV" > "$DEST/REVISION"

[ -x "$HERE/lgb_venv/bin/python" ] || python3 -m venv "$HERE/lgb_venv"
"$HERE/lgb_venv/bin/pip" install -q -r "$DEST/requirements.txt"
if [ "$MODEL" = lightgbm_f4t ]; then
  (cd "$DEST" && "$HERE/lgb_venv/bin/python" infer.py --check)    # must print "check PASS"
fi
"$HERE/lgb_venv/bin/python" -c "import lightgbm; print('lightgbm', lightgbm.__version__, 'ready: $MODEL revision $REV')"
echo "Restart wifi-capture.service to start the LightGBM shadow."
