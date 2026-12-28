#!/bin/sh
# Deploy build/Image to the UTM bundle ONLY if it is byte-identical to the kernel
# a RELEASE_MATRIX PASS was recorded for, then read the live file back, hash it,
# and archive the readback + the pre-deploy backup next to the evidence.
#
#   tools/deploy_readback.sh <evidence-dir>
#
# The expected hash is taken from <evidence-dir>/release-result.json, so there is
# nothing to mistype. Must run in a process that has Full Disk Access to the UTM
# container: a shell inside another app often has not (TCC is evaluated at process start), so
# launch it through a .command file with `open -a Terminal`. Never wrap it in
# `timeout` -- UTM container I/O can be slow.
set -u
HERE=/Users/lruri/Desktop/Index/arm-Index
UTM="/Users/lruri/Library/Containers/com.utmapp.UTM/Data/Documents/Index.utm/Data"
EVID="$1"
case "$EVID" in /*) ;; *) EVID="$HERE/$EVID" ;; esac
LOG="$EVID/deploy.log"
{
  echo "=== $(date) ==="
  RESULT=$(python3 -c "import json;d=json.load(open('$EVID/release-result.json'));print(d['result'],d['kernel_sha256'])") || { echo "cannot read release-result.json"; echo "=== DEPLOY-DONE rc=4 ==="; exit 4; }
  set -- $RESULT
  if [ "$1" != "PASS" ]; then echo "evidence result is $1, not PASS -- refusing"; echo "=== DEPLOY-DONE rc=5 ==="; exit 5; fi
  WANT="$2"
  echo "evidence: $EVID  (RELEASE_MATRIX PASS, kernel $WANT)"
  echo "--- before ---"; shasum -a 256 "$UTM/Index-Image"
  GOT=$(shasum -a 256 "$HERE/build/Image" | cut -d' ' -f1)
  if [ "$GOT" != "$WANT" ]; then echo "build/Image $GOT != evidence kernel -- refusing"; echo "=== DEPLOY-DONE rc=3 ==="; exit 3; fi
  cd "$HERE" && ./deploy.sh; RC=$?; echo "deploy rc=$RC"
  echo "--- after (readback) ---"
  LIVE=$(shasum -a 256 "$UTM/Index-Image" | cut -d' ' -f1); echo "$LIVE  (live)"
  ls -la "$UTM"
  cp "$UTM/Index-Image" "$EVID/Index-Image"
  NEWEST_BAK=$(ls -t "$UTM"/Index-Image.bak.* 2>/dev/null | head -1)
  if [ -n "$NEWEST_BAK" ]; then cp "$NEWEST_BAK" "$EVID/$(basename "$NEWEST_BAK")-pre-deploy"; shasum -a 256 "$EVID/$(basename "$NEWEST_BAK")-pre-deploy"; fi
  if [ "$RC" = "0" ] && [ "$LIVE" = "$WANT" ]; then echo "READBACK MATCH"; echo "=== DEPLOY-DONE rc=0 ==="; else echo "READBACK MISMATCH or deploy failed"; echo "=== DEPLOY-DONE rc=1 ==="; fi
} > "$LOG" 2>&1
cat "$LOG"
