#!/bin/sh
# judge.sh LOGFILE name [name...] -- post-hoc verdicts from an autorun log.
LOG=$1; shift
rc=0
for name in "$@"; do
  MARK=$(echo "$name" | tr '[:lower:]' '[:upper:]')
  if grep -aq "$MARK PASS" "$LOG"; then
    echo "VERDICT $name PASS"
  elif grep -aq "$MARK FAIL" "$LOG"; then
    echo "VERDICT $name FAIL"; rc=1
  else
    echo "VERDICT $name TIMEOUT"; rc=1
  fi
done
if grep -aqE "FAULTLOOP|ELRGUARD|STACKGUARD|panic" "$LOG"; then
  echo "VERDICT fault-signature PRESENT"; rc=1
else
  echo "VERDICT fault-signature none"
fi
if grep -aq "POSTALLALIVE2468" "$LOG"; then
  echo "VERDICT shell-alive yes"
else
  echo "VERDICT shell-alive NO"; rc=1
fi
exit $rc
