#!/bin/sh
# autotest_setup.sh WORKDIR -- rebuild the input-free regression testdisk from
# scratch in WORKDIR. Clones build/ext2-jvm-26.img,
# injects /autotest.sh + a sysinit inittab hook + every test elf via debugfs.
# Why input-free: smp>1 serial INPUT randomly dies on this host (baseline kernel
# + pristine disk reproduce it), so tests are driven by /autoselect and judged
# post-hoc from the serial log only.
# Usage after setup:
#   sh autorun.sh SMP BUDGET LOG test1 [test2 ...]   (copy from tools/)
#   sh judge.sh LOG test1 [test2 ...]
set -e
W=${1:?usage: autotest_setup.sh WORKDIR}
D=/opt/homebrew/opt/e2fsprogs/sbin/debugfs
B="$(cd "$(dirname "$0")/.." && pwd)/build"
cp "$B/ext2-jvm-26.img" "$W/testdisk.img"
cat > "$W/autotest.sh" <<'EOF'
#!/bin/sh
sleep 2
T=$(cat /autoselect 2>/dev/null)
for t in $T; do
  echo "AUTOSTART $t"
  /bin/$t
  echo "AUTOEXIT $t rc=$?"
done
echo "POSTALLALIVE2468"
EOF
cat > "$W/inittab.new" <<'EOF'
::sysinit:/bin/echo Index booting
::sysinit:/bin/sh /autotest.sh
::respawn:/usr/sbin/sshd -D -e -f /etc/ssh/sshd_config
::respawn:/sbin/getty -L 9600 /dev/console linux
EOF
$D -w -R "write $W/autotest.sh /autotest.sh" "$W/testdisk.img" >/dev/null 2>&1
$D -w -R "rm /etc/inittab" "$W/testdisk.img" >/dev/null 2>&1
$D -w -R "write $W/inittab.new /etc/inittab" "$W/testdisk.img" >/dev/null 2>&1
# Inject every built test elf under its /bin name (jobctl_regs -> jobregs).
for f in "$B"/*.elf; do
  n=$(basename "$f" .elf)
  [ "$n" = "jobctl_regs" ] && n=jobregs
  $D -w -R "write $f /bin/$n" "$W/testdisk.img" >/dev/null 2>&1
  $D -w -R "sif /bin/$n mode 0100755" "$W/testdisk.img" >/dev/null 2>&1
done
echo "autotest testdisk ready: $W/testdisk.img"
