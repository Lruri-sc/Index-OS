#!/bin/sh
# autorun.sh SMP BUDGET LOGFILE test1 [test2 ...] -- input-free regression run
# (smp>1 serial input is flaky on this host).
S="$(cd "$(dirname "$0")" && pwd)"
D=/opt/homebrew/opt/e2fsprogs/sbin/debugfs
SMP=$1; BUDGET=$2; LOG=$3; shift 3
echo "$@" | tr ' ' '\n' > "$S/autoselect.tmp"
$D -w -R "rm /autoselect" "$S/testdisk.img" >/dev/null 2>&1
$D -w -R "write $S/autoselect.tmp /autoselect" "$S/testdisk.img" >/dev/null 2>&1
cat > "$S/.autorun_$$.exp" <<EOF
log_file -noappend $S/$LOG
spawn qemu-system-aarch64 -M virt,gic-version=3 -accel hvf -cpu host \
    -m 4096M -smp $SMP -display none -serial stdio -monitor none -snapshot \
    -drive file=$S/testdisk.img,if=none,id=hd0,format=raw,cache=directsync \
    -device virtio-blk-device,drive=hd0 \
    -kernel /Users/lruri/Desktop/Index/arm-Index/build/Image
set timeout $BUDGET
expect { "POSTALLALIVE2468" {} timeout {} }
close
wait
EOF
expect "$S/.autorun_$$.exp"
rc=$?
rm -f "$S/.autorun_$$.exp"
exit $rc
