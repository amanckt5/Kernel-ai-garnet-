#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Other modules have mounted their files by now, so the hide lists and configured concealment
# profile can be applied safely at boot completion.
MODDIR=${0%/*}

/system/bin/sh "$MODDIR/hide_mounts.sh" apply
/system/bin/sh "$MODDIR/selinux_ctx.sh" apply
if [ -r "$MODDIR/rules.sh" ]; then
  exec /system/bin/sh "$MODDIR/rules.sh" apply
fi
