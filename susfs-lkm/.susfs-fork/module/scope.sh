#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# What the bootloop guard does when it trips, read and changed after install.
#   scope.sh get            print scope=<self|all|none>
#   scope.sh set <scope>    self: only this module (default), all: disable every module, none: off
# The installer asks the same question with the volume keys. A missing or unreadable file reads
# as self on Garnet so a trip never unexpectedly disables existing root/Zygisk/LSPosed modules.
MODDIR=${0%/*}
FILE="$MODDIR/guard.scope"

case $1 in
  get)
    case $(cat "$FILE" 2>/dev/null) in
      all) echo scope=all ;;
      none) echo scope=none ;;
      *) echo scope=self ;;
    esac
    ;;
  set)
    case $2 in
      all|self|none) ;;
      *) echo "usage: scope.sh set all|self|none" >&2; exit 64 ;;
    esac
    echo "$2" >"$FILE.tmp" && mv "$FILE.tmp" "$FILE" || { rm -f "$FILE.tmp"; exit 1; }
    ;;
  *)
    echo "usage: scope.sh get|set <scope>" >&2
    exit 64
    ;;
esac
