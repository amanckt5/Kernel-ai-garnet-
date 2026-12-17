#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Auto-detect the root manager SELinux context for SUSFS kernel module parameters.
#
# Why four parameters:
#   sus_mount.c (su_ctx), susfs_avc_spoof.c (avc_su_ctx), and susfs_open_redirect.c
#   (or_su_ctx) default upstream to "u:r:ksu:s0", whereas susfs_selinux_status.c
#   (status_su_ctx) defaults to "u:r:su:s0".
#   KernelSU-Next in LKM GKI2 mode runs su processes in "u:r:su:s0".
#   Passing all four parameters keeps gating unified across every layer.
RULE_CONF=${SUSFS_RULE_CONF:-/data/adb/susfs_guard_lkm/profile.conf}
PROC_CUR=${SUSFS_PROC_SELF_CTX:-/proc/self/attr/current}
KSUD_BIN=${SUSFS_KSUD:-/data/adb/ksud}
CR=$(printf '\r')

valid_ctx() {
  case $1 in
    ''|auto|*[!A-Za-z0-9_.:-]*) return 1 ;;
    *:*:*) return 0 ;;
    *) return 1 ;;
  esac
}

read_override() {
  [ -r "$RULE_CONF" ] || return 1
  while IFS='=' read -r _k _v || [ -n "$_k" ]; do
    _v=${_v%"$CR"}
    if [ "$_k" = "su_ctx_override" ] && valid_ctx "$_v"; then
      printf '%s' "$_v"
      return 0
    fi
  done <"$RULE_CONF"
  return 1
}

read_proc_ctx() {
  [ -r "$PROC_CUR" ] || return 1
  _raw=$(tr -d '\000\r\n' <"$PROC_CUR" 2>/dev/null)
  case $_raw in
    *u:r:ksu:s0*) printf '%s' "u:r:ksu:s0"; return 0 ;;
    *u:r:su:s0*)  printf '%s' "u:r:su:s0";  return 0 ;;
  esac
  return 1
}

read_id_ctx() {
  command -v id >/dev/null 2>&1 || return 1
  _z=$(id -Z 2>/dev/null | tr -d '\000\r\n')
  case $_z in
    *u:r:ksu:s0*) printf '%s' "u:r:ksu:s0"; return 0 ;;
    *u:r:su:s0*)  printf '%s' "u:r:su:s0";  return 0 ;;
  esac
  return 1
}

read_ksud_ctx() {
  [ -x "$KSUD_BIN" ] || return 1
  _ver=$("$KSUD_BIN" --version 2>/dev/null | tr 'A-Z' 'a-z')
  case $_ver in
    *sukisu*|*ksu_suki*) printf '%s' "u:r:ksu:s0"; return 0 ;;
    *next*|*kernelsu*|*ksud*) printf '%s' "u:r:su:s0"; return 0 ;;
  esac
  return 1
}

detect_su_ctx() {
  if _ovr=$(read_override); then
    printf '%s' "$_ovr"
    return 0
  fi
  if _cur=$(read_proc_ctx); then
    printf '%s' "$_cur"
    return 0
  fi
  if _idz=$(read_id_ctx); then
    printf '%s' "$_idz"
    return 0
  fi
  if _ksu=$(read_ksud_ctx); then
    printf '%s' "$_ksu"
    return 0
  fi
  printf '%s' "u:r:su:s0"
}

case ${1:-params} in
  detect)
    detect_su_ctx
    printf '\n'
    ;;
  params)
    _ctx=$(detect_su_ctx)
    printf 'su_ctx=%s avc_su_ctx=%s or_su_ctx=%s status_su_ctx=%s\n' \
      "$_ctx" "$_ctx" "$_ctx" "$_ctx"
    ;;
  show)
    _ctx=$(detect_su_ctx)
    _src="default"
    if read_override >/dev/null 2>&1; then _src="override"
    elif read_proc_ctx >/dev/null 2>&1; then _src="proc_self"
    elif read_id_ctx >/dev/null 2>&1; then _src="id"
    elif read_ksud_ctx >/dev/null 2>&1; then _src="ksud"
    fi
    printf 'su_ctx=%s\nsu_ctx_source=%s\n' "$_ctx" "$_src"
    ;;
  *)
    echo "usage: su_ctx.sh detect|params|show" >&2
    exit 64
    ;;
esac
