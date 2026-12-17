#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Configurable Garnet SUSFS concealment ruleset.
# Master switch is OFF by default (concealment_enabled=0) until explicitly enabled.
MODDIR=${0%/*}
RULE_CONF=${SUSFS_RULE_CONF:-/data/adb/susfs_guard_lkm/profile.conf}
PATHS_LIST=${SUSFS_SUS_PATHS:-/data/adb/susfs_guard_lkm/sus_paths.txt}
RULE_PROC=${SUSFS_PROC:-/proc}
RULE_SC=${SUSFS_SC:-$MODDIR/bin/susfs_sc}
CR=$(printf '\r')
TAB=$(printf '\t')

if [ -r "$MODDIR/clients.sh" ]; then
  # shellcheck source=/dev/null
  . "$MODDIR/clients.sh"
else
  cl_hybrid_mount_active() { echo 0; }
  cl_hybrid_mount_uses_susfs() { echo 0; }
  cl_feature_owner() { :; }
fi

# Default values
d_concealment_enabled=0
d_su_ctx_override=auto
d_hide_sus_mnts=0
d_avc_log_spoofing=0
d_spoof_uname=0
d_spoof_uname_release=
d_spoof_uname_version=
d_spoof_bootconfig=0
d_spoof_bootconfig_value=
d_sus_path_loop_enabled=0

seed() {
  umask 077
  mkdir -p "${RULE_CONF%/*}" "${PATHS_LIST%/*}" || return 1
  if [ ! -f "$RULE_CONF" ]; then
    printf '%s\n' \
      '# Garnet SUSFS concealment profile (master switch default OFF).' \
      'concealment_enabled=0' \
      'su_ctx_override=auto' \
      'hide_sus_mnts=0' \
      'avc_log_spoofing=0' \
      'spoof_uname=0' \
      'spoof_uname_release=' \
      'spoof_uname_version=' \
      'spoof_bootconfig=0' \
      'spoof_bootconfig_value=' \
      'sus_path_loop_enabled=0' \
      >"$RULE_CONF" || return 1
  fi
  if [ ! -f "$PATHS_LIST" ]; then
    printf '%s\n' \
      '# Additional hidden paths for CMD_SUSFS_ADD_SUS_PATH_LOOP (one absolute path per line).' \
      >"$PATHS_LIST" || return 1
  fi
}

load_conf() {
  concealment_enabled=$d_concealment_enabled
  su_ctx_override=$d_su_ctx_override
  hide_sus_mnts=$d_hide_sus_mnts
  avc_log_spoofing=$d_avc_log_spoofing
  spoof_uname=$d_spoof_uname
  spoof_uname_release=$d_spoof_uname_release
  spoof_uname_version=$d_spoof_uname_version
  spoof_bootconfig=$d_spoof_bootconfig
  spoof_bootconfig_value=$d_spoof_bootconfig_value
  sus_path_loop_enabled=$d_sus_path_loop_enabled
  [ -r "$RULE_CONF" ] || return 0
  while IFS='=' read -r _k _v || [ -n "$_k" ]; do
    _v=${_v%"$CR"}
    case $_k in
      ''|\#*) continue ;;
      concealment_enabled) [ "$_v" = 1 ] && concealment_enabled=1 || concealment_enabled=0 ;;
      su_ctx_override) su_ctx_override=$_v ;;
      hide_sus_mnts) [ "$_v" = 1 ] && hide_sus_mnts=1 || hide_sus_mnts=0 ;;
      avc_log_spoofing) [ "$_v" = 1 ] && avc_log_spoofing=1 || avc_log_spoofing=0 ;;
      spoof_uname) [ "$_v" = 1 ] && spoof_uname=1 || spoof_uname=0 ;;
      spoof_uname_release) spoof_uname_release=$_v ;;
      spoof_uname_version) spoof_uname_version=$_v ;;
      spoof_bootconfig) [ "$_v" = 1 ] && spoof_bootconfig=1 || spoof_bootconfig=0 ;;
      spoof_bootconfig_value) spoof_bootconfig_value=$_v ;;
      sus_path_loop_enabled) [ "$_v" = 1 ] && sus_path_loop_enabled=1 || sus_path_loop_enabled=0 ;;
    esac
  done <"$RULE_CONF"
}

write_conf() {
  umask 077
  mkdir -p "${RULE_CONF%/*}" || return 1
  _tmp="$RULE_CONF.tmp"
  printf '%s\n' \
    '# Garnet SUSFS concealment profile (master switch default OFF).' \
    "concealment_enabled=$concealment_enabled" \
    "su_ctx_override=$su_ctx_override" \
    "hide_sus_mnts=$hide_sus_mnts" \
    "avc_log_spoofing=$avc_log_spoofing" \
    "spoof_uname=$spoof_uname" \
    "spoof_uname_release=$spoof_uname_release" \
    "spoof_uname_version=$spoof_uname_version" \
    "spoof_bootconfig=$spoof_bootconfig" \
    "spoof_bootconfig_value=$spoof_bootconfig_value" \
    "sus_path_loop_enabled=$sus_path_loop_enabled" \
    >"$_tmp" && mv "$_tmp" "$RULE_CONF"
}

is_bool() {
  case $1 in 0|1) return 0 ;; esac
  return 1
}

valid_key_val() {
  case $1 in
    concealment_enabled|hide_sus_mnts|avc_log_spoofing|spoof_uname|spoof_bootconfig|sus_path_loop_enabled)
      is_bool "$2"
      ;;
    su_ctx_override)
      case $2 in
        auto) return 0 ;;
        ''|*[!A-Za-z0-9_.:-]*) return 1 ;;
        *:*:*) [ ${#2} -le 127 ] ;;
        *) return 1 ;;
      esac
      ;;
    spoof_uname_release|spoof_uname_version)
      case $2 in
        *\#*|*\;*|*\$*|*\`*|*\|*|*\&*|*\>*|*\<*|*"$CR"*) return 1 ;;
      esac
      [ ${#2} -le 64 ]
      ;;
    spoof_bootconfig_value)
      case $2 in
        *\;*|*\$*|*\`*|*\|*|*\&*|*\>*|*\<*|*"$CR"*) return 1 ;;
      esac
      [ ${#2} -le 4096 ]
      ;;
    *)
      return 1
      ;;
  esac
}

valid_path() {
  case $1 in
    /*) ;;
    *) return 1 ;;
  esac
  case $1 in
    *" "*|*"$TAB"*|*/../*|*/..) return 1 ;;
  esac
  [ ${#1} -le 255 ]
}

# Build a string of N hex '00' pairs in O(log N) concatenations.
zero_hex() {
  _n=$1
  _res=
  _chunk=00
  while [ "$_n" -gt 0 ]; do
    if [ $((_n % 2)) -eq 1 ]; then
      _res=$_res$_chunk
    fi
    _n=$((_n / 2))
    [ "$_n" -gt 0 ] && _chunk=$_chunk$_chunk
  done
  printf '%s' "$_res"
}

# Convert printable ASCII string to exact-width NUL-padded hex string.
str_hex() {
  _s=$1
  _width=$2
  _out=
  _cnt=0
  while [ -n "$_s" ] && [ "$_cnt" -lt "$_width" ]; do
    _rest=${_s#?}
    _c=${_s%"$_rest"}
    _hex=$(printf '%02x' "'$_c")
    _out=$_out$_hex
    _s=$_rest
    _cnt=$((_cnt + 1))
  done
  _pad=$((_width - _cnt))
  [ "$_pad" -gt 0 ] && _out="$_out$(zero_hex "$_pad")"
  printf '%s' "$_out"
}

sc_ready() {
  [ -x "$RULE_SC" ] || { [ -f "$RULE_SC" ] && chmod 0755 "$RULE_SC" 2>/dev/null; }
  [ -x "$RULE_SC" ]
}

run_sc() {
  sc_ready || return 127
  "$RULE_SC" "$1" "$2" >/dev/null 2>&1
}

hybrid_conflict_note() {
  _hm_active=$(cl_hybrid_mount_active)
  _hm_susfs=$(cl_hybrid_mount_uses_susfs)
  _hm_owner=$(cl_feature_owner hide_sus_mnts)
  if [ "$_hm_active" = 1 ] && { [ "$_hm_susfs" = 1 ] || [ "$_hm_owner" = "hybrid_mount" ]; }; then
    echo "hybrid_mount"
  elif [ -n "$_hm_owner" ]; then
    echo "$_hm_owner"
  else
    echo ""
  fi
}

cmd_status() {
  seed >/dev/null 2>&1 || true
  load_conf
  _hm_active=$(cl_hybrid_mount_active)
  _hm_susfs=$(cl_hybrid_mount_uses_susfs)
  _mount_owner=$(hybrid_conflict_note)
  echo "concealment_enabled=$concealment_enabled"
  echo "su_ctx_override=$su_ctx_override"
  echo "hide_sus_mnts=$hide_sus_mnts"
  echo "avc_log_spoofing=$avc_log_spoofing"
  echo "spoof_uname=$spoof_uname"
  echo "spoof_uname_release=$spoof_uname_release"
  echo "spoof_uname_version=$spoof_uname_version"
  echo "spoof_bootconfig=$spoof_bootconfig"
  echo "spoof_bootconfig_value=$spoof_bootconfig_value"
  echo "sus_path_loop_enabled=$sus_path_loop_enabled"
  echo "hybrid_mount_active=$_hm_active"
  echo "hybrid_mount_uses_susfs=$_hm_susfs"
  echo "hide_sus_mnts_owner=$_mount_owner"
}

cmd_apply() {
  seed || return 1
  load_conf
  if [ "$concealment_enabled" != 1 ]; then
    echo "concealment=disabled skipped=all"
    return 0
  fi
  if [ ! -e "$RULE_PROC/susfs_path" ] && [ ! -d "${SUSFS_SYS_MODULE:-/sys/module/susfs_guard_lkm}" ]; then
    echo "the module is not loaded" >&2
    return 2
  fi
  _applied=0
  _skipped=0
  _failed=0

  # 1. hide_sus_mnts_for_non_su_procs (yield if hybrid_mount or another module owns it)
  _owner=$(hybrid_conflict_note)
  if [ -n "$_owner" ]; then
    _skipped=$((_skipped + 1))
  else
    if [ "$hide_sus_mnts" = 1 ]; then
      if run_sc 0x55561 0100000000000000; then _applied=$((_applied + 1)); else _failed=$((_failed + 1)); fi
    else
      if run_sc 0x55561 0000000000000000; then _applied=$((_applied + 1)); else _failed=$((_failed + 1)); fi
    fi
  fi

  # 2. avc_log_spoofing (yield if another module owns it)
  _avc_owner=$(cl_feature_owner avc_log_spoofing)
  if [ -n "$_avc_owner" ]; then
    _skipped=$((_skipped + 1))
  elif [ -w "$RULE_PROC/susfs_avc_spoof" ]; then
    if echo "$avc_log_spoofing" >"$RULE_PROC/susfs_avc_spoof" 2>/dev/null; then
      _applied=$((_applied + 1))
    else
      _failed=$((_failed + 1))
    fi
  fi

  # 3. uname spoof (0x55590: release[65] + version[65] + 2B pad + 4B err = 136B)
  if [ "$spoof_uname" = 1 ] && { [ -n "$spoof_uname_release" ] || [ -n "$spoof_uname_version" ]; }; then
    _u_owner=$(cl_feature_owner spoof_uname)
    if [ -n "$_u_owner" ]; then
      _skipped=$((_skipped + 1))
    else
      _rel_hex=$(str_hex "$spoof_uname_release" 65)
      _ver_hex=$(str_hex "$spoof_uname_version" 65)
      _uname_payload="${_rel_hex}${_ver_hex}000000000000"
      if run_sc 0x55590 "$_uname_payload"; then _applied=$((_applied + 1)); else _failed=$((_failed + 1)); fi
    fi
  fi

  # 4. cmdline / bootconfig spoof (0x555b0: fake[8192] + 4B err = 8196B)
  if [ "$spoof_bootconfig" = 1 ] && [ -n "$spoof_bootconfig_value" ]; then
    _b_owner=$(cl_feature_owner spoof_bootconfig)
    if [ -n "$_b_owner" ]; then
      _skipped=$((_skipped + 1))
    else
      _bc_hex=$(str_hex "$spoof_bootconfig_value" 8192)
      if run_sc 0x555b0 "${_bc_hex}00000000"; then _applied=$((_applied + 1)); else _failed=$((_failed + 1)); fi
    fi
  fi

  # 5. sus_path_loop list (0x55553: pathname[256] + 4B err = 260B)
  if [ "$sus_path_loop_enabled" = 1 ] && [ -r "$PATHS_LIST" ]; then
    while IFS= read -r _p || [ -n "$_p" ]; do
      _p=${_p%"$CR"}
      case $_p in ''|\#*) continue ;; esac
      if ! valid_path "$_p"; then
        _skipped=$((_skipped + 1))
        continue
      fi
      _p_hex=$(str_hex "$_p" 256)
      if run_sc 0x55553 "${_p_hex}00000000"; then
        _applied=$((_applied + 1))
      else
        _failed=$((_failed + 1))
      fi
    done <"$PATHS_LIST"
  fi

  echo "concealment=enabled applied=$_applied skipped=$_skipped failed=$_failed"
  [ "$_failed" -eq 0 ]
}

case $1 in
  seed)
    seed
    ;;
  status|get)
    cmd_status
    ;;
  enable)
    seed || exit 1
    load_conf
    concealment_enabled=1
    write_conf || exit 1
    if [ -e "$RULE_PROC/susfs_path" ] || [ -d "${SUSFS_SYS_MODULE:-/sys/module/susfs_guard_lkm}" ]; then
      cmd_apply || exit $?
    else
      echo "concealment_enabled=1"
    fi
    ;;
  disable)
    seed || exit 1
    load_conf
    concealment_enabled=0
    write_conf || exit 1
    _owner=$(hybrid_conflict_note)
    if [ -z "$_owner" ] && sc_ready && [ -e "$RULE_PROC/susfs_path" ]; then
      run_sc 0x55561 0000000000000000 || true
    fi
    echo "concealment_enabled=0"
    ;;
  set)
    valid_key_val "$2" "$3" || { echo "invalid key or value: $2" >&2; exit 64; }
    seed || exit 1
    load_conf
    case $2 in
      concealment_enabled) concealment_enabled=$3 ;;
      su_ctx_override) su_ctx_override=$3 ;;
      hide_sus_mnts) hide_sus_mnts=$3 ;;
      avc_log_spoofing) avc_log_spoofing=$3 ;;
      spoof_uname) spoof_uname=$3 ;;
      spoof_uname_release) spoof_uname_release=$3 ;;
      spoof_uname_version) spoof_uname_version=$3 ;;
      spoof_bootconfig) spoof_bootconfig=$3 ;;
      spoof_bootconfig_value) spoof_bootconfig_value=$3 ;;
      sus_path_loop_enabled) sus_path_loop_enabled=$3 ;;
    esac
    write_conf || exit 1
    echo "$2=$3"
    ;;
  add-path)
    valid_path "$2" || { echo "not a usable absolute path" >&2; exit 64; }
    seed || exit 1
    if ! tr -d '\r' <"$PATHS_LIST" | grep -qxF -- "$2"; then
      [ -z "$(tail -c 1 "$PATHS_LIST")" ] || echo >>"$PATHS_LIST"
      printf '%s\n' "$2" >>"$PATHS_LIST"
    fi
    load_conf
    if [ "$concealment_enabled" = 1 ] && [ "$sus_path_loop_enabled" = 1 ] && sc_ready && [ -e "$RULE_PROC/susfs_path" ]; then
      _p_hex=$(str_hex "$2" 256)
      run_sc 0x55553 "${_p_hex}00000000" || exit 1
    fi
    echo "$2"
    ;;
  remove-path)
    valid_path "$2" || { echo "not a usable absolute path" >&2; exit 64; }
    seed || exit 1
    tr -d '\r' <"$PATHS_LIST" | grep -vxF -- "$2" >"$PATHS_LIST.tmp"
    mv "$PATHS_LIST.tmp" "$PATHS_LIST" || exit 1
    ;;
  list-paths)
    seed && { tr -d '\r' <"$PATHS_LIST" | grep -v -e '^#' -e '^$' || true; }
    ;;
  preset-garnet)
    seed || exit 1
    load_conf
    su_ctx_override="u:r:su:s0"
    avc_log_spoofing=1
    sus_path_loop_enabled=1
    _owner=$(hybrid_conflict_note)
    if [ -n "$_owner" ]; then
      hide_sus_mnts=0
    else
      hide_sus_mnts=1
    fi
    write_conf || exit 1
    echo "preset=garnet concealment_enabled=$concealment_enabled hide_sus_mnts=$hide_sus_mnts hide_sus_mnts_owner=$_owner"
    ;;
  apply)
    cmd_apply
    ;;
  *)
    echo "usage: rules.sh seed|status|enable|disable|set <key> <val>|add-path <p>|remove-path <p>|list-paths|preset-garnet|apply" >&2
    exit 64
    ;;
esac
