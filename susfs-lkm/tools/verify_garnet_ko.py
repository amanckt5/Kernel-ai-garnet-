#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Garnet (SM7435 / android12-5.10 / Linux 5.10.269) verification gate for SUSFS LKM builds."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

EXPECTED_VFS_NS = "VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver"
EXPECTED_MODULE_LAYOUT_CRC = "0x7c24b32d"

# NOTE: CONFIG_KALLSYMS=y is implicitly selected by CONFIG_KALLSYMS_ALL=y in Kconfig
# and is not emitted as a standalone line in arch/arm64/configs/gki_defconfig.
REQUIRED_DEFCONFIG_FLAGS = (
    "CONFIG_MODULES=y",
    "CONFIG_MODVERSIONS=y",
    "CONFIG_KPROBES=y",
    "CONFIG_KALLSYMS_ALL=y",
    "CONFIG_LTO_CLANG_FULL=y",
    "CONFIG_CFI_CLANG=y",
)

FORBIDDEN_UNDEF_KALLSYMS = {
    "kallsyms_lookup_name",
    "kallsyms_lookup",
    "kallsyms_on_each_symbol",
    "kallsyms_on_each_match_symbol",
    "module_kallsyms_lookup_name",
}


def parse_makefile_version(makefile: Path):
    text = makefile.read_text(encoding="utf-8", errors="replace")
    vals = {}
    for key in ("VERSION", "PATCHLEVEL", "SUBLEVEL"):
        m = re.search(rf"^{key}\s*=\s*(\d+)", text, re.M)
        if m:
            vals[key] = int(m.group(1))
    return vals


def check_kernel_root(kernel_root: Path):
    report = {"kernel_root": str(kernel_root), "ok": True, "errors": [], "warnings": [], "facts": {}}

    makefile = kernel_root / "Makefile"
    if not makefile.is_file():
        report["ok"] = False
        report["errors"].append("missing kernel Makefile")
    else:
        ver = parse_makefile_version(makefile)
        report["facts"]["kernel_version"] = ver
        if ver.get("VERSION") != 5 or ver.get("PATCHLEVEL") != 10:
            report["ok"] = False
            report["errors"].append(f"expected Linux 5.10 kernel, found {ver}")

    defconfig = kernel_root / "arch/arm64/configs/gki_defconfig"
    if not defconfig.is_file():
        report["ok"] = False
        report["errors"].append("missing arch/arm64/configs/gki_defconfig")
    else:
        dtext = defconfig.read_text(encoding="utf-8", errors="replace")
        dlines = set(l.strip() for l in dtext.splitlines())
        missing_flags = [f for f in REQUIRED_DEFCONFIG_FLAGS if f not in dlines]
        report["facts"]["missing_defconfig_flags"] = missing_flags
        if missing_flags:
            report["ok"] = False
            report["errors"].append(f"gki_defconfig missing flags: {', '.join(missing_flags)}")

    fs_makefile = kernel_root / "fs/Makefile"
    if not fs_makefile.is_file():
        report["ok"] = False
        report["errors"].append("missing fs/Makefile")
    else:
        fstext = fs_makefile.read_text(encoding="utf-8", errors="replace")
        has_ns = EXPECTED_VFS_NS in fstext
        report["facts"]["fs_vfs_namespace_present"] = has_ns
        if not has_ns:
            report["ok"] = False
            report["errors"].append(f"fs/Makefile lacks {EXPECTED_VFS_NS}")

    abi_xml = kernel_root / "android/abi_gki_aarch64.xml"
    if abi_xml.is_file():
        xml_text = abi_xml.read_text(encoding="utf-8", errors="replace")
        m = re.search(r"<elf-symbol[^>]*\bname='module_layout'[^>]*\bcrc='(0x[0-9a-fA-F]+)'", xml_text)
        crc = m.group(1).lower() if m else None
        report["facts"]["abi_module_layout_crc"] = crc
        if crc != EXPECTED_MODULE_LAYOUT_CRC:
            report["ok"] = False
            report["errors"].append(
                f"module_layout CRC mismatch in abi_gki_aarch64.xml: {crc} != {EXPECTED_MODULE_LAYOUT_CRC}"
            )
    else:
        report["warnings"].append("android/abi_gki_aarch64.xml not present")

    return report


def parse_modinfo_strings(raw_bytes: bytes):
    entries = {}
    for item in raw_bytes.split(b"\x00"):
        if b"=" in item:
            k, v = item.split(b"=", 1)
            key = k.decode("utf-8", errors="replace")
            val = v.decode("utf-8", errors="replace")
            entries.setdefault(key, []).append(val)
    return entries


def extract_modinfo_fallback(ko_path: Path):
    r = subprocess.run(["readelf", "-p", ".modinfo", str(ko_path)], capture_output=True, text=True)
    if r.returncode != 0:
        return {}
    entries = {}
    for line in r.stdout.splitlines():
        m = re.match(r"\s*\[\s*[0-9a-fA-F]+\]\s+(.*)$", line)
        if m and "=" in m.group(1):
            k, v = m.group(1).split("=", 1)
            entries.setdefault(k.strip(), []).append(v.strip())
    return entries


def check_ko(ko_path: Path, symvers_path=None, abi_crc=EXPECTED_MODULE_LAYOUT_CRC, allow_vermagic_diff=False):
    report = {"ko_path": str(ko_path), "ok": True, "errors": [], "warnings": [], "facts": {}}
    if not ko_path.is_file():
        report["ok"] = False
        report["errors"].append("kernel module file not found")
        return report

    hdr = subprocess.run(["readelf", "-h", str(ko_path)], capture_output=True, text=True)
    if hdr.returncode != 0:
        report["ok"] = False
        report["errors"].append(f"readelf -h failed: {hdr.stderr.strip()}")
        return report
    if "ELF64" not in hdr.stdout or "AArch64" not in hdr.stdout:
        report["ok"] = False
        report["errors"].append("module is not ELF64 AArch64")

    modinfo = extract_modinfo_fallback(ko_path)
    report["facts"]["modinfo"] = modinfo

    vermagics = modinfo.get("vermagic", [])
    if not vermagics:
        report["ok"] = False
        report["errors"].append("missing .modinfo vermagic")
    else:
        vm = vermagics[0]
        if "5.10." not in vm or "aarch64" not in vm:
            msg = f"unexpected vermagic for Garnet 5.10: {vm!r}"
            if allow_vermagic_diff:
                report["warnings"].append(msg)
            else:
                report["ok"] = False
                report["errors"].append(msg)

    namespaces = modinfo.get("import_ns", [])
    report["facts"]["import_ns"] = namespaces
    if EXPECTED_VFS_NS not in namespaces:
        report["ok"] = False
        report["errors"].append(f"missing required import_ns {EXPECTED_VFS_NS}")

    nm = subprocess.run(["nm", "-u", str(ko_path)], capture_output=True, text=True)
    if nm.returncode != 0:
        report["ok"] = False
        report["errors"].append(f"nm -u failed: {nm.stderr.strip()}")
    else:
        undefs = sorted({line.split()[-1] for line in nm.stdout.splitlines() if line.strip()})
        report["facts"]["undefined_symbol_count"] = len(undefs)
        bad_ks = sorted(FORBIDDEN_UNDEF_KALLSYMS & set(undefs))
        if bad_ks:
            report["ok"] = False
            report["errors"].append(f"forbidden link-time kallsyms dependencies: {', '.join(bad_ks)}")
        if "module_layout" not in undefs:
            report["warnings"].append("module_layout not listed in undefined symbols (empty Module.symvers tree)")

    if symvers_path and Path(symvers_path).is_file():
        sv_text = Path(symvers_path).read_text(encoding="utf-8", errors="replace")
        m = re.search(r"^(0x[0-9a-fA-F]+)\s+module_layout\b", sv_text, re.M)
        if m:
            sv_crc = m.group(1).lower()
            report["facts"]["symvers_module_layout_crc"] = sv_crc
            if abi_crc and sv_crc != abi_crc.lower():
                report["ok"] = False
                report["errors"].append(f"symvers module_layout CRC {sv_crc} != {abi_crc}")
        else:
            report["warnings"].append("Module.symvers has no module_layout CRC")

    return report


def main():
    ap = argparse.ArgumentParser(description="Verify Garnet SM7435 5.10 SUSFS LKM compatibility")
    ap.add_argument("--kernel-root", type=Path, help="path to kernel source root")
    ap.add_argument("--ko", type=Path, help="path to compiled susfs_guard_lkm.ko")
    ap.add_argument("--symvers", type=Path, help="optional Module.symvers path")
    ap.add_argument("--allow-vermagic-diff", action="store_true")
    ap.add_argument("--json-out", type=Path, help="optional JSON output path")
    args = ap.parse_args()

    if not args.kernel_root and not args.ko:
        ap.error("specify at least --kernel-root or --ko")

    out = {"target": "garnet-sm7435-android12-5.10", "ok": True}
    abi_crc = EXPECTED_MODULE_LAYOUT_CRC

    if args.kernel_root:
        krep = check_kernel_root(args.kernel_root)
        out["kernel"] = krep
        if not krep["ok"]:
            out["ok"] = False
        abi_crc = krep["facts"].get("abi_module_layout_crc") or abi_crc

    if args.ko:
        mrep = check_ko(args.ko, symvers_path=args.symvers, abi_crc=abi_crc, allow_vermagic_diff=args.allow_vermagic_diff)
        out["module"] = mrep
        if not mrep["ok"]:
            out["ok"] = False

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")

    print(json.dumps(out, indent=2))
    return 0 if out["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
