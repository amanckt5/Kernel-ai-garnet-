#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host unit tests for Garnet su_ctx.sh, rules.sh, hybrid_mount conflict checks, and packaging."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_toggle import find_sh, put  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
OVERLAY = ROOT / ".susfs-fork" / "module"


class GarnetScripts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sh = find_sh()
        if not cls.sh:
            raise unittest.SkipTest("no POSIX sh on this host")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.modules = self.base / "modules"
        self.mod = self.modules / "susfs_guard_lkm"
        (self.mod / "bin").mkdir(parents=True)
        for name in (
            "su_ctx.sh", "rules.sh", "clients.sh", "boot-completed.sh",
            "hide_mounts.sh", "selinux_ctx.sh", "status.sh", "check.sh", "scope.sh",
        ):
            data = (OVERLAY / name).read_bytes().replace(b"\r\n", b"\n")
            (self.mod / name).write_bytes(data)

        self.proc = self.base / "proc"
        (self.proc / "sys/kernel").mkdir(parents=True)
        put(self.proc / "sys/kernel/osrelease", "5.10.269-android12-9-g123456\n")
        put(self.proc / "susfs_path", "")
        put(self.proc / "susfs_avc_spoof", "0\n")
        put(self.proc / "modules", "kernelsu 1 0 - Live 0x0\n")
        put(self.proc / "kallsyms", "0 T printk\n")

        self.sc_log = self.base / "sc.log"
        self.sc = self.mod / "bin/susfs_sc"
        put(self.sc, f'#!/bin/sh\necho "$1 ${{2}}" >>"{self.sc_log.as_posix()}"\nexit 0\n')
        os.chmod(self.sc, 0o755)

        self.conf = self.base / "state/profile.conf"
        self.paths = self.base / "state/sus_paths.txt"
        self.proc_ctx = self.base / "attr_current"
        self.ksud = self.base / "ksud"
        self.sysmod = self.base / "sysmod"
        self.sysmod.mkdir()
        self.dmesg = self.base / "dmesg"
        put(self.dmesg, "#!/bin/sh\nexit 0\n")
        os.chmod(self.dmesg, 0o755)
        self.enforce = self.base / "getenforce"
        put(self.enforce, "#!/bin/sh\necho Enforcing\n")
        os.chmod(self.enforce, 0o755)

    def env(self):
        return {
            "PATH": "/usr/bin:/bin",
            "SUSFS_PROC": self.proc.as_posix(),
            "SUSFS_SYS_MODULE": self.sysmod.as_posix(),
            "SUSFS_MODULES_DIR": self.modules.as_posix(),
            "SUSFS_RULE_CONF": self.conf.as_posix(),
            "SUSFS_SUS_PATHS": self.paths.as_posix(),
            "SUSFS_SC": self.sc.as_posix(),
            "SUSFS_PROC_SELF_CTX": self.proc_ctx.as_posix(),
            "SUSFS_KSUD": self.ksud.as_posix(),
            "SUSFS_DMESG": self.dmesg.as_posix(),
            "SUSFS_GETENFORCE": self.enforce.as_posix(),
            "HIDE_LIST": (self.base / "state/hide_mounts.txt").as_posix(),
            "CTX_LIST": (self.base / "state/selinux_ctx.txt").as_posix(),
            "HIDE_NODE": (self.proc / "susfs_hide_mounts").as_posix(),
            "CTX_NODE": (self.proc / "susfs_selinux_ctx").as_posix(),
        }

    def run_mod(self, script, *args):
        return subprocess.run(
            [self.sh, (self.mod / script).as_posix(), *args],
            capture_output=True, text=True, env=self.env(), timeout=30,
        )

    def test_su_ctx_detection_and_override(self):
        r = self.run_mod("su_ctx.sh", "params")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            r.stdout.strip(),
            "su_ctx=u:r:su:s0 avc_su_ctx=u:r:su:s0 or_su_ctx=u:r:su:s0 status_su_ctx=u:r:su:s0",
        )
        put(self.proc_ctx, "u:r:ksu:s0\x00")
        r = self.run_mod("su_ctx.sh", "detect")
        self.assertEqual(r.stdout.strip(), "u:r:ksu:s0")

        self.run_mod("rules.sh", "set", "su_ctx_override", "u:r:su:s0")
        r = self.run_mod("su_ctx.sh", "detect")
        self.assertEqual(r.stdout.strip(), "u:r:su:s0")

    def test_rules_default_off_and_explicit_apply(self):
        r = self.run_mod("rules.sh", "seed")
        self.assertEqual(r.returncode, 0, r.stderr)
        st = dict(l.split("=", 1) for l in self.run_mod("rules.sh", "status").stdout.splitlines() if "=" in l)
        self.assertEqual(st["concealment_enabled"], "0")

        ap = self.run_mod("rules.sh", "apply")
        self.assertEqual(ap.returncode, 0, ap.stderr)
        self.assertIn("concealment=disabled skipped=all", ap.stdout)
        self.assertFalse(self.sc_log.exists())

        self.assertEqual(self.run_mod("rules.sh", "preset-garnet").returncode, 0)
        # Preset alone must NOT turn on master switch
        ap2 = self.run_mod("rules.sh", "apply")
        self.assertIn("concealment=disabled skipped=all", ap2.stdout)

        self.run_mod("rules.sh", "set", "spoof_uname", "1")
        self.run_mod("rules.sh", "set", "spoof_uname_release", "5.10.269-garnet")
        self.run_mod("rules.sh", "set", "spoof_bootconfig", "1")
        self.run_mod("rules.sh", "set", "spoof_bootconfig_value", "androidboot.verifiedbootstate=green")
        self.run_mod("rules.sh", "add-path", "/data/adb/ksu/bin")

        en = self.run_mod("rules.sh", "enable")
        self.assertEqual(en.returncode, 0, en.stderr)
        calls = [line.split(" ", 1) for line in self.sc_log.read_text().splitlines()]
        cmds = {c: payload for c, payload in calls}
        self.assertEqual(len(cmds["0x55561"]), 16)
        self.assertEqual(cmds["0x55561"], "0100000000000000")
        self.assertEqual(len(cmds["0x55590"]), 272)
        self.assertEqual(len(cmds["0x555b0"]), 16392)
        self.assertEqual(len(cmds["0x55553"]), 520)
        self.assertEqual((self.proc / "susfs_avc_spoof").read_text().strip(), "1")

    def test_hybrid_mount_yields_mount_hiding(self):
        hm = self.modules / "hybrid_mount"
        hm.mkdir()
        put(hm / "module.prop", "id=hybrid_mount\nname=Hybrid Mount\n")
        put(hm / "service.sh", "/data/adb/ksu/bin/ksu_susfs hide_sus_mnts_for_non_su_procs 1\n")

        self.run_mod("rules.sh", "preset-garnet")
        self.run_mod("rules.sh", "enable")
        calls = self.sc_log.read_text().splitlines() if self.sc_log.exists() else []
        self.assertFalse(any(l.startswith("0x55561 ") for l in calls), calls)

        ch = self.run_mod("check.sh")
        self.assertEqual(ch.returncode, 0, ch.stderr)
        self.assertIn("hybrid_mount|warn|", ch.stdout)
        self.assertIn("concealment|ok|", ch.stdout)

    def test_pack_extra_no_update_json_and_new_scripts(self):
        with tempfile.TemporaryDirectory() as d:
            dp = Path(d)
            (dp / "susfs_insmod").write_bytes(b"insmod")
            (dp / "susfs_sc").write_bytes(b"sc")
            (dp / "susfs_propwait").write_bytes(b"watch")
            (dp / "susfs_guard_lkm-android12-5.10.ko").write_bytes(b"ko")
            out = dp / "garnet.zip"
            subprocess.run(
                [sys.executable, str(ROOT / "tools/pack_module.py"), "--ko-dir", str(dp),
                 "--insmod", str(dp / "susfs_insmod"), "--tag", "v1.0.0-garnet",
                 "--kmi-override", "android12-5.10", "--out", str(out)],
                check=True, capture_output=True,
            )
            subprocess.run(
                [sys.executable, str(ROOT / ".susfs-fork/pack_extra.py"), "--zip", str(out),
                 "--sc", str(dp / "susfs_sc"), "--watch", str(dp / "susfs_propwait"),
                 "--no-update-json", "--workflow", ".github/workflows/garnet-susfs-lkm.yml",
                 "--rejects", str(dp / "rejects")],
                check=True, capture_output=True,
            )
            with zipfile.ZipFile(out) as z:
                names = set(z.namelist())
                self.assertIn("su_ctx.sh", names)
                self.assertIn("rules.sh", names)
                prop = z.read("module.prop").decode()
                self.assertNotIn("updateJson=", prop)
                prov = json.loads(z.read("provenance.json").decode())
                self.assertEqual(prov["build_workflow"], ".github/workflows/garnet-susfs-lkm.yml")


if __name__ == "__main__":
    unittest.main(verbosity=2)
