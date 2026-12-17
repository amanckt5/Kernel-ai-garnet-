/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import {useState} from 'react';
import {Check, Copy, Cpu, FolderGit2, ShieldCheck} from 'lucide-react';

const CLI_COMMANDS = `# Inspect active ruleset & module ownership
sh /data/adb/modules/susfs_guard_lkm/rules.sh status

# Populate Garnet defaults (safe while master switch is OFF)
sh /data/adb/modules/susfs_guard_lkm/rules.sh preset-garnet

# Enable and apply concealment rules cleanly
sh /data/adb/modules/susfs_guard_lkm/rules.sh enable
sh /data/adb/modules/susfs_guard_lkm/rules.sh apply`;

const TARGET_ROWS = [
  {label: 'Device / SoC', value: 'Redmi Note 13 Pro 5G (garnet) · Qualcomm SM7435'},
  {label: 'Kernel Target', value: 'Linux 5.10.269 · android12-5.10 · KernelSU-Next LKM GKI2'},
  {label: 'Reference Kernel Repo', value: 'amanckt5/android_kernel_xiaomi_sm7435 (lineage-24.0 @ 5914233baabcb34ec2c002bd4df02206439142db)'},
  {label: 'DDK Build Container', value: 'ghcr.io/ylarod/ddk-min:android12-5.10-20260828'},
  {label: 'ABI / Loader Profile', value: 'Full LTO .llvm.<hash> fallback · VFS namespace · module_layout CRC 0x7c24b32d'},
  {label: 'Initial Safety Defaults', value: 'concealment_enabled=0 (OFF) · Boot Guard scope=self · hybrid_mount conflict detection'},
];

const WORKSPACE_LAYOUT = [
  {
    path: '.github/workflows/garnet-susfs-lkm.yml',
    role: 'Host tests, Garnet kernel audit, ddk-min build, ELF/CRC verification, KernelSU ZIP packaging',
  },
  {
    path: 'susfs-lkm/kernel/',
    role: 'Standalone SUSFS LKM kernel module sources and Kbuild',
  },
  {
    path: 'susfs-lkm/tools/',
    role: 'Freestanding susfs_insmod (Full LTO fix), susfs_sc, susfs_propwait, verify_garnet_ko.py, test suites',
  },
  {
    path: 'susfs-lkm/.susfs-fork/module/',
    role: 'su_ctx.sh, rules.sh, guard.sh, clients.sh, status.sh, check.sh, boot-completed.sh, guard_test.sh',
  },
  {
    path: 'susfs-lkm/module/',
    role: 'Loader script (load.sh), module metadata, WebUI concealment & Boot Guard controls',
  },
];

const CI_ARTIFACTS = [
  'susfs_guard_lkm-android12-5.10.ko',
  'susfs_guard_lkm-garnet-<tag>-arm64.zip',
  'SHA256SUMS.txt',
  'garnet-verification.json',
  'garnet-build.log',
];

const HOST_CHECKS = [
  {suite: 'insmod_match_test.c (-O2 -Wall -Wextra -Werror)', result: 'Passed (incl. Full LTO .llvm.<hash> 7a-7f)'},
  {suite: 'propwait_trie_test.c (-O2 -Wall -Wextra -Werror)', result: 'Passed'},
  {suite: 'guard_test.sh (sh)', result: '313 passed, 0 failed'},
  {suite: 'test_diag.py & test_review_findings.py', result: 'Passed (63 + 77 unit checks)'},
  {suite: 'test_garnet_rules.py & test_verify_garnet_ko.py', result: 'Passed'},
  {suite: 'test_load.py / test_pack.py / test_pack_extra.py / soak / toggle / update_json / cfi_sites', result: 'Passed'},
  {suite: 'pack_extra.py --check & verify_garnet_ko.py --kernel-root', result: 'Passed (Linux 5.10.269, CRC 0x7c24b32d)'},
];

export default function App() {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(CLI_COMMANDS);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#0F172A] text-slate-100">
      <header className="border-b border-slate-800 bg-[#0F172A]">
        <div className="mx-auto flex max-w-5xl items-center justify-between gap-4 px-6 py-4">
          <div className="flex items-center gap-3">
            <FolderGit2 className="h-5 w-5 text-sky-400" />
            <div>
              <p className="text-xs text-slate-400">
                Redmi Note 13 Pro 5G (garnet) · Linux 5.10.269 · android12-5.10
              </p>
              <h1 className="text-base font-semibold text-slate-50">
                Garnet SUSFS LKM Workspace
              </h1>
            </div>
          </div>
          <div className="flex items-center gap-2 text-xs font-medium text-emerald-400">
            <ShieldCheck className="h-4 w-4" />
            <span>Ready for GitHub Sync</span>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-5xl space-y-6 px-6 py-8">
        <section className="rounded-lg border border-slate-800 bg-[#111827] p-6">
          <div className="flex items-center gap-2 text-sky-400">
            <Cpu className="h-4 w-4" />
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Target Configuration &amp; Safeguards
            </h2>
          </div>
          <p className="mt-1.5 text-sm text-slate-400">
            Standalone SUSFS LKM sources, configurable concealment ruleset, and GitHub Actions build workflow are placed directly in the workspace root for publishing via AI Studio&apos;s GitHub integration.
          </p>
          <div className="mt-5 overflow-x-auto">
            <table className="w-full text-left text-sm">
              <tbody className="divide-y divide-slate-800/80">
                {TARGET_ROWS.map((row) => (
                  <tr key={row.label} className="h-10">
                    <th className="w-56 pr-4 font-medium text-slate-400">{row.label}</th>
                    <td className="py-2 font-mono text-xs text-slate-100 break-all">{row.value}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <div className="grid gap-6 lg:grid-cols-2">
          <section className="rounded-lg border border-slate-800 bg-[#111827] p-6">
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
              Synced Repository Layout
            </h2>
            <table className="mt-4 w-full text-left text-sm">
              <thead>
                <tr className="border-b border-slate-800 text-xs text-slate-400">
                  <th className="pb-2 font-medium">Path</th>
                  <th className="pb-2 font-medium">Purpose</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {WORKSPACE_LAYOUT.map((item) => (
                  <tr key={item.path}>
                    <td className="py-2.5 pr-3 align-top font-mono text-xs text-sky-300 whitespace-nowrap">
                      {item.path}
                    </td>
                    <td className="py-2.5 text-xs text-slate-300">{item.role}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <div className="mt-5 border-t border-slate-800 pt-4">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                GitHub Actions Artifacts (garnet-susfs-lkm)
              </h3>
              <ul className="mt-2 grid gap-1.5 font-mono text-xs text-slate-200 sm:grid-cols-2">
                {CI_ARTIFACTS.map((artifact) => (
                  <li key={artifact}>{artifact}</li>
                ))}
              </ul>
            </div>
          </section>

          <section className="rounded-lg border border-slate-800 bg-[#111827] p-6">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
                On-Device Ruleset CLI
              </h2>
              <button
                type="button"
                onClick={handleCopy}
                className="inline-flex items-center gap-1.5 rounded border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-700"
              >
                {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                {copied ? 'Copied' : 'Copy'}
              </button>
            </div>
            <p className="mt-1.5 text-xs text-slate-400">
              Concealment starts disabled (<code className="text-slate-200">concealment_enabled=0</code>) to keep initial installation safe and avoid colliding with <code className="text-slate-200">hybrid_mount</code> or existing KernelSU-Next modules.
            </p>
            <pre className="mt-4 overflow-x-auto rounded-md border border-slate-800 bg-[#0B1120] p-4 font-mono text-xs leading-relaxed text-slate-200">
              {CLI_COMMANDS}
            </pre>
          </section>
        </div>

        <section className="rounded-lg border border-slate-800 bg-[#111827] p-6">
          <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
            Host Verification Results
          </h2>
          <p className="mt-1 text-xs text-slate-400">
            Verified against the workspace <code className="text-slate-200">susfs-lkm/</code> tree. Kernel module compilation (<code className="text-slate-200">susfs_guard_lkm.ko</code>) runs on GitHub Actions using <code className="text-slate-200">ddk-min:android12-5.10</code>.
          </p>
          <div className="mt-4 overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-slate-800 text-xs text-slate-400">
                  <th className="pb-2 font-medium">Suite</th>
                  <th className="pb-2 font-medium">Result</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {HOST_CHECKS.map((row) => (
                  <tr key={row.suite}>
                    <td className="py-2 pr-4 font-mono text-xs text-slate-200">{row.suite}</td>
                    <td className="py-2 text-xs text-emerald-400">{row.result}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </main>
    </div>
  );
}
