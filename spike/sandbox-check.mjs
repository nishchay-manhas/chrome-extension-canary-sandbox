import { chromium } from 'playwright';
import { execSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'sbchk-'));
const ctx = await chromium.launchPersistentContext(profile, {
  executablePath: process.env.EXT_SANDBOX_CHROME,
  headless: true,
  chromiumSandbox: true,
  args: [`--disable-extensions-except=${path.resolve('spike/ext')}`, `--load-extension=${path.resolve('spike/ext')}`],
});
await (await ctx.newPage()).goto('about:blank');
const out = execSync(
  `powershell -NoProfile -Command "Get-CimInstance Win32_Process -Filter \\"Name='chrome.exe'\\" | Where-Object { $_.CommandLine -like '*${profile.replace(/\\/g, '\\\\').split('\\').pop()}*' -or $_.CommandLine -like '*--type=*' } | ForEach-Object { $_.CommandLine }"`,
  { encoding: 'utf8', maxBuffer: 20e6 },
);
const lines = out.split(/\r?\n/).filter(Boolean).filter((l) => l.includes('pwchrome'));
const browser = lines.filter((l) => !l.includes('--type='));
const children = lines.filter((l) => l.includes('--type='));
console.log('browser proc has --no-sandbox:', browser.some((l) => l.includes('--no-sandbox')));
console.log('child procs:', children.length, '| any child with --no-sandbox:', children.some((l) => l.includes('--no-sandbox')));
console.log('child types:', [...new Set(children.map((l) => /--type=([\w-]+)/.exec(l)?.[1]))].join(','));
await ctx.close();
fs.rmSync(profile, { recursive: true, force: true });
