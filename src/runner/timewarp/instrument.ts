import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const SHIM_SOURCE = fs.readFileSync(new URL('./shim.js', import.meta.url), 'utf8');

export interface Instrumented {
  dir: string;
  /** what was (and was not) instrumented, for the report */
  notes: string[];
  cleanup: () => void;
}

const SHIM_FILE = '__tw_shim.js';

/**
 * Copy the extension to a temp dir and load the Time-Warp shim BEFORE its own code:
 *  - every static content script (isolated and MAIN world) gets the shim as its first file
 *  - the service worker is replaced by a wrapper that loads the shim, then the original worker
 * The original extension folder is never modified. Not covered (reported in `notes`): scripts injected dynamically
 * with chrome.scripting, extension pages (popup/options) beyond the page-level init script, MV2 background pages.
 */
export function instrumentExtension(srcDir: string): Instrumented {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'extsb-tw-'));
  const notes: string[] = [];
  const cleanup = () => fs.rmSync(dir, { recursive: true, force: true });
  try {
    fs.cpSync(srcDir, dir, { recursive: true });
    fs.writeFileSync(path.join(dir, SHIM_FILE), SHIM_SOURCE);

    const mfPath = path.join(dir, 'manifest.json');
    const m = JSON.parse(fs.readFileSync(mfPath, 'utf8').replace(/^﻿/, ''));

    // Every content-script entry gets its OWN copy of the shim under its own file name. When several entries listed the
    // same file, Chrome was observed to run it only once (an extension's isolated-world copy never executed in
    // SponsorBlock), which silently disabled Time-Warp and the coverage marker for that extension.
    let cs = 0;
    let csSkipped = 0;
    for (const entry of m.content_scripts ?? []) {
      // MAIN world entries cannot use the shim: `chrome.runtime` is unavailable there and
      // prepending the shim file causes Chrome to silently drop the entire entry. Skip them.
      if (entry.world === 'MAIN') { csSkipped++; continue; }
      const own = `__tw_shim_${cs}.js`;
      fs.writeFileSync(path.join(dir, own), SHIM_SOURCE);
      entry.js = [own, ...(entry.js ?? [])];
      cs++;
    }
    notes.push(`content scripts instrumented: ${cs}${csSkipped ? `, skipped ${csSkipped} MAIN-world entries` : ''}`);

    const sw: string | undefined = m.background?.service_worker;
    if (sw) {
      const rel = sw.replace(/^\//, '');
      const origRel = path.posix.join(path.posix.dirname(rel), `__orig_${path.posix.basename(rel)}`);
      fs.renameSync(path.join(dir, rel), path.join(dir, origRel));
      const wrapper =
        m.background.type === 'module'
          ? `import '/${SHIM_FILE}';\nimport '/${origRel}';\n`
          : `importScripts('/${SHIM_FILE}', '/${origRel}');\n`;
      fs.writeFileSync(path.join(dir, rel), wrapper);
      notes.push(`service worker instrumented (${m.background.type === 'module' ? 'module' : 'classic'})`);
    } else if (m.background?.scripts) {
      m.background.scripts = [SHIM_FILE, ...m.background.scripts];
      notes.push('MV2 background scripts instrumented');
    } else {
      notes.push('no background context to instrument');
    }
    notes.push('not instrumented: scripts injected at runtime via chrome.scripting, MV2 background pages');

    fs.writeFileSync(mfPath, JSON.stringify(m, null, 2));
    return { dir, notes, cleanup };
  } catch (e) {
    cleanup();
    throw e;
  }
}
