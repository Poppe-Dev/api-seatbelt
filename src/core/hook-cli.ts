import { execFileSync } from 'node:child_process';
import {
  isBinaryBuffer,
  MAX_FILE_BYTES,
  normalizePath,
  scanContent,
  shouldSkipPath,
} from './scanner';
import { Finding, GitFileStatus } from './types';

const STAGED_GIT_STATUS: GitFileStatus = {
  isGitRepo: true,
  isIgnored: false,
  isStaged: true,
  inHead: false,
  inRemote: false,
  hadPriorEnvHistory: false,
  isLatestCommitHead: false,
};

function getStagedFiles(): string[] {
  const out = execFileSync(
    'git',
    ['diff', '--cached', '--name-only', '--diff-filter=ACM', '-z'],
    { encoding: 'utf8', maxBuffer: 10 * 1024 * 1024, windowsHide: true }
  );
  return out
    .split('\0')
    .map((p) => normalizePath(p))
    .filter((p) => p.length > 0);
}

function readStagedBlob(relPath: string): Buffer | null {
  try {
    const sizeOut = execFileSync('git', ['cat-file', '-s', `:${relPath}`], {
      encoding: 'utf8',
      windowsHide: true,
    });
    const size = Number.parseInt(sizeOut.trim(), 10);
    if (!Number.isFinite(size) || size > MAX_FILE_BYTES) {
      return null;
    }
    return execFileSync('git', ['show', `:${relPath}`], {
      maxBuffer: MAX_FILE_BYTES + 1024 * 256,
      windowsHide: true,
    });
  } catch {
    // Submodules, deleted entries, or unreadable objects are safely skipped
    return null;
  }
}

function main(): void {
  let stagedFiles: string[];
  try {
    stagedFiles = getStagedFiles();
  } catch {
    // Not inside a Git repo or Git unavailable — never break unrelated commits
    process.exit(0);
  }

  const blocking: Array<{ filePath: string; finding: Finding }> = [];
  const warnings: Array<{ filePath: string; finding: Finding }> = [];

  for (const relPath of stagedFiles) {
    if (shouldSkipPath(relPath)) continue;

    const buf = readStagedBlob(relPath);
    if (!buf || isBinaryBuffer(buf)) continue;

    const content = buf.toString('utf8');
    const findings = scanContent({
      filePath: relPath,
      content,
      gitStatus: STAGED_GIT_STATUS,
    });

    for (const finding of findings) {
      if (finding.risk === 'high' || finding.risk === 'critical' || finding.risk === 'emergency') {
        blocking.push({ filePath: relPath, finding });
      } else if (finding.risk === 'medium') {
        warnings.push({ filePath: relPath, finding });
      }
    }
  }

  if (warnings.length > 0) {
    console.error('\n[API Seatbelt] Heads-up (non-blocking frontend key check):');
    for (const { filePath, finding } of warnings) {
      console.error(`  - ${filePath}:${finding.line} (${finding.provider} ${finding.maskedValue})`);
    }
  }

  if (blocking.length === 0) {
    process.exit(0);
  }

  console.error('\n============================================================');
  console.error(' API SEATBELT BLOCKED THIS COMMIT — SECRET DETECTED');
  console.error('============================================================\n');

  for (const { filePath, finding } of blocking) {
    const level = finding.risk.toUpperCase();
    console.error(`  [${level}] ${filePath}:${finding.line}`);
    console.error(`    ${finding.message}\n`);
  }

  console.error('How to fix:');
  console.error('  1. Move secrets into a Git-ignored .env file (without NEXT_PUBLIC_/VITE_ prefixes).');
  console.error('  2. Unstage accidental files with: git reset HEAD "<file>"');
  console.error('  3. False positive? Bypass once with: git commit --no-verify\n');
  process.exit(1);
}

main();