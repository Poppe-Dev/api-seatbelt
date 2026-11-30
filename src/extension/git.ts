import { execFile } from 'node:child_process';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { promisify } from 'node:util';
import * as vscode from 'vscode';
import {
  classifyMatch,
  decodeTextBuffer,
  isEnvSecretFile,
  MAX_FILE_BYTES,
  normalizePath,
  stripRawValue,
} from '../core/scanner';
import { Finding, GitFileStatus, InternalFinding } from '../core/types';

const execFileAsync = promisify(execFile);

interface GitExecResult {
  ok: boolean;
  stdout: string;
}

function normalizeLineEndings(text: string): string {
  return text.replace(/\r\n/g, '\n');
}

/** Runs Git safely via execFile (never passes secrets on argv, never opens a shell window on Windows). */
async function runGit(cwd: string, args: string[]): Promise<GitExecResult> {
  try {
    const { stdout } = await execFileAsync('git', args, {
      cwd,
      maxBuffer: MAX_FILE_BYTES + 1024 * 256,
      windowsHide: true,
    });
    return { ok: true, stdout };
  } catch {
    return { ok: false, stdout: '' };
  }
}

async function readGitBlob(repoRoot: string, objectSpec: string): Promise<string | null> {
  const sizeCheck = await runGit(repoRoot, ['cat-file', '-s', objectSpec]);
  if (!sizeCheck.ok) return null;

  const size = Number.parseInt(sizeCheck.stdout.trim(), 10);
  if (!Number.isFinite(size) || size > MAX_FILE_BYTES) {
    return null;
  }

  try {
    const { stdout } = await execFileAsync('git', ['show', objectSpec], {
      cwd: repoRoot,
      encoding: 'buffer',
      maxBuffer: MAX_FILE_BYTES + 1024 * 256,
      windowsHide: true,
    });
    const decoded = decodeTextBuffer(stdout);
    return decoded !== null ? normalizeLineEndings(decoded) : null;
  } catch {
    return null;
  }
}

function stripDiffPrefixes(diffOutput: string): string {
  const lines = normalizeLineEndings(diffOutput).split('\n');
  const out: string[] = [];
  for (const line of lines) {
    if (line.startsWith('+++ ') || line.startsWith('--- ')) continue;
    if (line.startsWith('+') || line.startsWith('-')) {
      out.push(line.slice(1));
    }
  }
  return out.join('\n');
}

function globToRegExp(pattern: string): RegExp {
  const regexStr = pattern.replace(
    /\*\*\/|\*\*|\*|\?|[.+^${}()|[\]\\]/g,
    (token) => {
      if (token === '**/') return '(?:.*/)?';
      if (token === '**') return '.*';
      if (token === '*') return '[^/]*';
      if (token === '?') return '[^/]';
      return `\\${token}`;
    }
  );
  return new RegExp(`^${regexStr}$`, process.platform === 'win32' ? 'i' : '');
}

/** Fallback .gitignore matcher for folders that haven't run `git init` yet. */
async function isEnvIgnoredByLocalGitignore(
  workspaceRoot: string,
  workspaceRelPath: string
): Promise<boolean> {
  if (!isEnvSecretFile(workspaceRelPath)) return false;

  let content: string;
  try {
    content = await fs.readFile(path.join(workspaceRoot, '.gitignore'), 'utf8');
  } catch {
    return false;
  }

  const normRel = normalizePath(workspaceRelPath);
  const parts = normRel.split('/');
  const baseName = parts[parts.length - 1] ?? '';
  const ancestorNames = parts.slice(0, -1);
  const ancestorPrefixes: string[] = [];
  for (let i = 0; i < ancestorNames.length; i++) {
    ancestorPrefixes.push(ancestorNames.slice(0, i + 1).join('/'));
  }

  let ignored = false;

  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;

    const negated = line.startsWith('!');
    let pattern = (negated ? line.slice(1) : line).trim();
    if (!pattern) continue;

    const dirOnly = pattern.endsWith('/');
    if (dirOnly) {
      pattern = pattern.slice(0, -1);
      if (!pattern) continue;
    }

    const anchored = pattern.startsWith('/') || pattern.includes('/');
    const cleanPattern = pattern.startsWith('/') ? pattern.slice(1) : pattern;
    const regex = globToRegExp(cleanPattern);

    let matched = false;
    if (dirOnly) {
      matched = anchored
        ? ancestorPrefixes.some((prefix) => regex.test(prefix))
        : ancestorNames.some((dir) => regex.test(dir));
    } else if (anchored) {
      matched = regex.test(normRel) || ancestorPrefixes.some((prefix) => regex.test(prefix));
    } else {
      matched = regex.test(baseName) || ancestorNames.some((dir) => regex.test(dir));
    }

    if (matched) {
      ignored = !negated;
    }
  }

  return ignored;
}

/**
 * Evaluates Git status in memory for matched findings, re-classifies their risk,
 * and strips rawValue so plaintext secrets never leave this module.
 */
export async function enrichFindingsWithGit(
  fileFsPath: string,
  workspaceRelPath: string,
  internalFindings: InternalFinding[],
  workspaceRoot?: string
): Promise<{
  findings: Finding[];
  isStaged: boolean;
  isIgnored: boolean;
  isGitRepo: boolean;
  isTracked: boolean;
  repoRoot?: string;
  gitRelPath?: string;
}> {
  if (internalFindings.length === 0) {
    return { findings: [], isStaged: false, isIgnored: false, isGitRepo: false, isTracked: false };
  }

  const fileDir = path.dirname(fileFsPath);
  const topLevel = await runGit(fileDir, ['rev-parse', '--show-toplevel']);
  if (!topLevel.ok || !topLevel.stdout.trim()) {
    const localIgnored = await isEnvIgnoredByLocalGitignore(
      workspaceRoot ?? fileDir,
      workspaceRelPath
    );
    const nonGitStatus: GitFileStatus = {
      isGitRepo: false,
      isIgnored: localIgnored,
      isStaged: false,
      isTracked: false,
      inHead: false,
      inRemote: false,
      hadPriorEnvHistory: false,
      isLatestCommitHead: false,
    };
    const safe = internalFindings.map((f) => {
      const { risk, message } = classifyMatch(f, workspaceRelPath, nonGitStatus);
      return stripRawValue({ ...f, risk, message });
    });
    return {
      findings: safe,
      isStaged: false,
      isIgnored: localIgnored,
      isGitRepo: false,
      isTracked: false,
    };
  }

  // Resolve symlinks (macOS /tmp, Windows junctions, symlinked drives) so path.relative never produces ".."
  const rawRepoRoot = topLevel.stdout.trim();
  const [repoRoot, realFilePath] = await Promise.all([
    fs.realpath(rawRepoRoot).catch(() => rawRepoRoot),
    fs.realpath(fileFsPath).catch(() => fileFsPath),
  ]);
  const gitRelPath = normalizePath(path.relative(repoRoot, realFilePath));

  // 1. Check ignore (--no-index so staged files still reflect .gitignore), staged, & tracked status
  const [ignoreRes, stagedRes, trackedRes] = await Promise.all([
    runGit(repoRoot, ['check-ignore', '-q', '--no-index', '--', gitRelPath]),
    runGit(repoRoot, [
      '--literal-pathspecs',
      'diff',
      '--cached',
      '--name-only',
      '--diff-filter=ACMR',
      '--',
      gitRelPath,
    ]),
    runGit(repoRoot, ['--literal-pathspecs', 'ls-files', '--error-unmatch', '--', gitRelPath]),
  ]);

  const isIgnored = ignoreRes.ok;
  const isStaged = stagedRes.ok && stagedRes.stdout.trim().length > 0;

  // 2. Read HEAD and upstream (@{u}) blobs in memory (only if we have real secrets to check)
  const needsBlobCheck = internalFindings.some((f) => f.category !== 'browser-sdk');
  const [headContent, remoteContent] = needsBlobCheck
  ? await Promise.all([
      readGitBlob(repoRoot, `HEAD:${gitRelPath}`),
      readGitBlob(repoRoot, `@{u}:${gitRelPath}`),
    ])
  : [null, null];

const isTracked = trackedRes.ok && headContent !== null;
  let headIsOnRemote = false;
  let extraRemoteContent: string | null = null;
  if (needsBlobCheck) {
    if (headContent !== null) {
      const remoteBranches = await runGit(repoRoot, ['branch', '-r', '--contains', 'HEAD']);
      headIsOnRemote = remoteBranches.ok && remoteBranches.stdout.trim().length > 0;
    }
    if (!headIsOnRemote) {
      const anyMissingFromUpstream =
        remoteContent === null ||
        internalFindings.some(
          (f) =>
            f.category !== 'browser-sdk' &&
            !remoteContent.includes(normalizeLineEndings(f.rawValue))
        );
      if (anyMissingFromUpstream) {
        const remoteHist = await runGit(repoRoot, [
          '--literal-pathspecs',
          'log',
          '-n',
          '1',
          '--remotes',
          '--diff-filter=ACMR',
          '--format=%H',
          '--',
          gitRelPath,
        ]);
        const remoteHash = remoteHist.ok ? remoteHist.stdout.trim() : '';
        if (remoteHash) {
          extraRemoteContent = await readGitBlob(repoRoot, `${remoteHash}:${gitRelPath}`);
        }
      }
    }
  }

  // Only recommend --amend when HEAD is a non-merge commit that modified this file
  // AND the secret does not appear anywhere in prior commits of this file (following renames).
  let canInspectAmendSafety = false;
  let priorHistoryText = '';
  if (headContent !== null) {
    const [headParentsRes, lastTouchRes] = await Promise.all([
      runGit(repoRoot, ['rev-list', '--parents', '-n', '1', 'HEAD']),
      runGit(repoRoot, [
        '--literal-pathspecs',
        'log',
        '-n',
        '1',
        '--format=%H',
        'HEAD',
        '--',
        gitRelPath,
      ]),
    ]);
    const headParts = headParentsRes.ok ? headParentsRes.stdout.trim().split(/\s+/) : [];
    const headHash = headParts[0] ?? '';
    const isMergeCommit = headParts.length > 2;
    const touchedInHead =
      Boolean(headHash) && lastTouchRes.ok && lastTouchRes.stdout.trim() === headHash;

    if (!isMergeCommit && touchedInHead) {
      const priorDiffRes = await runGit(repoRoot, [
        '--literal-pathspecs',
        'log',
        '--follow',
        '--skip=1',
        '-p',
        '-U0',
        '--format=',
        'HEAD',
        '--',
        gitRelPath,
      ]);
      if (priorDiffRes.ok) {
        canInspectAmendSafety = true;
        priorHistoryText = stripDiffPrefixes(priorDiffRes.stdout);
      }
    }
  }

  // 3. Catch the "git rm --cached .env" trap on .env* files missing from HEAD
  let priorEnvContent: string | null = null;
  let priorEnvWasPushed = false;
  if (isEnvSecretFile(gitRelPath) && headContent === null) {
    const histRes = await runGit(repoRoot, [
      '--literal-pathspecs',
      'log',
      '-n',
      '1',
      '--diff-filter=ACMR',
      '--format=%H',
      '--',
      gitRelPath,
    ]);
    const lastHash = histRes.ok ? histRes.stdout.trim() : '';
    if (lastHash) {
      priorEnvContent = await readGitBlob(repoRoot, `${lastHash}:${gitRelPath}`);
      if (priorEnvContent !== null) {
        const remoteBranches = await runGit(repoRoot, ['branch', '-r', '--contains', lastHash]);
        if (remoteBranches.ok && remoteBranches.stdout.trim().length > 0) {
          priorEnvWasPushed = true;
        }
      }
    }
  }

  // 4. Classify each finding individually and immediately strip rawValue
  const safeFindings: Finding[] = internalFindings.map((f) => {
    const needle = normalizeLineEndings(f.rawValue);
    const inHead =
      f.category !== 'browser-sdk' && headContent !== null && headContent.includes(needle);
    const inPriorEnv =
      f.category !== 'browser-sdk' &&
      priorEnvContent !== null &&
      priorEnvContent.includes(needle);
    const inRemote =
      f.category !== 'browser-sdk' &&
      ((remoteContent !== null && remoteContent.includes(needle)) ||
        (extraRemoteContent !== null && extraRemoteContent.includes(needle)) ||
        (headIsOnRemote && inHead) ||
        (inPriorEnv && priorEnvWasPushed));
    const isLatestCommitHead =
      inHead && canInspectAmendSafety && !priorHistoryText.includes(needle);

    const gitStatus: GitFileStatus = {
      isGitRepo: true,
      isIgnored,
      isStaged,
      isTracked,
      inHead,
      inRemote,
      hadPriorEnvHistory: inPriorEnv,
      isLatestCommitHead: isLatestCommitHead,
    };

    const { risk, message } = classifyMatch(f, gitRelPath, gitStatus);
    return stripRawValue({ ...f, risk, message });
  });

  return {
    findings: safeFindings,
    isStaged,
    isIgnored,
    isGitRepo: true,
    isTracked,
    repoRoot,
    gitRelPath,
  };
}

/**
 * Listens for Git commits, pushes, staging, and .gitignore edits so cached findings
 * update their risk levels immediately without needing another file save.
 */
export function subscribeToGitState(onChange: () => void): vscode.Disposable {
  const disposables: vscode.Disposable[] = [];
  let timer: NodeJS.Timeout | undefined;
  let disposed = false;

  const triggerDebounced = (): void => {
    if (disposed) return;
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => {
      timer = undefined;
      if (!disposed) onChange();
    }, 300);
  };

  // Watch .gitignore changes across the workspace
  const ignoreWatcher = vscode.workspace.createFileSystemWatcher('**/.gitignore');
  disposables.push(
    ignoreWatcher,
    ignoreWatcher.onDidCreate(triggerDebounced),
    ignoreWatcher.onDidChange(triggerDebounced),
    ignoreWatcher.onDidDelete(triggerDebounced)
  );

  // Hook into VS Code's built-in Git extension API when available
  const attachVsCodeGit = async (): Promise<void> => {
    const gitExt = vscode.extensions.getExtension('vscode.git');
    if (!gitExt) return;
    try {
      const exportsObj = gitExt.isActive ? gitExt.exports : await gitExt.activate();
      if (disposed) return;
      const api = exportsObj?.getAPI?.(1);
      if (!api) return;

      const watchRepo = (repo: {
        state?: { onDidChange?: (cb: () => void) => vscode.Disposable };
      }) => {
        if (disposed) return;
        if (repo?.state?.onDidChange) {
          disposables.push(repo.state.onDidChange(triggerDebounced));
        }
      };

      if (Array.isArray(api.repositories)) {
        for (const repo of api.repositories) {
          watchRepo(repo);
        }
      }
      if (typeof api.onDidOpenRepository === 'function') {
        disposables.push(
          api.onDidOpenRepository(
            (repo: { state?: { onDidChange?: (cb: () => void) => vscode.Disposable } }) => {
              watchRepo(repo);
              triggerDebounced();
            }
          )
        );
      }
    } catch {
      // Built-in Git extension unavailable or disabled; .gitignore watcher still works
    }
  };

  void attachVsCodeGit();

  return {
    dispose: () => {
      disposed = true;
      if (timer) clearTimeout(timer);
      for (const d of disposables) {
        d.dispose();
      }
    },
  };
}