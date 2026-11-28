import { execFile } from 'node:child_process';
import * as path from 'node:path';
import { promisify } from 'node:util';
import * as vscode from 'vscode';
import {
  classifyMatch,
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

  const blob = await runGit(repoRoot, ['show', objectSpec]);
  return blob.ok ? blob.stdout : null;
}

const NOT_A_GIT_REPO: GitFileStatus = {
  isGitRepo: false,
  isIgnored: false,
  isStaged: false,
  inHead: false,
  inRemote: false,
  hadPriorEnvHistory: false,
  isLatestCommitHead: false,
};

/**
 * Evaluates Git status in memory for matched findings, re-classifies their risk,
 * and strips rawValue so plaintext secrets never leave this module.
 */
export async function enrichFindingsWithGit(
  fileFsPath: string,
  workspaceRelPath: string,
  internalFindings: InternalFinding[]
): Promise<{ findings: Finding[]; isStaged: boolean; isIgnored: boolean; isGitRepo: boolean }> {
  if (internalFindings.length === 0) {
    return { findings: [], isStaged: false, isIgnored: false, isGitRepo: false };
  }

  const fileDir = path.dirname(fileFsPath);
  const topLevel = await runGit(fileDir, ['rev-parse', '--show-toplevel']);
  if (!topLevel.ok || !topLevel.stdout.trim()) {
    const safe = internalFindings.map((f) => {
      const { risk, message } = classifyMatch(f, workspaceRelPath, NOT_A_GIT_REPO);
      return stripRawValue({ ...f, risk, message });
    });
    return { findings: safe, isStaged: false, isIgnored: false, isGitRepo: false };
  }

  const repoRoot = topLevel.stdout.trim();
  const gitRelPath = normalizePath(path.relative(repoRoot, fileFsPath));

  // 1. Check ignore & staged status (fast, path-only)
  const [ignoreRes, stagedRes] = await Promise.all([
    runGit(repoRoot, ['check-ignore', '-q', '--', gitRelPath]),
    runGit(repoRoot, ['diff', '--cached', '--name-only', '--', gitRelPath]),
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

  // If the file exists in HEAD, peek at HEAD~1 once to tell whether the latest commit introduced the secret
  const parentContent =
    headContent !== null ? await readGitBlob(repoRoot, `HEAD~1:${gitRelPath}`) : null;

  // 3. Catch the "git rm --cached .env" trap on ignored .env* files missing from HEAD
  let hadPriorEnvHistory = false;
  let priorEnvWasPushed = false;
  if (isEnvSecretFile(gitRelPath) && isIgnored && headContent === null) {
    const histRes = await runGit(repoRoot, ['log', '-n', '1', '--format=%H', '--', gitRelPath]);
    const lastHash = histRes.ok ? histRes.stdout.trim() : '';
    if (lastHash) {
      hadPriorEnvHistory = true;
      const remoteBranches = await runGit(repoRoot, ['branch', '-r', '--contains', lastHash]);
      if (remoteBranches.ok && remoteBranches.stdout.trim().length > 0) {
        priorEnvWasPushed = true;
      }
    }
  }

  // 4. Classify each finding individually and immediately strip rawValue
  const safeFindings: Finding[] = internalFindings.map((f) => {
    const inHead =
      f.category !== 'browser-sdk' && headContent !== null && headContent.includes(f.rawValue);
    const inRemote =
      f.category !== 'browser-sdk' &&
      ((remoteContent !== null && remoteContent.includes(f.rawValue)) || priorEnvWasPushed);
    const isLatestCommitHead =
      inHead && (parentContent === null || !parentContent.includes(f.rawValue));

    const gitStatus: GitFileStatus = {
      isGitRepo: true,
      isIgnored,
      isStaged,
      inHead,
      inRemote,
      hadPriorEnvHistory,
      isLatestCommitHead,
    };

    const { risk, message } = classifyMatch(f, workspaceRelPath, gitStatus);
    return stripRawValue({ ...f, risk, message });
  });

  return { findings: safeFindings, isStaged, isIgnored, isGitRepo: true };
}

/**
 * Listens for Git commits, pushes, staging, and .gitignore edits so cached findings
 * update their risk levels immediately without needing another file save.
 */
export function subscribeToGitState(onChange: () => void): vscode.Disposable {
  const disposables: vscode.Disposable[] = [];
  let timer: NodeJS.Timeout | undefined;

  const triggerDebounced = (): void => {
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => {
      timer = undefined;
      onChange();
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
      const api = exportsObj?.getAPI?.(1);
      if (!api) return;

      const watchRepo = (repo: { state?: { onDidChange?: (cb: () => void) => vscode.Disposable } }) => {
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
        disposables.push(api.onDidOpenRepository(watchRepo));
      }
    } catch {
      // Built-in Git extension unavailable or disabled; .gitignore watcher still works
    }
  };

  void attachVsCodeGit();

  return {
    dispose: () => {
      if (timer) clearTimeout(timer);
      for (const d of disposables) {
        d.dispose();
      }
    },
  };
}