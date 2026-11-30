import { execFile } from 'node:child_process';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { promisify } from 'node:util';
import * as vscode from 'vscode';

const execFileAsync = promisify(execFile);

const MARKER_START = '# >>> API SEATBELT HOOK >>>';
const MARKER_END = '# <<< API SEATBELT HOOK <<<';

const HOOK_SNIPPET = [
  MARKER_START,
  'SEATBELT_GIT_DIR="$(git rev-parse --git-common-dir 2>/dev/null || git rev-parse --git-dir 2>/dev/null)"',
  'if [ -n "$SEATBELT_GIT_DIR" ] && [ -f "$SEATBELT_GIT_DIR/api-seatbelt-hook.cjs" ]; then',
  '  SEATBELT_NODE="$(command -v node 2>/dev/null || true)"',
  '  if [ -z "$SEATBELT_NODE" ]; then',
  '    for p in /opt/homebrew/bin/node /usr/local/bin/node "$HOME/.volta/bin/node" "$HOME/.fnm/current/bin/node" "$HOME/.nvm/current/bin/node"; do',
  '      if [ -x "$p" ]; then SEATBELT_NODE="$p"; break; fi',
  '    done',
  '  fi',
  '  if [ -z "$SEATBELT_NODE" ]; then',
  '    for p in "${NVM_DIR:-$HOME/.nvm}/versions/node"/*/bin/node "${NVM_DIR:-$HOME/.nvm}/versions/node"/v[0-9][0-9].*/bin/node; do',
  '      if [ -x "$p" ]; then SEATBELT_NODE="$p"; fi',
  '    done',
  '  fi',
  '  if [ -n "$SEATBELT_NODE" ]; then',
  '    "$SEATBELT_NODE" "$SEATBELT_GIT_DIR/api-seatbelt-hook.cjs" || exit 1',
  '  else',
  '    echo "API Seatbelt warning: Node.js not found in PATH; skipping pre-commit scan." >&2',
  '  fi',
  'fi',
  MARKER_END,
].join('\n');

const POSIX_SHELL_SHEBANG =
  /^#!\s*(?:\/usr\/bin\/env\s+(?:-S\s+)?)?(?:\/[^\s]*\/)?(?:sh|bash|dash|zsh|ash|ksh)(?:\s|$)/;

function isShellHook(content: string): boolean {
  const firstLine = content.split(/\r?\n/, 1)[0]?.trim() ?? '';
  if (!firstLine.startsWith('#!')) {
    return true;
  }
  return POSIX_SHELL_SHEBANG.test(firstLine);
}

async function runGit(cwd: string, args: string[]): Promise<string | null> {
  try {
    const { stdout } = await execFileAsync('git', args, { cwd, windowsHide: true });
    return stdout.trim();
  } catch {
    return null;
  }
}

async function ensureExecutable(filePath: string): Promise<void> {
  try {
    await fs.chmod(filePath, 0o755);
  } catch {
    // Best-effort executable bit (Windows Git reads shebang automatically)
  }
}

export async function installPreCommitHook(context: vscode.ExtensionContext): Promise<void> {
  const folders = vscode.workspace.workspaceFolders;
  if (!folders || folders.length === 0) {
    vscode.window.showWarningMessage(
      'API Seatbelt: Open a project folder before installing the pre-commit hook.'
    );
    return;
  }

  let targetFolder = folders[0];
  if (folders.length > 1) {
    const picked = await vscode.window.showQuickPick(
      folders.map((f) => ({ label: f.name, description: f.uri.fsPath, folder: f })),
      { placeHolder: 'Choose which repository should receive the API Seatbelt pre-commit hook' }
    );
    if (!picked) return;
    targetFolder = picked.folder;
  }

  const folderPath = targetFolder.uri.fsPath;
  const repoRoot = await runGit(folderPath, ['rev-parse', '--show-toplevel']);
  if (!repoRoot) {
    vscode.window.showWarningMessage(
      'API Seatbelt: This folder is not a Git repository yet. Run "git init" first.'
    );
    return;
  }

  const bundleSrc = path.join(context.extensionPath, 'dist', 'api-seatbelt-hook.cjs');
  try {
    await fs.access(bundleSrc);
  } catch {
    vscode.window.showErrorMessage(
      'API Seatbelt: Hook runner bundle (dist/api-seatbelt-hook.cjs) is missing. Run "npm run build" first.'
    );
    return;
  }

  // Use --git-common-dir so linked Git worktrees share the exact same runner location as hooks
  const rawGitDir =
    (await runGit(repoRoot, ['rev-parse', '--git-common-dir'])) ??
    (await runGit(repoRoot, ['rev-parse', '--git-dir']));
  if (!rawGitDir) {
    vscode.window.showErrorMessage('API Seatbelt: Could not locate the .git directory.');
    return;
  }

  const gitDir = path.resolve(repoRoot, rawGitDir);
  const hookRunnerDest = path.join(gitDir, 'api-seatbelt-hook.cjs');

  // 1. Respect custom core.hooksPath (Husky, global hooks, etc.) — never silently write to .git/hooks
  const customHooksPath = await runGit(repoRoot, ['config', '--get', 'core.hooksPath']);
  if (customHooksPath) {
    const choice = await vscode.window.showWarningMessage(
      `API Seatbelt detected a custom Git hooks path ("${customHooksPath}").`,
      {
        modal: true,
        detail:
          'Writing to .git/hooks/pre-commit would be ignored by Git while core.hooksPath is active. Copy the hook snippet and paste it near the top of your custom pre-commit script (above any exit/exec lines).',
      },
      'Copy Snippet'
    );
    if (choice !== 'Copy Snippet') {
      return;
    }
    await fs.copyFile(bundleSrc, hookRunnerDest);
    await vscode.env.clipboard.writeText(HOOK_SNIPPET);
    vscode.window.showInformationMessage(
      `API Seatbelt installed the offline runner in .git/ and copied the snippet to your clipboard. Paste it into "${customHooksPath}/pre-commit".`
    );
    return;
  }

  const rawHooksDir = await runGit(repoRoot, ['rev-parse', '--git-path', 'hooks']);
  if (!rawHooksDir) {
    vscode.window.showErrorMessage('API Seatbelt: Could not locate the Git hooks directory.');
    return;
  }

  const hooksDir = path.resolve(repoRoot, rawHooksDir);
  const preCommitPath = path.join(hooksDir, 'pre-commit');

  let existing: string | null = null;
  try {
    existing = await fs.readFile(preCommitPath, 'utf8');
  } catch {
    existing = null;
  }

  if (existing === null || existing.trim().length === 0) {
    await fs.copyFile(bundleSrc, hookRunnerDest);
    await fs.mkdir(hooksDir, { recursive: true });
    // Strict LF (\n) line endings so Git Bash on Windows executes cleanly
    await fs.writeFile(preCommitPath, `#!/bin/sh\n${HOOK_SNIPPET}\n`, 'utf8');
  } else if (existing.includes(MARKER_START)) {
    await fs.copyFile(bundleSrc, hookRunnerDest);
    const blockRegex = new RegExp(`${MARKER_START}[\\s\\S]*?${MARKER_END}`);
    if (blockRegex.test(existing)) {
      const refreshed = existing.replace(blockRegex, () => HOOK_SNIPPET);
      if (refreshed !== existing) {
        await fs.writeFile(preCommitPath, refreshed, 'utf8');
      }
      await ensureExecutable(preCommitPath);
      vscode.window.showInformationMessage(
        'API Seatbelt: Pre-commit hook updated to the latest version.'
      );
      return;
    }

    await ensureExecutable(preCommitPath);
    const choice = await vscode.window.showWarningMessage(
      'API Seatbelt updated the offline runner, but could not auto-update .git/hooks/pre-commit because the closing hook marker was edited or removed.',
      'Copy Snippet'
    );
    if (choice === 'Copy Snippet') {
      await vscode.env.clipboard.writeText(HOOK_SNIPPET);
      vscode.window.showInformationMessage(
        'Copied the latest hook snippet to your clipboard. Replace the API Seatbelt block in .git/hooks/pre-commit.'
      );
    }
    return;
  } else {
    const shellCompatible = isShellHook(existing);
    if (!shellCompatible) {
      const choice = await vscode.window.showWarningMessage(
        'API Seatbelt found an existing non-shell pre-commit hook.',
        {
          modal: true,
          detail:
            'Your existing .git/hooks/pre-commit uses a non-shell interpreter (such as Python or Node), so appending shell syntax would break commits. Copy the snippet to invoke API Seatbelt from a shell wrapper or your hook manager.',
        },
        'Copy Snippet'
      );
      if (choice === 'Copy Snippet') {
        await fs.copyFile(bundleSrc, hookRunnerDest);
        await vscode.env.clipboard.writeText(HOOK_SNIPPET);
        vscode.window.showInformationMessage(
          'API Seatbelt installed the offline runner in .git/ and copied the snippet to your clipboard.'
        );
      }
      return;
    }

    const hasEarlyExit = /^\s*(?:exit|exec)\b/m.test(existing);
    const detail = hasEarlyExit
      ? 'Your existing pre-commit hook contains an "exit" or "exec" statement — appending at the bottom may never run. "Copy Snippet" lets you paste API Seatbelt above it safely.'
      : 'Choose "Copy Snippet" to place it manually near the top of .git/hooks/pre-commit, or "Append Hook" to add it to the end without overwriting your script.';

    const choice = await vscode.window.showWarningMessage(
      'API Seatbelt found an existing pre-commit hook.',
      { modal: true, detail },
      'Copy Snippet',
      'Append Hook'
    );

    if (choice === 'Copy Snippet') {
      await fs.copyFile(bundleSrc, hookRunnerDest);
      await vscode.env.clipboard.writeText(HOOK_SNIPPET);
      vscode.window.showInformationMessage(
        'API Seatbelt installed the offline runner in .git/ and copied the snippet. Paste it near the top of .git/hooks/pre-commit.'
      );
      return;
    }

    if (choice !== 'Append Hook') {
      // Cancelled — leave .git/ completely untouched
      return;
    }

    await fs.copyFile(bundleSrc, hookRunnerDest);
    const needsNewline = existing.length > 0 && !existing.endsWith('\n');
    const updated = `${existing}${needsNewline ? '\n' : ''}\n${HOOK_SNIPPET}\n`;
    await fs.writeFile(preCommitPath, updated, 'utf8');
  }

  await ensureExecutable(preCommitPath);

  vscode.window.showInformationMessage(
    'API Seatbelt: Pre-commit Git hook installed! Staged secrets will now be blocked before commit.'
  );
}