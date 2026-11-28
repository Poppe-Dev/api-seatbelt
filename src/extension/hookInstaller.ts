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
  'SEATBELT_GIT_DIR="$(git rev-parse --git-dir 2>/dev/null)"',
  'if [ -n "$SEATBELT_GIT_DIR" ] && [ -f "$SEATBELT_GIT_DIR/api-seatbelt-hook.cjs" ]; then',
  '  if command -v node >/dev/null 2>&1; then',
  '    node "$SEATBELT_GIT_DIR/api-seatbelt-hook.cjs" || exit 1',
  '  else',
  '    echo "API Seatbelt warning: Node.js not found in PATH; skipping pre-commit scan." >&2',
  '  fi',
  'fi',
  MARKER_END,
].join('\n');

async function runGit(cwd: string, args: string[]): Promise<string | null> {
  try {
    const { stdout } = await execFileAsync('git', args, { cwd, windowsHide: true });
    return stdout.trim();
  } catch {
    return null;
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

  const rawGitDir = await runGit(repoRoot, ['rev-parse', '--git-dir']);
  const rawHooksDir = await runGit(repoRoot, ['rev-parse', '--git-path', 'hooks']);
  if (!rawGitDir || !rawHooksDir) {
    vscode.window.showErrorMessage('API Seatbelt: Could not locate the Git hooks directory.');
    return;
  }

  const gitDir = path.resolve(repoRoot, rawGitDir);
  const hooksDir = path.resolve(repoRoot, rawHooksDir);
  const hookRunnerDest = path.join(gitDir, 'api-seatbelt-hook.cjs');
  const preCommitPath = path.join(hooksDir, 'pre-commit');

  // Copy the zero-dependency offline CLI inside .git/ so it stays untracked and never breaks on extension updates
  await fs.copyFile(bundleSrc, hookRunnerDest);
  await fs.mkdir(hooksDir, { recursive: true });

  let existing: string | null = null;
  try {
    existing = await fs.readFile(preCommitPath, 'utf8');
  } catch {
    existing = null;
  }

  if (existing === null) {
    // Always write strict LF (\n) line endings so Git Bash on Windows runs cleanly
    await fs.writeFile(preCommitPath, `#!/bin/sh\n${HOOK_SNIPPET}\n`, 'utf8');
  } else if (existing.includes(MARKER_START)) {
    vscode.window.showInformationMessage(
      'API Seatbelt: Pre-commit hook is already installed — updated runner to the latest version.'
    );
    return;
  } else {
    const choice = await vscode.window.showWarningMessage(
      'API Seatbelt found an existing pre-commit hook. Append API Seatbelt without overwriting your existing hook?',
      { modal: true },
      'Append Hook'
    );
    if (choice !== 'Append Hook') {
      return;
    }
    const needsNewline = existing.length > 0 && !existing.endsWith('\n');
    const updated = `${existing}${needsNewline ? '\n' : ''}\n${HOOK_SNIPPET}\n`;
    await fs.writeFile(preCommitPath, updated, 'utf8');
  }

  try {
    await fs.chmod(preCommitPath, 0o755);
  } catch {
    // Best-effort executable bit (Windows Git reads shebang automatically)
  }

  vscode.window.showInformationMessage(
    'API Seatbelt: Pre-commit Git hook installed! Staged secrets will now be blocked before commit.'
  );
}