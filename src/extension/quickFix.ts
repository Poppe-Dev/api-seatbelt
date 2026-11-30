import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import * as vscode from 'vscode';
import { isEnvSecretFile, normalizePath } from '../core/scanner';

export const ADD_TO_GITIGNORE_CMD = 'apiSeatbelt.addToGitignore';

export interface EnvFileMeta {
  isGitRepo: boolean;
  isStaged: boolean;
  isIgnored: boolean;
  isTracked: boolean;
  repoRoot?: string;
  gitRelPath?: string;
}

export class SeatbeltQuickFixProvider implements vscode.CodeActionProvider {
  constructor(private readonly getMeta: (uriKey: string) => EnvFileMeta | undefined) {}

  public provideCodeActions(
    document: vscode.TextDocument,
    _range: vscode.Range,
    context: vscode.CodeActionContext
  ): vscode.CodeAction[] {
    const seatbeltDiags = context.diagnostics.filter(
      (d) =>
        d.source === 'API Seatbelt' &&
        d.code !== 'browser-sdk-danger' &&
        !d.message.startsWith('CRITICAL:') &&
        !d.message.startsWith('EMERGENCY:')
    );
    if (seatbeltDiags.length === 0) return [];

    const folder = vscode.workspace.getWorkspaceFolder(document.uri);
    if (!folder) return [];

    const relPath = normalizePath(path.relative(folder.uri.fsPath, document.uri.fsPath));
    if (!isEnvSecretFile(relPath)) return [];

    const meta = this.getMeta(document.uri.toString());
    if (meta?.isTracked || (meta?.isIgnored && !meta.isStaged)) return [];

    const targetRoot = meta?.repoRoot ?? folder.uri.fsPath;
    const targetRelPath = meta?.gitRelPath ?? relPath;

    // Already ignored in .gitignore, just needs to be unstaged from the Git index
    if (meta?.isIgnored && meta.isStaged) {
      const unstageFix = new vscode.CodeAction(
        `API Seatbelt: Copy unstage command (git rm --cached -- "${targetRelPath}")`,
        vscode.CodeActionKind.QuickFix
      );
      unstageFix.isPreferred = true;
      unstageFix.diagnostics = seatbeltDiags;
      unstageFix.command = {
        command: ADD_TO_GITIGNORE_CMD,
        title: `Copy git rm --cached command for ${targetRelPath}`,
        arguments: [targetRoot, targetRelPath, [], true],
      };
      return [unstageFix];
    }

    const exactName = path.posix.basename(targetRelPath);
    const actions: vscode.CodeAction[] = [];

    const exactFix = new vscode.CodeAction(
      `API Seatbelt: Add "${exactName}" to .gitignore`,
      vscode.CodeActionKind.QuickFix
    );
    exactFix.isPreferred = true;
    exactFix.diagnostics = seatbeltDiags;
    exactFix.command = {
      command: ADD_TO_GITIGNORE_CMD,
      title: `Add ${exactName} to .gitignore`,
      arguments: [targetRoot, targetRelPath, [exactName], Boolean(meta?.isStaged)],
    };
    actions.push(exactFix);

    const wildcardFix = new vscode.CodeAction(
      'API Seatbelt: Add ".env*" (keep .env.example) to .gitignore',
      vscode.CodeActionKind.QuickFix
    );
    wildcardFix.diagnostics = seatbeltDiags;
    wildcardFix.command = {
      command: ADD_TO_GITIGNORE_CMD,
      title: 'Add .env* + !.env.example to .gitignore',
      arguments: [targetRoot, targetRelPath, ['.env*', '!.env.example'], Boolean(meta?.isStaged)],
    };
    actions.push(wildcardFix);

    return actions;
  }
}

export async function applyGitignoreQuickFix(
  targetRoot: string,
  relPath: string,
  rulesToAdd: string[],
  wasStaged: boolean
): Promise<void> {
  const unstageCmd = `git rm --cached -- "${relPath}"`;

  // Unstage-only Quick Fix for a staged .env that is already covered by .gitignore
  if (rulesToAdd.length === 0) {
    if (wasStaged) {
      await vscode.env.clipboard.writeText(unstageCmd);
      vscode.window.showInformationMessage(`Copied unstage command to clipboard: ${unstageCmd}`);
    }
    return;
  }

  const gitignorePath = path.join(targetRoot, '.gitignore');

  let existing = '';
  try {
    existing = await fs.readFile(gitignorePath, 'utf8');
  } catch {
    existing = '';
  }

  const eol = existing.includes('\r\n') ? '\r\n' : '\n';
  const trimmedLines = existing.split(/\r?\n/).map((line) => line.trim());

  // Preserve last-match-wins ordering: if appending a wildcard rule like `.env*` while
  // `!.env.example` already appears earlier, re-append `!.env.example` after it.
  const rulesToAppend: string[] = [];
  for (let i = 0; i < rulesToAdd.length; i++) {
    const rule = rulesToAdd[i];
    const lastIdx = trimmedLines.lastIndexOf(rule);
    if (lastIdx === -1) {
      rulesToAppend.push(rule);
    } else if (rule.startsWith('!')) {
      const preceding = rulesToAdd.slice(0, i);
      const overriddenByEarlier = preceding.some(
        (prev) => rulesToAppend.includes(prev) || trimmedLines.lastIndexOf(prev) > lastIdx
      );
      if (overriddenByEarlier) {
        rulesToAppend.push(rule);
      }
    } else if (trimmedLines.slice(lastIdx + 1).some((line) => line.startsWith('!'))) {
      rulesToAppend.push(rule);
    }
  }

  if (rulesToAppend.length > 0) {
    // Always verify trailing newline so we never corrupt the last existing ignore rule
    const needsLeadingNewline = existing.length > 0 && !existing.endsWith('\n');
    const prefix = needsLeadingNewline ? eol : '';
    const updated = `${existing}${prefix}${rulesToAppend.join(eol)}${eol}`;
    await fs.writeFile(gitignorePath, updated, 'utf8');
  }

  if (wasStaged) {
    const statusText =
      rulesToAppend.length > 0
        ? `API Seatbelt updated .gitignore, but "${relPath}" is still staged for commit.`
        : `"${relPath}" is already listed in .gitignore, but is still staged for commit.`;
    const choice = await vscode.window.showWarningMessage(
      `${statusText} Run: ${unstageCmd}`,
      'Copy Command'
    );
    if (choice === 'Copy Command') {
      await vscode.env.clipboard.writeText(unstageCmd);
      vscode.window.showInformationMessage('Copied unstage command to clipboard.');
    }
  } else if (rulesToAppend.length > 0) {
    vscode.window.showInformationMessage(
      `API Seatbelt added ${rulesToAppend.join(' & ')} to .gitignore.`
    );
  } else {
    vscode.window.showInformationMessage(
      `API Seatbelt: .gitignore already contains ${rulesToAdd.join(' & ')}.`
    );
  }
}