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
}

export class SeatbeltQuickFixProvider implements vscode.CodeActionProvider {
  constructor(private readonly getMeta: (uriKey: string) => EnvFileMeta | undefined) {}

  public provideCodeActions(
    document: vscode.TextDocument,
    _range: vscode.Range,
    context: vscode.CodeActionContext
  ): vscode.CodeAction[] {
    const seatbeltDiags = context.diagnostics.filter((d) => d.source === 'API Seatbelt');
    if (seatbeltDiags.length === 0) return [];

    const folder = vscode.workspace.getWorkspaceFolder(document.uri);
    if (!folder) return [];

    const relPath = normalizePath(path.relative(folder.uri.fsPath, document.uri.fsPath));
    if (!isEnvSecretFile(relPath)) return [];

    const meta = this.getMeta(document.uri.toString());
    if (meta?.isTracked || (meta?.isIgnored && !meta.isStaged)) return [];

    const exactName = path.posix.basename(relPath);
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
      arguments: [folder.uri.fsPath, relPath, [exactName], Boolean(meta?.isStaged)],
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
      arguments: [folder.uri.fsPath, relPath, ['.env*', '!.env.example'], Boolean(meta?.isStaged)],
    };
    actions.push(wildcardFix);

    return actions;
  }
}

export async function applyGitignoreQuickFix(
  workspaceRoot: string,
  relPath: string,
  rulesToAdd: string[],
  wasStaged: boolean
): Promise<void> {
  const gitignorePath = path.join(workspaceRoot, '.gitignore');

  let existing = '';
  try {
    existing = await fs.readFile(gitignorePath, 'utf8');
  } catch {
    existing = '';
  }

  const eol = existing.includes('\r\n') ? '\r\n' : '\n';
  const existingLines = new Set(existing.split(/\r?\n/).map((line) => line.trim()));
  const missingRules = rulesToAdd.filter((rule) => !existingLines.has(rule));

  if (missingRules.length > 0) {
    // Always verify trailing newline so we never corrupt the last existing ignore rule
    const needsLeadingNewline = existing.length > 0 && !existing.endsWith('\n');
    const prefix = needsLeadingNewline ? eol : '';
    const updated = `${existing}${prefix}${missingRules.join(eol)}${eol}`;
    await fs.writeFile(gitignorePath, updated, 'utf8');
  }

  if (wasStaged) {
    const unstageCmd = `git reset -- "${relPath}"`;
    const choice = await vscode.window.showWarningMessage(
      `API Seatbelt updated .gitignore, but "${relPath}" is still staged for commit. Run: ${unstageCmd}`,
      'Copy Command'
    );
    if (choice === 'Copy Command') {
      await vscode.env.clipboard.writeText(unstageCmd);
      vscode.window.showInformationMessage('Copied unstage command to clipboard.');
    }
  } else {
    vscode.window.showInformationMessage(
      `API Seatbelt added ${rulesToAdd.join(' & ')} to .gitignore.`
    );
  }
}