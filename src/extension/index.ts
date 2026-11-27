import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import * as vscode from 'vscode';
import {
  isBinaryBuffer,
  MAX_FILE_BYTES,
  normalizePath,
  scanContent,
  shouldSkipPath,
} from '../core/scanner';
import { Finding } from '../core/types';
import { GroupedNotifier } from './notifier';
import { SeatbeltStatusBar } from './statusBar';

const DEBOUNCE_MS = 400;
const SKIP_GLOB = '**/{node_modules,.git,.next,.nuxt,dist,build,venv,.venv,__pycache__}/**';

const HYGIENE_GLOBS = [
  '**/.env',
  '**/.env.*',
  '**/.mcp.json',
  '**/.cursor/mcp.json',
  '**/.claude/settings.local.json',
  '**/.claude/settings.json',
  '**/.vscode/launch.json',
  '**/.vscode/settings.json',
  '**/vercel.json',
  '**/docker-compose.yml',
  '**/docker-compose.yaml',
  '**/.github/workflows/*.yml',
  '**/.github/workflows/*.yaml',
  '**/.cursorrules',
  '**/CLAUDE.md',
  '**/README.md',
  '**/*.pem',
  '**/*.bak',
  '**/*.old',
];

function toDiagnostic(finding: Finding): vscode.Diagnostic {
  const line = Math.max(0, finding.line - 1);
  const startCol = Math.max(0, finding.column - 1);
  const range = new vscode.Range(line, startCol, line, startCol + Math.max(1, finding.length));
  const severity =
    finding.risk === 'medium'
      ? vscode.DiagnosticSeverity.Warning
      : vscode.DiagnosticSeverity.Error;

  const diag = new vscode.Diagnostic(range, finding.message, severity);
  diag.source = 'API Seatbelt';
  diag.code = finding.ruleId;
  return diag;
}

export function activate(context: vscode.ExtensionContext): void {
  const diagnostics = vscode.languages.createDiagnosticCollection('api-seatbelt');
  const statusBar = new SeatbeltStatusBar();
  const notifier = new GroupedNotifier();

  const findingsCache = new Map<string, Finding[]>();
  const debounceTimers = new Map<string, NodeJS.Timeout>();

  const clearUri = (uri: vscode.Uri): void => {
    const uriKey = uri.toString();
    const timer = debounceTimers.get(uriKey);
    if (timer) {
      clearTimeout(timer);
      debounceTimers.delete(uriKey);
    }
    findingsCache.delete(uriKey);
    diagnostics.delete(uri);
    notifier.clearFile(uriKey);
    statusBar.update(findingsCache);
  };

  const scanUri = async (uri: vscode.Uri): Promise<void> => {
    if (uri.scheme !== 'file') return;

    const folder = vscode.workspace.getWorkspaceFolder(uri);
    if (!folder) return;

    const relPath = normalizePath(path.relative(folder.uri.fsPath, uri.fsPath));
    if (!relPath || relPath.startsWith('..') || shouldSkipPath(relPath)) {
      clearUri(uri);
      return;
    }

    let buf: Buffer;
    try {
      const stat = await fs.stat(uri.fsPath);
      if (!stat.isFile() || stat.size > MAX_FILE_BYTES) {
        clearUri(uri);
        return;
      }
      buf = await fs.readFile(uri.fsPath);
    } catch {
      // File may have been deleted or locked mid-write
      clearUri(uri);
      return;
    }

    if (isBinaryBuffer(buf)) {
      clearUri(uri);
      return;
    }

    const content = buf.toString('utf8');
    const allFindings = scanContent({ filePath: relPath, content });
    const actionable = allFindings.filter((f) => f.risk !== 'safe');
    const uriKey = uri.toString();

    if (actionable.length === 0) {
      findingsCache.delete(uriKey);
      diagnostics.delete(uri);
    } else {
      findingsCache.set(uriKey, actionable);
      diagnostics.set(uri, actionable.map(toDiagnostic));
    }

    statusBar.update(findingsCache);
    notifier.report(uri, relPath, actionable);
  };

  const scheduleScan = (uri: vscode.Uri): void => {
    if (uri.scheme !== 'file') return;
    const uriKey = uri.toString();
    const existing = debounceTimers.get(uriKey);
    if (existing) {
      clearTimeout(existing);
    }
    const timer = setTimeout(() => {
      debounceTimers.delete(uriKey);
      void scanUri(uri);
    }, DEBOUNCE_MS);
    debounceTimers.set(uriKey, timer);
  };

  const runHygieneCheck = async (): Promise<void> => {
    const seen = new Set<string>();
    const results = await Promise.all(
      HYGIENE_GLOBS.map((glob) => vscode.workspace.findFiles(glob, SKIP_GLOB, 200))
    );
    for (const uris of results) {
      for (const uri of uris) {
        const key = uri.toString();
        if (!seen.has(key)) {
          seen.add(key);
          void scanUri(uri);
        }
      }
    }
    // Also scan any currently open tabs
    for (const doc of vscode.workspace.textDocuments) {
      if (doc.uri.scheme === 'file' && !seen.has(doc.uri.toString())) {
        seen.add(doc.uri.toString());
        void scanUri(doc.uri);
      }
    }
  };

  // 1. Save listener
  const onSave = vscode.workspace.onDidSaveTextDocument((doc) => {
    scheduleScan(doc.uri);
  });

  // 2. Background disk watcher (catches silent AI agent edits in closed files)
  const watcher = vscode.workspace.createFileSystemWatcher('**/*');
  watcher.onDidCreate((uri) => scheduleScan(uri));
  watcher.onDidChange((uri) => scheduleScan(uri));
  watcher.onDidDelete((uri) => clearUri(uri));

  // 3. Delete & rename cleanup
  const onDelete = vscode.workspace.onDidDeleteFiles((e) => {
    for (const uri of e.files) {
      clearUri(uri);
    }
  });
  const onRename = vscode.workspace.onDidRenameFiles((e) => {
    for (const { oldUri, newUri } of e.files) {
      clearUri(oldUri);
      scheduleScan(newUri);
    }
  });

  // 4. Commands
  const scanCmd = vscode.commands.registerCommand('apiSeatbelt.scanWorkspace', async () => {
    await runHygieneCheck();
    vscode.window.showInformationMessage('API Seatbelt: Workspace hygiene check complete.');
  });

  const hookCmd = vscode.commands.registerCommand('apiSeatbelt.installHook', () => {
    vscode.window.showInformationMessage(
      'API Seatbelt: Pre-commit hook installer is coming in Stage 4!'
    );
  });

  context.subscriptions.push(
    diagnostics,
    statusBar,
    notifier,
    onSave,
    watcher,
    onDelete,
    onRename,
    scanCmd,
    hookCmd,
    {
      dispose: () => {
        for (const timer of debounceTimers.values()) {
          clearTimeout(timer);
        }
        debounceTimers.clear();
      },
    }
  );

  // Run fast startup hygiene check
  void runHygieneCheck();
}

export function deactivate(): void {
  // All resources are cleaned up via context.subscriptions
}