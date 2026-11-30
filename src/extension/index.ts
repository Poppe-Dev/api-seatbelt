import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import * as vscode from 'vscode';
import {
  decodeTextBuffer,
  MAX_FILE_BYTES,
  normalizePath,
  scanContentInternal,
  shouldSkipPath,
} from '../core/scanner';
import { Finding } from '../core/types';
import { enrichFindingsWithGit, subscribeToGitState } from './git';
import { installPreCommitHook } from './hookInstaller';
import { GroupedNotifier } from './notifier';
import { PanicCardManager, PanicItem } from './panicCard';
import {
  ADD_TO_GITIGNORE_CMD,
  applyGitignoreQuickFix,
  EnvFileMeta,
  SeatbeltQuickFixProvider,
} from './quickFix';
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
  const panicCard = new PanicCardManager();

  /** Actionable findings (Medium+) shown in Problems & Status Bar. */
  const findingsCache = new Map<string, Finding[]>();
  /** Relative paths per URI for clean display on the Panic Card. */
  const relPathCache = new Map<string, string>();
  /** Every file that currently has ANY secret match (including Safe .env files) for Git revalidation. */
  const trackedMatchUris = new Map<string, vscode.Uri>();
  /** Git metadata per URI for the .gitignore Quick Fix provider. */
  const fileMetaCache = new Map<string, EnvFileMeta>();
  /** Maps URI string keys back to exact vscode.Uri instances for folder-prefix cleanup. */
  const knownUris = new Map<string, vscode.Uri>();
  const debounceTimers = new Map<string, NodeJS.Timeout>();
  const scanVersions = new Map<string, number>();
  let nextScanVersion = 0;
  let disposed = false;

  const collectPanicItems = (): PanicItem[] => {
    const items: PanicItem[] = [];
    for (const [uriKey, list] of findingsCache.entries()) {
      const relPath = relPathCache.get(uriKey) ?? uriKey;
      for (const finding of list) {
        if (finding.risk === 'emergency' || finding.risk === 'critical' || finding.risk === 'high') {
          items.push({ relPath, finding });
        }
      }
    }
    return items;
  };

  const openPanicCardFromCache = (): void => {
    panicCard.show(collectPanicItems());
  };

  const notifier = new GroupedNotifier(openPanicCardFromCache);

  const clearUri = (uri: vscode.Uri, recursive = false): void => {
    const uriKey = uri.toString();
    const folderPrefix = uriKey.endsWith('/') ? uriKey : `${uriKey}/`;
    const keysToClear = new Set<string>();

    const collect = (map: Map<string, unknown>): void => {
      if (!recursive) {
        if (map.has(uriKey)) {
          keysToClear.add(uriKey);
        }
        return;
      }
      for (const key of map.keys()) {
        if (key === uriKey || key.startsWith(folderPrefix)) {
          keysToClear.add(key);
        }
      }
    };

    collect(debounceTimers);
    collect(scanVersions);
    collect(findingsCache);
    collect(trackedMatchUris);
    collect(relPathCache);
    collect(fileMetaCache);
    collect(knownUris);

    if (keysToClear.size === 0) return;

    let hadFindings = false;
    for (const key of keysToClear) {
      const timer = debounceTimers.get(key);
      if (timer) {
        clearTimeout(timer);
        debounceTimers.delete(key);
      }
      scanVersions.delete(key);
      if (findingsCache.delete(key)) {
        hadFindings = true;
      }
      trackedMatchUris.delete(key);
      relPathCache.delete(key);
      fileMetaCache.delete(key);
      const targetUri = knownUris.get(key) ?? vscode.Uri.parse(key);
      knownUris.delete(key);
      diagnostics.delete(targetUri);
      notifier.clearFile(key);
    }

    if (hadFindings) {
      statusBar.update(findingsCache);
      panicCard.updateIfOpen(collectPanicItems());
    }
  };

  const scanUri = async (uri: vscode.Uri): Promise<void> => {
    if (disposed || uri.scheme !== 'file') return;

    const folder = vscode.workspace.getWorkspaceFolder(uri);
    if (!folder) return;

    const relPath = normalizePath(path.relative(folder.uri.fsPath, uri.fsPath));
    if (!relPath || relPath.startsWith('..') || shouldSkipPath(relPath)) {
      clearUri(uri);
      return;
    }

    const uriKey = uri.toString();
    knownUris.set(uriKey, uri);
    const version = ++nextScanVersion;
    scanVersions.set(uriKey, version);

    let buf: Buffer;
    try {
      const stat = await fs.stat(uri.fsPath);
      if (disposed || scanVersions.get(uriKey) !== version) return;
      if (stat.isDirectory()) {
        scanVersions.delete(uriKey);
        knownUris.delete(uriKey);
        return;
      }
      if (!stat.isFile() || stat.size > MAX_FILE_BYTES) {
        clearUri(uri);
        return;
      }
      buf = await fs.readFile(uri.fsPath);
    } catch {
      if (!disposed && scanVersions.get(uriKey) === version) {
        clearUri(uri);
      }
      return;
    }

    if (disposed || scanVersions.get(uriKey) !== version) return;

    const content = decodeTextBuffer(buf);
    if (content === null) {
      clearUri(uri);
      return;
    }

    const internalFindings = scanContentInternal({ filePath: relPath, content });

    if (internalFindings.length === 0) {
      clearUri(uri);
      return;
    }

    const { findings, isStaged, isIgnored, isGitRepo, isTracked, repoRoot, gitRelPath } =
      await enrichFindingsWithGit(uri.fsPath, relPath, internalFindings, folder.uri.fsPath);

    if (disposed || scanVersions.get(uriKey) !== version) return;

    trackedMatchUris.set(uriKey, uri);
    relPathCache.set(uriKey, relPath);
    fileMetaCache.set(uriKey, {
      isGitRepo,
      isStaged,
      isIgnored,
      isTracked,
      repoRoot,
      gitRelPath,
    });

    const actionable = findings.filter((f) => f.risk !== 'safe');

    if (actionable.length === 0) {
      findingsCache.delete(uriKey);
      diagnostics.delete(uri);
    } else {
      findingsCache.set(uriKey, actionable);
      diagnostics.set(uri, actionable.map(toDiagnostic));
    }

    statusBar.update(findingsCache);
    panicCard.updateIfOpen(collectPanicItems());
    notifier.report(uri, relPath, actionable);
  };

  const revalidateTrackedFiles = (): void => {
    for (const uri of trackedMatchUris.values()) {
      void scanUri(uri);
    }
  };

  const scheduleScan = (uri: vscode.Uri): void => {
    if (disposed || uri.scheme !== 'file') return;
    const folder = vscode.workspace.getWorkspaceFolder(uri);
    if (!folder) return;
    const relPath = normalizePath(path.relative(folder.uri.fsPath, uri.fsPath));
    if (!relPath || relPath.startsWith('..') || shouldSkipPath(relPath)) return;

    const uriKey = uri.toString();
    knownUris.set(uriKey, uri);
    scanVersions.set(uriKey, ++nextScanVersion);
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

  const rescanCreatedOrRenamed = async (uri: vscode.Uri): Promise<void> => {
    if (disposed || uri.scheme !== 'file') return;
    const folder = vscode.workspace.getWorkspaceFolder(uri);
    if (!folder) return;
    const relPath = normalizePath(path.relative(folder.uri.fsPath, uri.fsPath));
    if (!relPath || relPath.startsWith('..') || shouldSkipPath(relPath)) return;

    try {
      const stat = await fs.stat(uri.fsPath);
      if (disposed) return;
      if (stat.isFile()) {
        scheduleScan(uri);
      } else if (stat.isDirectory()) {
        // Skip traversing newly created ignored directories (e.g., node_modules, dist, .git)
        if (shouldSkipPath(`${relPath}/_`)) return;
        const files = await vscode.workspace.findFiles(
          new vscode.RelativePattern(uri, '**/*'),
          SKIP_GLOB,
          500
        );
        if (disposed) return;
        for (const fileUri of files) {
          scheduleScan(fileUri);
        }
      }
    } catch {
      // Target vanished before stat; nothing to scan
    }
  };

  const runHygieneCheck = async (): Promise<void> => {
    const seen = new Set<string>();
    const targets: vscode.Uri[] = [];
    const results = await Promise.all(
      HYGIENE_GLOBS.map((glob) => vscode.workspace.findFiles(glob, SKIP_GLOB, 200))
    );
    for (const uris of results) {
      for (const uri of uris) {
        const key = uri.toString();
        if (!seen.has(key)) {
          seen.add(key);
          targets.push(uri);
        }
      }
    }
    for (const doc of vscode.workspace.textDocuments) {
      const key = doc.uri.toString();
      if (doc.uri.scheme === 'file' && !seen.has(key)) {
        seen.add(key);
        targets.push(doc.uri);
      }
    }
    for (const uri of trackedMatchUris.values()) {
      const key = uri.toString();
      if (!seen.has(key)) {
        seen.add(key);
        targets.push(uri);
      }
    }

    const CONCURRENCY = 6;
    for (let i = 0; i < targets.length; i += CONCURRENCY) {
      if (disposed) return;
      await Promise.all(targets.slice(i, i + CONCURRENCY).map((uri) => scanUri(uri)));
    }
  };

  // 1. Save & open listeners
  const onSave = vscode.workspace.onDidSaveTextDocument((doc) => {
    scheduleScan(doc.uri);
  });
  const onOpen = vscode.workspace.onDidOpenTextDocument((doc) => {
    scheduleScan(doc.uri);
  });

  // 2. Background disk watcher (catches silent AI agent edits and pasted folders)
  const watcher = vscode.workspace.createFileSystemWatcher('**/*');
  const onWatcherCreate = watcher.onDidCreate((uri) => {
    void rescanCreatedOrRenamed(uri);
  });
  const onWatcherChange = watcher.onDidChange((uri) => scheduleScan(uri));
  const onWatcherDelete = watcher.onDidDelete((uri) => {
    const folder = vscode.workspace.getWorkspaceFolder(uri);
    if (folder) {
      const relPath = normalizePath(path.relative(folder.uri.fsPath, uri.fsPath));
      if (relPath && !relPath.startsWith('..') && shouldSkipPath(relPath)) {
        return;
      }
    }
    clearUri(uri, true);
  });

  // 3. Delete, rename & multi-root workspace folder cleanup
  const onDelete = vscode.workspace.onDidDeleteFiles((e) => {
    for (const uri of e.files) {
      clearUri(uri, true);
    }
  });

  const onRename = vscode.workspace.onDidRenameFiles((e) => {
    for (const { oldUri, newUri } of e.files) {
      clearUri(oldUri, true);
      void rescanCreatedOrRenamed(newUri);
    }
  });

  const onWorkspaceFoldersChange = vscode.workspace.onDidChangeWorkspaceFolders((e) => {
    for (const removed of e.removed) {
      clearUri(removed.uri, true);
    }
    if (e.added.length > 0) {
      void runHygieneCheck();
    }
  });

  // 4. Live Git & .gitignore state revalidation
  const gitWatcher = subscribeToGitState(revalidateTrackedFiles);

  // 5. Lightbulb Quick Fix for .env* files missing from .gitignore
  const quickFixProvider = vscode.languages.registerCodeActionsProvider(
    { scheme: 'file' },
    new SeatbeltQuickFixProvider((uriKey) => fileMetaCache.get(uriKey)),
    { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] }
  );

  const addGitignoreCmd = vscode.commands.registerCommand(
    ADD_TO_GITIGNORE_CMD,
    async (targetRoot: string, relPath: string, rules: string[], wasStaged: boolean) => {
      await applyGitignoreQuickFix(targetRoot, relPath, rules, wasStaged);
      revalidateTrackedFiles();
    }
  );

  // 6. User commands
  const scanCmd = vscode.commands.registerCommand('apiSeatbelt.scanWorkspace', async () => {
    await runHygieneCheck();
    vscode.window.showInformationMessage('API Seatbelt: Workspace hygiene check complete.');
  });

  const hookCmd = vscode.commands.registerCommand('apiSeatbelt.installHook', async () => {
    await installPreCommitHook(context);
  });

  const panicCmd = vscode.commands.registerCommand('apiSeatbelt.openPanicCard', () => {
    openPanicCardFromCache();
  });

  context.subscriptions.push(
    diagnostics,
    statusBar,
    panicCard,
    notifier,
    onSave,
    onOpen,
    watcher,
    onWatcherCreate,
    onWatcherChange,
    onWatcherDelete,
    onDelete,
    onRename,
    onWorkspaceFoldersChange,
    gitWatcher,
    quickFixProvider,
    addGitignoreCmd,
    scanCmd,
    hookCmd,
    panicCmd,
    {
      dispose: () => {
        disposed = true;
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