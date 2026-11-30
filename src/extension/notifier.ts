import * as path from 'node:path';
import * as vscode from 'vscode';
import { Finding, RiskLevel } from '../core/types';

const GROUP_WINDOW_MS = 500;

const SEVERITY_RANK: Record<RiskLevel, number> = {
  safe: 0,
  medium: 1,
  high: 2,
  critical: 3,
  emergency: 4,
};

interface PendingEntry {
  key: string;
  finding: Finding;
}

interface PendingFileAlert {
  uri: vscode.Uri;
  relPath: string;
  entries: PendingEntry[];
}

function isAlertable(risk: RiskLevel): boolean {
  return risk === 'high' || risk === 'critical' || risk === 'emergency';
}

function baseFindingKey(uriKey: string, f: Finding): string {
  return `${uriKey}|${f.ruleId}|${f.risk}|${f.maskedValue}`;
}

function pickPrimaryFinding(entries: PendingEntry[]): Finding {
  let best = entries[0].finding;
  for (let i = 1; i < entries.length; i++) {
    const candidate = entries[i].finding;
    const rankDiff = SEVERITY_RANK[candidate.risk] - SEVERITY_RANK[best.risk];
    if (
      rankDiff > 0 ||
      (rankDiff === 0 &&
        (candidate.line < best.line ||
          (candidate.line === best.line && candidate.column < best.column)))
    ) {
      best = candidate;
    }
  }
  return best;
}

export class GroupedNotifier implements vscode.Disposable {
  private readonly alertedKeys = new Set<string>();
  private readonly pending = new Map<string, PendingFileAlert>();
  private flushTimer: NodeJS.Timeout | undefined;
  private disposed = false;

  constructor(private readonly onOpenPanicCard: () => void) {}

  public report(uri: vscode.Uri, relPath: string, findings: Finding[]): void {
    if (this.disposed) return;

    const uriKey = uri.toString();
    const activeKeys = new Set<string>();
    const occurrenceCounts = new Map<string, number>();
    const newlyTriggered: PendingEntry[] = [];

    for (const f of findings) {
      if (!isAlertable(f.risk)) continue;
      const base = baseFindingKey(uriKey, f);
      const occ = occurrenceCounts.get(base) ?? 0;
      occurrenceCounts.set(base, occ + 1);
      const key = `${base}|#${occ}`;

      activeKeys.add(key);
      if (!this.alertedKeys.has(key)) {
        this.alertedKeys.add(key);
        newlyTriggered.push({ key, finding: f });
      }
    }

    // Evict resolved or superseded findings so re-introduced leaks alert again
    const prefix = `${uriKey}|`;
    for (const key of this.alertedKeys) {
      if (key.startsWith(prefix) && !activeKeys.has(key)) {
        this.alertedKeys.delete(key);
      }
    }

    // Prune resolved or superseded entries from the pending 500ms batch
    const existing = this.pending.get(uriKey);
    if (existing) {
      existing.entries = existing.entries.filter((entry) => activeKeys.has(entry.key));
      if (existing.entries.length === 0) {
        this.pending.delete(uriKey);
      }
    }

    if (newlyTriggered.length === 0) {
      if (this.pending.size === 0 && this.flushTimer) {
        clearTimeout(this.flushTimer);
        this.flushTimer = undefined;
      }
      return;
    }

    const current = this.pending.get(uriKey);
    if (current) {
      current.relPath = relPath;
      current.entries.push(...newlyTriggered);
    } else {
      this.pending.set(uriKey, { uri, relPath, entries: [...newlyTriggered] });
    }

    if (this.flushTimer) {
      clearTimeout(this.flushTimer);
    }
    this.flushTimer = setTimeout(() => {
      void this.flush();
    }, GROUP_WINDOW_MS);
  }

  public clearFile(uriKey: string): void {
    this.pending.delete(uriKey);
    if (this.pending.size === 0 && this.flushTimer) {
      clearTimeout(this.flushTimer);
      this.flushTimer = undefined;
    }
    const prefix = `${uriKey}|`;
    for (const key of this.alertedKeys) {
      if (key.startsWith(prefix)) {
        this.alertedKeys.delete(key);
      }
    }
  }

  private async flush(): Promise<void> {
    this.flushTimer = undefined;
    if (this.disposed || this.pending.size === 0) return;

    const batch = Array.from(this.pending.values());
    this.pending.clear();

    let totalIssues = 0;
    let hasEmergency = false;
    let hasCritical = false;
    const folders = new Set<string>();

    for (const item of batch) {
      totalIssues += item.entries.length;
      folders.add(path.posix.dirname(item.relPath));
      for (const { finding: f } of item.entries) {
        if (f.risk === 'emergency') hasEmergency = true;
        if (f.risk === 'critical') hasCritical = true;
      }
    }

    if (hasEmergency && !this.disposed) {
      this.onOpenPanicCard();
    }

    const showAlert = (headline: string, buttons: string[]): Thenable<string | undefined> => {
      if (hasEmergency) {
        return vscode.window.showErrorMessage(
          headline,
          {
            modal: true,
            detail:
              'A secret appears to be pushed to a remote repository. Revoke/delete the key immediately — creating a new key does NOT disable the old one.',
          },
          'Open Panic Card',
          ...buttons
        );
      }
      if (hasCritical) {
        return vscode.window.showErrorMessage(headline, ...buttons);
      }
      return vscode.window.showWarningMessage(headline, ...buttons);
    };

    if (batch.length === 1) {
      const only = batch[0];
      const primary = pickPrimaryFinding(only.entries);
      const countText =
        only.entries.length === 1
          ? `${primary.provider} issue`
          : `${only.entries.length} issues`;
      const action = await showAlert(
        `API Seatbelt: ${countText} found in ${only.relPath}`,
        ['Open File', 'Open Problems']
      );

      if (this.disposed) return;

      if (action === 'Open Panic Card') {
        this.onOpenPanicCard();
      } else if (action === 'Open File') {
        try {
          const doc = await vscode.workspace.openTextDocument(only.uri);
          if (this.disposed) return;
          const line = Math.max(0, primary.line - 1);
          const col = Math.max(0, primary.column - 1);
          const pos = new vscode.Position(line, col);
          await vscode.window.showTextDocument(doc, {
            selection: new vscode.Range(pos, pos),
          });
        } catch {
          // File was deleted or moved before the user clicked Open File
        }
      } else if (action === 'Open Problems') {
        await vscode.commands.executeCommand('workbench.actions.view.problems');
      }
      return;
    }

    const folderCount = folders.size;
    const folderWord = folderCount === 1 ? 'folder' : 'folders';
    const action = await showAlert(
      `API Seatbelt: ${totalIssues} issues found across ${batch.length} files (${folderCount} ${folderWord})`,
      ['Open Problems']
    );

    if (this.disposed) return;

    if (action === 'Open Panic Card') {
      this.onOpenPanicCard();
    } else if (action === 'Open Problems') {
      await vscode.commands.executeCommand('workbench.actions.view.problems');
    }
  }

  public dispose(): void {
    this.disposed = true;
    if (this.flushTimer) {
      clearTimeout(this.flushTimer);
      this.flushTimer = undefined;
    }
    this.pending.clear();
    this.alertedKeys.clear();
  }
}