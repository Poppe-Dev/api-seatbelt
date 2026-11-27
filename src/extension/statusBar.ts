import * as vscode from 'vscode';
import { Finding, RiskLevel } from '../core/types';

const SEVERITY_RANK: Record<RiskLevel, number> = {
  safe: 0,
  medium: 1,
  high: 2,
  critical: 3,
  emergency: 4,
};

const SEVERITY_LABEL: Record<RiskLevel, string> = {
  safe: 'Clean',
  medium: 'Medium',
  high: 'High',
  critical: 'Critical',
  emergency: 'Emergency',
};

export class SeatbeltStatusBar implements vscode.Disposable {
  private readonly item: vscode.StatusBarItem;

  constructor() {
    this.item = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
    this.item.command = 'workbench.actions.view.problems';
    this.update(new Map());
    this.item.show();
  }

  public update(findingsByUri: Map<string, Finding[]>): void {
    let highest: RiskLevel = 'safe';
    let highestCount = 0;
    let totalActionable = 0;

    for (const list of findingsByUri.values()) {
      for (const f of list) {
        if (f.risk === 'safe') continue;
        totalActionable++;
        const rank = SEVERITY_RANK[f.risk];
        const currentRank = SEVERITY_RANK[highest];
        if (rank > currentRank) {
          highest = f.risk;
          highestCount = 1;
        } else if (rank === currentRank) {
          highestCount++;
        }
      }
    }

    if (totalActionable === 0) {
      this.item.text = '$(shield) Seatbelt: Clean';
      this.item.backgroundColor = undefined;
      this.item.tooltip = 'API Seatbelt: No exposed secrets detected. Click to open Problems.';
      return;
    }

    const label = SEVERITY_LABEL[highest];
    const icon = highest === 'medium' ? '$(warning)' : '$(error)';
    this.item.text = `${icon} Seatbelt: ${highestCount} ${label}`;
    this.item.backgroundColor =
      highest === 'medium'
        ? new vscode.ThemeColor('statusBarItem.warningBackground')
        : new vscode.ThemeColor('statusBarItem.errorBackground');
    this.item.tooltip = `API Seatbelt found ${totalActionable} total issue(s) across ${findingsByUri.size} file(s). Click to view in Problems.`;
  }

  public dispose(): void {
    this.item.dispose();
  }
}