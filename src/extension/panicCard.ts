import * as vscode from 'vscode';
import { Finding, RiskLevel } from '../core/types';

export interface PanicItem {
  relPath: string;
  finding: Finding;
}

interface ProviderLinks {
  keysUrl: string;
  keysLabel: string;
  billingUrl?: string;
  spendLimitUrl?: string;
}

const SEVERITY_RANK: Record<RiskLevel, number> = {
  safe: 0,
  medium: 1,
  high: 2,
  critical: 3,
  emergency: 4,
};

const PROVIDER_LINKS: Record<string, ProviderLinks> = {
  OpenAI: {
    keysUrl: 'https://platform.openai.com/api-keys',
    keysLabel: 'OpenAI API Keys',
    billingUrl: 'https://platform.openai.com/settings/organization/billing/overview',
  },
  Anthropic: {
    keysUrl: 'https://platform.claude.com/settings/keys',
    keysLabel: 'Claude Console Keys',
    billingUrl: 'https://platform.claude.com/settings/billing',
    spendLimitUrl: 'https://platform.claude.com/settings/spend-limits',
  },
  Google: {
    keysUrl: 'https://aistudio.google.com/app/apikey',
    keysLabel: 'Google AI Studio Keys',
    billingUrl: 'https://console.cloud.google.com/billing',
  },
  OpenRouter: {
    keysUrl: 'https://openrouter.ai/settings/keys',
    keysLabel: 'OpenRouter Keys',
    billingUrl: 'https://openrouter.ai/credits',
  },
  Groq: {
    keysUrl: 'https://console.groq.com/keys',
    keysLabel: 'Groq Console Keys',
  },
  Replicate: {
    keysUrl: 'https://replicate.com/account/api-tokens',
    keysLabel: 'Replicate API Tokens',
    billingUrl: 'https://replicate.com/account/billing',
  },
  'Hugging Face': {
    keysUrl: 'https://huggingface.co/settings/tokens',
    keysLabel: 'Hugging Face Access Tokens',
  },
  Resend: {
    keysUrl: 'https://resend.com/api-keys',
    keysLabel: 'Resend API Keys',
  },
  Perplexity: {
    keysUrl: 'https://www.perplexity.ai/settings/api',
    keysLabel: 'Perplexity API Settings',
  },
  xAI: {
    keysUrl: 'https://console.x.ai/',
    keysLabel: 'xAI Console',
  },
  Supabase: {
    keysUrl: 'https://supabase.com/dashboard',
    keysLabel: 'Supabase Dashboard',
  },
  GitHub: {
    keysUrl: 'https://github.com/settings/tokens',
    keysLabel: 'GitHub Personal Access Tokens',
  },
  AWS: {
    keysUrl: 'https://console.aws.amazon.com/iam/',
    keysLabel: 'AWS IAM Console',
    billingUrl: 'https://console.aws.amazon.com/billing/',
  },
  Stripe: {
    keysUrl: 'https://dashboard.stripe.com/apikeys',
    keysLabel: 'Stripe API Keys',
  },
  SendGrid: {
    keysUrl: 'https://app.sendgrid.com/settings/api_keys',
    keysLabel: 'SendGrid API Keys',
  },
  Slack: {
    keysUrl: 'https://api.slack.com/apps',
    keysLabel: 'Slack Apps Console',
  },
};

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function sortBySeverity(items: PanicItem[]): PanicItem[] {
  return [...items].sort((a, b) => {
    const rankDiff = SEVERITY_RANK[b.finding.risk] - SEVERITY_RANK[a.finding.risk];
    if (rankDiff !== 0) return rankDiff;
    const pathDiff = a.relPath.localeCompare(b.relPath);
    if (pathDiff !== 0) return pathDiff;
    return a.finding.line - b.finding.line;
  });
}

function renderProviderLinks(items: PanicItem[]): string {
  const providers = Array.from(new Set(items.map((i) => i.finding.provider)));
  const targetList = providers.length > 0 ? providers : Object.keys(PROVIDER_LINKS).slice(0, 6);

  const linksHtml = targetList
    .map((provider) => {
      if (provider === 'Browser SDK') {
        return `<li><strong>Browser SDK (<code>dangerouslyAllowBrowser&#58; true</code>):</strong> Remove this flag and move API calls to a backend server or API route. If this build was already deployed, revoke the API key used by that client too.</li>`;
      }
      const info = PROVIDER_LINKS[provider];
      if (!info) {
        return `<li><strong>${escapeHtml(provider)}:</strong> Rotate this credential or password directly in your hosting/database dashboard.</li>`;
      }
      const billingPart = info.billingUrl
        ? ` &middot; <a href="${info.billingUrl}">Check Billing</a>`
        : '';
      const spendPart = info.spendLimitUrl
        ? ` &middot; <a href="${info.spendLimitUrl}">Spend Limits</a>`
        : '';
      return `<li><strong>${escapeHtml(provider)}:</strong> <a href="${info.keysUrl}">Revoke at ${escapeHtml(info.keysLabel)}</a>${billingPart}${spendPart}</li>`;
    })
    .join('');

  return `<ul class="links">${linksHtml}</ul>`;
}

function renderItemsTable(items: PanicItem[]): string {
  if (items.length === 0) {
    return `<p class="muted">No active exposed secrets are currently detected in this workspace. Keep this guide handy if you ever accidentally push a key.</p>`;
  }

  const rows = items
    .map(
      ({ relPath, finding }) => `
      <tr>
        <td><span class="badge ${escapeHtml(finding.risk)}">${escapeHtml(finding.risk.toUpperCase())}</span></td>
        <td>${escapeHtml(finding.provider)}</td>
        <td><code>${escapeHtml(finding.maskedValue)}</code></td>
        <td><code>${escapeHtml(relPath)}:${finding.line}</code></td>
      </tr>`
    )
    .join('');

  return `
    <table>
      <thead>
        <tr>
          <th>Risk</th>
          <th>Provider</th>
          <th>Masked Secret</th>
          <th>Location</th>
        </tr>
      </thead>
      <tbody>${rows}</tbody>
    </table>`;
}

function buildHtml(items: PanicItem[]): string {
  const sorted = sortBySeverity(items);

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>API Seatbelt — 3-Step Panic Card</title>
  <style>
    body {
      font-family: var(--vscode-font-family);
      color: var(--vscode-foreground);
      background: var(--vscode-editor-background);
      max-width: 780px;
      margin: 0 auto;
      padding: 24px 20px 48px;
      line-height: 1.55;
    }
    .banner {
      border-left: 4px solid var(--vscode-errorForeground);
      background: var(--vscode-inputValidation-errorBackground, rgba(255, 0, 0, 0.1));
      padding: 14px 16px;
      border-radius: 4px;
      margin-bottom: 24px;
    }
    h1 { margin: 0 0 6px; font-size: 1.4rem; }
    h2 { margin: 24px 0 8px; font-size: 1.1rem; }
    .step {
      border: 1px solid var(--vscode-panel-border);
      border-radius: 6px;
      padding: 14px 16px;
      margin-bottom: 14px;
    }
    .step-num {
      font-weight: 700;
      color: var(--vscode-errorForeground);
      margin-right: 6px;
    }
    .callout {
      font-weight: 600;
      color: var(--vscode-errorForeground);
    }
    table {
      width: 100%;
      border-collapse: collapse;
      margin: 12px 0 20px;
      font-size: 0.92rem;
    }
    th, td {
      text-align: left;
      padding: 8px 10px;
      border-bottom: 1px solid var(--vscode-panel-border);
    }
    code {
      font-family: var(--vscode-editor-font-family);
      background: var(--vscode-textCodeBlock-background);
      padding: 2px 5px;
      border-radius: 3px;
    }
    .badge {
      display: inline-block;
      padding: 2px 7px;
      border-radius: 3px;
      font-size: 0.78rem;
      font-weight: 700;
      background: #b91c1c;
      color: #ffffff;
    }
    .badge.emergency {
      background: #b91c1c;
      color: #ffffff;
    }
    .badge.critical {
      background: #c2410c;
      color: #ffffff;
    }
    .badge.high {
      background: #92400e;
      color: #ffffff;
    }
    .links li { margin: 6px 0; }
    a { color: var(--vscode-textLink-foreground); }
    .muted { opacity: 0.8; }
  </style>
</head>
<body>
  <div class="banner">
    <h1>API Seatbelt: 3-Step Leak Recovery Plan</h1>
    <p style="margin: 0;">Take a breath and follow these three steps in order. Automated bots scan public repos within seconds, so speed matters more than Git cleanup.</p>
  </div>

  ${renderItemsTable(sorted)}

  <div class="step">
    <h2><span class="step-num">Step 1.</span> Revoke / Delete the Exposed Key Immediately</h2>
    <p class="callout">Creating a new key does NOT disable the old one. Delete or revoke the leaked key first.</p>
    ${renderProviderLinks(sorted)}
  </div>

  <div class="step">
    <h2><span class="step-num">Step 2.</span> Check Usage, Spend Caps &amp; Auto-Reload</h2>
    <p>Open your provider's billing or usage dashboard to check for unexpected spikes, set a hard monthly spending limit, and check <strong>auto-reload</strong> settings (providers like OpenAI enable automatic credit top-ups by default on prepaid accounts) so a stolen key cannot keep recharging your card.</p>
  </div>

  <div class="step">
    <h2><span class="step-num">Step 3.</span> Move the Replacement Key to a Git-Ignored <code>.env</code></h2>
    <p>Generate a fresh key, store it in <code>.env</code> (without <code>NEXT_PUBLIC_</code> or <code>VITE_</code> prefixes), and verify <code>.env</code> is listed in <code>.gitignore</code> before committing again.</p>
    <p class="muted">Remember: deleting a key in a new commit does <strong>not</strong> erase it from Git history. Always treat any pushed key as permanently compromised.</p>
  </div>
</body>
</html>`;
}

export class PanicCardManager implements vscode.Disposable {
  private panel: vscode.WebviewPanel | undefined;
  private lastHtml: string | undefined;

  public show(items: PanicItem[]): void {
    const html = buildHtml(items);
    if (this.panel) {
      this.panel.reveal(vscode.ViewColumn.Beside);
    } else {
      this.panel = vscode.window.createWebviewPanel(
        'apiSeatbelt.panicCard',
        'API Seatbelt: 3-Step Panic Card',
        vscode.ViewColumn.Beside,
        { enableScripts: false }
      );
      this.panel.onDidDispose(() => {
        this.panel = undefined;
        this.lastHtml = undefined;
      });
    }
    if (html !== this.lastHtml) {
      this.panel.webview.html = html;
      this.lastHtml = html;
    }
  }

  public updateIfOpen(items: PanicItem[]): void {
    if (!this.panel) return;
    const html = buildHtml(items);
    if (html !== this.lastHtml) {
      this.panel.webview.html = html;
      this.lastHtml = html;
    }
  }

  public dispose(): void {
    this.panel?.dispose();
    this.panel = undefined;
    this.lastHtml = undefined;
  }
}