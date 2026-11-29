import {
  DETECTION_RULES,
  extractDatabasePassword,
  isLikelyPlaceholder,
  maskSecret,
  shannonEntropy,
} from './rules';
import {
  Finding,
  GitFileStatus,
  InternalFinding,
  RawMatch,
  RiskLevel,
  ScanInput,
} from './types';

export const MAX_FILE_BYTES = 1024 * 1024; // 1 MB

const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  '.next',
  '.nuxt',
  'dist',
  'build',
  'venv',
  '.venv',
  '__pycache__',
]);

const SKIP_FILES = new Set([
  'package-lock.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'bun.lockb',
  'composer.lock',
  'cargo.lock',
  'poetry.lock',
]);

const FRONTEND_ENV_PREFIX =
  /\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|PUBLIC)_[A-Z0-9_]*['"]?\s*[:=]/;

const PRIVATE_GOOGLE_VAR = /(?:^|[\W_])(?:GEMINI|GOOGLE_AI|GENAI)[A-Z0-9_]*['"]?\s*[:=]/i;

export function normalizePath(filePath: string): string {
  return filePath.replace(/\\/g, '/').replace(/^\.\//, '');
}

export function shouldSkipPath(filePath: string): boolean {
  const norm = normalizePath(filePath);
  const parts = norm.split('/');
  const fileName = (parts[parts.length - 1] ?? '').toLowerCase();
  if (SKIP_FILES.has(fileName)) return true;
  return parts.slice(0, -1).some((part) => SKIP_DIRS.has(part.toLowerCase()));
}

export function isBinaryBuffer(buf: Uint8Array): boolean {
  const limit = Math.min(buf.length, 8192);
  for (let i = 0; i < limit; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

export function isEnvSecretFile(filePath: string): boolean {
  const norm = normalizePath(filePath);
  const base = (norm.split('/').pop() ?? '').toLowerCase();
  if (base === '.env.example' || base === '.env.sample' || base === '.env.template') {
    return false;
  }
  return base === '.env' || base.startsWith('.env.');
}

export function stripRawValue(finding: InternalFinding): Finding {
  const { rawValue: _redacted, ...safe } = finding;
  return safe;
}

function isFrontendBundleTrap(filePath: string, lineText: string): boolean {
  const norm = normalizePath(filePath).toLowerCase();
  const inBundleFolder =
    norm.startsWith('public/') ||
    norm.includes('/public/') ||
    norm.startsWith('client/src/') ||
    norm.includes('/client/src/');

  return inBundleFolder || FRONTEND_ENV_PREFIX.test(lineText);
}

function isFrontendPublicKeyContext(filePath: string, lineText: string): boolean {
  // Explicit Gemini / Google AI variable names are always private keys
  if (PRIVATE_GOOGLE_VAR.test(lineText)) {
    return false;
  }
  // Inside .env* files (e.g. client/.env), only treat as frontend-public if it uses a public prefix or bundle folder
  if (isEnvSecretFile(filePath)) {
    return isFrontendBundleTrap(filePath, lineText);
  }
  const norm = normalizePath(filePath).toLowerCase();
  // Backend API routes and server scripts are never public browser contexts
  if (norm.includes('/api/') || /\.(?:py|go|rb|php|java|cs|rs)$/.test(norm)) {
    return false;
  }
  if (isFrontendBundleTrap(filePath, lineText)) {
    return true;
  }
  return (
    norm.startsWith('client/') ||
    norm.includes('/components/') ||
    /\.(?:jsx|tsx|vue|svelte|html)$/.test(norm)
  );
}

function computeLineStarts(content: string): number[] {
  const starts = [0];
  for (let i = 0; i < content.length; i++) {
    if (content.charCodeAt(i) === 10) {
      starts.push(i + 1);
    }
  }
  return starts;
}

function indexToLineCol(lineStarts: number[], index: number): { line: number; column: number } {
  let low = 0;
  let high = lineStarts.length - 1;
  while (low <= high) {
    const mid = (low + high) >> 1;
    if (lineStarts[mid] <= index) {
      low = mid + 1;
    } else {
      high = mid - 1;
    }
  }
  const lineIndex = Math.max(0, high);
  return {
    line: lineIndex + 1,
    column: index - lineStarts[lineIndex] + 1,
  };
}

function getLineText(content: string, lineStarts: number[], lineNumber: number): string {
  const start = lineStarts[lineNumber - 1] ?? 0;
  const end = lineStarts[lineNumber] ?? content.length;
  return content.slice(start, end).replace(/\r?\n$/, '');
}

function stripKnownPrefix(value: string, prefix?: string | string[]): string {
  if (!prefix) return value;
  const prefixes = Array.isArray(prefix) ? prefix : [prefix];
  for (const p of prefixes) {
    if (value.startsWith(p)) {
      return value.slice(p.length);
    }
  }
  return value;
}

export function classifyMatch(
  match: RawMatch,
  filePath: string,
  gitStatus?: GitFileStatus
): { risk: RiskLevel; message: string } {
  const envFile = isEnvSecretFile(filePath);

  // 1. Browser SDK danger flag is always Critical
  if (match.category === 'browser-sdk') {
    return {
      risk: 'critical',
      message:
        'dangerouslyAllow' +
        'Browser: true exposes your API key directly to every visitor in the browser. Move API calls to a backend server or API route.',
    };
  }

  // 2. Public-ambiguous keys (Firebase AIza, Supabase publishable) in frontend code -> Medium
  if (match.publicAmbiguous) {
    if (envFile && gitStatus?.isIgnored && !match.isFrontendTrap) {
      return { risk: 'safe', message: 'Stored safely in an ignored .env file.' };
    }
    return {
      risk: 'medium',
      message: `${match.provider} key (${match.maskedValue}) in frontend code. If this is a private key (like Gemini), move it to an ignored .env file. If it is a public browser key (Firebase/Maps/Supabase), verify domain/referrer restrictions in your dashboard.`,
    };
  }

  // 3. Emergency: confirmed pushed to a remote repo
  if (gitStatus?.inRemote) {
    return {
      risk: 'emergency',
      message: `EMERGENCY: ${match.provider} secret (${match.maskedValue}) is already pushed to a remote repository. Open the Panic Card and revoke it immediately.`,
    };
  }

  // 4. Critical: frontend bundle trap (even inside an ignored .env file!)
  if (match.isFrontendTrap) {
    return {
      risk: 'critical',
      message: `CRITICAL: ${match.provider} secret (${match.maskedValue}) uses a public frontend prefix or lives in a public browser folder. Build tools bundle this directly into public browser code.`,
    };
  }

  // 5. Critical: committed locally in Git history (not yet pushed)
  if (gitStatus?.inHead || gitStatus?.hadPriorEnvHistory) {
    const recovery = gitStatus.isLatestCommitHead
      ? envFile
        ? `Add it to .gitignore, then run: git rm --cached "${normalizePath(filePath)}" && git commit --amend --no-edit`
        : `Fix the file, then run: git add "${normalizePath(filePath)}" && git commit --amend --no-edit`
      : 'Deleting the key in a new commit or running git rm --cached will NOT erase it from Git history. Remove it and rotate the key before pushing.';
    return {
      risk: 'critical',
      message: `CRITICAL: ${match.provider} secret (${match.maskedValue}) is committed in local Git history. ${recovery}`,
    };
  }

  // 6. Safe: non-frontend private key inside a verified .gitignore-protected, untracked, never-committed .env* file
  if (envFile && gitStatus?.isIgnored && !gitStatus.isStaged) {
    return {
      risk: 'safe',
      message: gitStatus.isGitRepo
        ? 'Stored safely in a Git-ignored .env file.'
        : 'Protected by .gitignore (no Git repository initialized yet).',
    };
  }

  // 7. High: .env* file is staged or missing from .gitignore
  if (envFile) {
    if (gitStatus?.isStaged) {
      return {
        risk: 'high',
        message: `${match.provider} secret (${match.maskedValue}) is in a staged .env file. Add it to .gitignore and unstage it with: git reset -- "${normalizePath(filePath)}"`,
      };
    }
    if (gitStatus && !gitStatus.isGitRepo) {
      return {
        risk: 'high',
        message: `${match.provider} secret (${match.maskedValue}) is inside ${normalizePath(filePath)}, which is not listed in .gitignore yet. Add it to .gitignore before initializing Git.`,
      };
    }
    return {
      risk: 'high',
      message: `${match.provider} secret (${match.maskedValue}) is inside ${normalizePath(filePath)}, which is NOT ignored by Git. Add it to .gitignore before committing.`,
    };
  }

  // 8. High: hardcoded in source code, Markdown, .env.example, or AI/IDE configs
  return {
    risk: 'high',
    message: `${match.provider} secret (${match.maskedValue}) found in ${normalizePath(filePath)}. Move this key into a Git-ignored .env file and load it via environment variables.`,
  };
}

/** Internal scanner retaining rawValue strictly for in-memory Git HEAD/remote verification. */
export function scanContentInternal(input: ScanInput): InternalFinding[] {
  const { filePath, content, gitStatus } = input;
  if (!content || content.length > MAX_FILE_BYTES || shouldSkipPath(filePath)) {
    return [];
  }

  const lineStarts = computeLineStarts(content);
  const findings: InternalFinding[] = [];
  const occupiedRanges: Array<{ start: number; end: number }> = [];

  for (const rule of DETECTION_RULES) {
    // Browser SDK syntax can't execute in Markdown/text documentation (e.g., README.md)
    if (rule.category === 'browser-sdk' && /\.(?:md|mdx|txt)$/i.test(filePath)) {
      continue;
    }

    const regex = new RegExp(rule.pattern.source, rule.pattern.flags);
    for (const m of content.matchAll(regex)) {
      const rawValue = m[0];
      const start = m.index ?? 0;
      const end = start + rawValue.length;

      // Avoid double-reporting overlapping rules on the exact same text
      if (occupiedRanges.some((r) => start < r.end && end > r.start)) {
        continue;
      }

      if (rule.category === 'database-url') {
        const password = extractDatabasePassword(rawValue);
        if (!password || isLikelyPlaceholder(password)) {
          continue;
        }
      } else if (
        rule.category !== 'browser-sdk' &&
        rule.category !== 'private-key' &&
        isLikelyPlaceholder(rawValue)
      ) {
        continue;
      }

      if (rule.minEntropy && rule.minEntropy > 0) {
        const payload = stripKnownPrefix(rawValue, rule.stripPrefix);
        if (shannonEntropy(payload) < rule.minEntropy) {
          continue;
        }
      }

      if (rule.validate && !rule.validate(rawValue)) {
        continue;
      }

      const { line, column } = indexToLineCol(lineStarts, start);
      const lineText = getLineText(content, lineStarts, line);
      const isFrontendTrap =
        rule.category === 'browser-sdk' ? true : isFrontendBundleTrap(filePath, lineText);

      // Google AIza is public-ambiguous only in frontend contexts; Supabase publishable keys always are
      const publicAmbiguous =
          Boolean(rule.publicAmbiguous) &&
          (rule.id !== 'google-api-key' || isFrontendPublicKeyContext(filePath, lineText));

      const rawMatch: RawMatch = {
        ruleId: rule.id,
        provider: rule.provider,
        category: rule.category,
        line,
        column,
        length: rawValue.length,
        maskedValue: maskSecret(rawValue, rule.category),
        rawValue,
        publicAmbiguous,
        isFrontendTrap,
      };

      const { risk, message } = classifyMatch(rawMatch, filePath, gitStatus);
      findings.push({ ...rawMatch, risk, message });
      occupiedRanges.push({ start, end });
    }
  }

  return findings;
}

/** Default UI-safe scanner: strips rawValue so plaintext secrets cannot leak into UI/logs. */
export function scanContent(input: ScanInput): Finding[] {
  return scanContentInternal(input).map(stripRawValue);
}