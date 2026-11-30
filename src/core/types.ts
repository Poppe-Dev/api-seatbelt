export type RiskLevel = 'safe' | 'medium' | 'high' | 'critical' | 'emergency';

export type SecretCategory =
  | 'api-key'
  | 'database-url'
  | 'private-key'
  | 'browser-sdk';

export interface GitFileStatus {
  isGitRepo: boolean;
  isIgnored: boolean;
  isStaged: boolean;
  isTracked: boolean;
  inHead: boolean;
  inRemote: boolean;
  /** True if an ignored .env* file previously existed in Git history (e.g. after git rm --cached). */
  hadPriorEnvHistory: boolean;
  /** True if the secret was introduced in the most recent commit (safe to --amend). */
  isLatestCommitHead: boolean;
}

export interface RawMatch {
  ruleId: string;
  provider: string;
  category: SecretCategory;
  /** 1-based line number */
  line: number;
  /** 1-based column number */
  column: number;
  length: number;
  /** Masked preview safe for UI, logs, and diagnostics (e.g. sk-proj...4f9a) */
  maskedValue: string;
  /** Kept in memory ONLY for local Git verification; never log or render in UI */
  rawValue: string;
  /** True for keys that can legitimately be public in frontend apps (e.g. Firebase AIza, Supabase anon) */
  publicAmbiguous: boolean;
  /** True when the key is assigned to a public frontend prefix or inside a browser folder */
  isFrontendTrap: boolean;
}

/** UI-safe finding: structurally impossible to leak plaintext secrets into logs or webviews. */
export interface Finding {
  ruleId: string;
  provider: string;
  category: SecretCategory;
  line: number;
  column: number;
  length: number;
  maskedValue: string;
  publicAmbiguous: boolean;
  isFrontendTrap: boolean;
  risk: RiskLevel;
  message: string;
}

/** Internal-only finding carrying rawValue strictly for in-memory Git HEAD/remote checks. */
export interface InternalFinding extends Finding {
  rawValue: string;
}

export interface ScanInput {
  /** Workspace-relative path using forward slashes (e.g. "src/api.ts" or ".env.local") */
  filePath: string;
  content: string;
  gitStatus?: GitFileStatus;
}