import { SecretCategory } from './types';

export interface DetectionRule {
  id: string;
  provider: string;
  category: SecretCategory;
  pattern: RegExp;
  /** Fixed prefix stripped before measuring randomness (entropy) */
  stripPrefix?: string;
  /** Minimum Shannon entropy after stripping prefix (0 disables entropy check) */
  minEntropy?: number;
  /** True for keys that can legitimately live in public browser code (e.g. Firebase AIza) */
  publicAmbiguous?: boolean;
  /** Optional extra check for special rules (e.g. legacy OpenAI sk- keys or local DB URLs) */
  validate?: (matchText: string) => boolean;
}

const PLACEHOLDER_MARKERS = [
  'example',
  'your_key',
  'your-key',
  'yourkey',
  'your_api',
  'placeholder',
  'dummy',
  'changeme',
  'replace_me',
  'replaceme',
  'insert_',
  'xxxx',
  '000000',
  '12345678',
  'akiaiosfodnn7example',
];

const LOCAL_DB_HOSTS = new Set([
  'localhost',
  '127.0.0.1',
  '0.0.0.0',
  '::1',
  'host.docker.internal',
  'db',
  'postgres',
  'postgresql',
  'mongo',
  'mongodb',
  'mysql',
  'redis',
]);

export function shannonEntropy(text: string): number {
  if (!text.length) return 0;
  const counts = new Map<string, number>();
  for (const ch of text) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / text.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function isLikelyPlaceholder(value: string): boolean {
  const lower = value.toLowerCase();
  if (PLACEHOLDER_MARKERS.some((marker) => lower.includes(marker))) {
    return true;
  }
  // Catch repeated single characters like "aaaaaaaaaa"
  if (/(.)\1{7,}/.test(value)) {
    return true;
  }
  return false;
}

export function isLocalDatabaseUrl(url: string): boolean {
  const atIndex = url.lastIndexOf('@');
  if (atIndex === -1) return true;
  const afterAt = url.slice(atIndex + 1);
  const hostPort = afterAt.split('/')[0].split('?')[0];
  const host = hostPort.replace(/^\[|\]$/g, '').split(':')[0].toLowerCase();
  return LOCAL_DB_HOSTS.has(host);
}

export function maskSecret(value: string, category: SecretCategory): string {
  if (category === 'browser-sdk') {
    return 'dangerouslyAllowBrowser: true';
  }
  if (category === 'private-key') {
    return '-----BEGIN PRIVATE KEY-----... (redacted)';
  }
  if (category === 'database-url') {
    return value.replace(/:\/\/([^:/\s]+):([^@\s]+)@/, '://$1:****@');
  }
  if (value.length <= 12) {
    return `${value.slice(0, 3)}...${value.slice(-2)}`;
  }
  return `${value.slice(0, 7)}...${value.slice(-4)}`;
}

export const DETECTION_RULES: DetectionRule[] = [
  // --- AI & Indie Stack ---
  {
    id: 'openai-project',
    provider: 'OpenAI',
    category: 'api-key',
    pattern: /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}\b/g,
    stripPrefix: 'sk-proj-',
    minEntropy: 3.3,
  },
  {
    id: 'openai-legacy',
    provider: 'OpenAI',
    category: 'api-key',
    pattern: /\bsk-(?!proj-|svcacct-|admin-|ant-|or-v1-|live_)[A-Za-z0-9]{40,}\b/g,
    stripPrefix: 'sk-',
    minEntropy: 0,
    validate: (val) => {
      const payload = val.slice(3);
      return payload.includes('T3BlbkFJ') || (payload.length >= 48 && shannonEntropy(payload) >= 3.8);
    },
  },
  {
    id: 'anthropic-key',
    provider: 'Anthropic',
    category: 'api-key',
    pattern: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
    stripPrefix: 'sk-ant-',
    minEntropy: 3.3,
  },
  {
    id: 'openrouter-key',
    provider: 'OpenRouter',
    category: 'api-key',
    pattern: /\bsk-or-v1-[A-Za-z0-9]{32,}\b/g,
    stripPrefix: 'sk-or-v1-',
    minEntropy: 3.0,
  },
  {
    id: 'groq-key',
    provider: 'Groq',
    category: 'api-key',
    pattern: /\bgsk_[A-Za-z0-9]{20,}\b/g,
    stripPrefix: 'gsk_',
    minEntropy: 3.3,
  },
  {
    id: 'replicate-key',
    provider: 'Replicate',
    category: 'api-key',
    pattern: /\br8_[A-Za-z0-9]{20,}\b/g,
    stripPrefix: 'r8_',
    minEntropy: 3.3,
  },
  {
    id: 'huggingface-key',
    provider: 'Hugging Face',
    category: 'api-key',
    pattern: /\bhf_[A-Za-z0-9]{20,}\b/g,
    stripPrefix: 'hf_',
    minEntropy: 3.3,
  },
  {
    id: 'resend-key',
    provider: 'Resend',
    category: 'api-key',
    pattern: /\bre_[A-Za-z0-9_]{20,}\b/g,
    stripPrefix: 're_',
    minEntropy: 3.3,
  },
  {
    id: 'perplexity-key',
    provider: 'Perplexity',
    category: 'api-key',
    pattern: /\bpplx-[A-Za-z0-9]{20,}\b/g,
    stripPrefix: 'pplx-',
    minEntropy: 3.3,
  },
  {
    id: 'xai-key',
    provider: 'xAI',
    category: 'api-key',
    pattern: /\bxai-[A-Za-z0-9]{20,}\b/g,
    stripPrefix: 'xai-',
    minEntropy: 3.3,
  },
  {
    id: 'supabase-secret',
    provider: 'Supabase',
    category: 'api-key',
    pattern: /\b(?:sbp_[a-fA-F0-9]{20,}|sb_secret_[A-Za-z0-9_-]{20,})\b/g,
    stripPrefix: 'sb_secret_',
    minEntropy: 3.0,
  },
  {
    id: 'supabase-publishable',
    provider: 'Supabase',
    category: 'api-key',
    pattern: /\bsb_publishable_[A-Za-z0-9_-]{20,}\b/g,
    stripPrefix: 'sb_publishable_',
    minEntropy: 3.0,
    publicAmbiguous: true,
  },

  // --- Cloud, Payments & Dev ---
  {
    id: 'github-token',
    provider: 'GitHub',
    category: 'api-key',
    pattern: /\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|ghs_[A-Za-z0-9]{20,})\b/g,
    stripPrefix: 'github_pat_',
    minEntropy: 3.2,
  },
  {
    id: 'aws-access-key',
    provider: 'AWS',
    category: 'api-key',
    pattern: /\bAKIA[0-9A-Z]{16}\b/g,
    stripPrefix: 'AKIA',
    minEntropy: 2.8,
  },
  {
    id: 'stripe-live',
    provider: 'Stripe',
    category: 'api-key',
    pattern: /\b(?:sk_live_|rk_live_|whsec_)[A-Za-z0-9]{16,}\b/g,
    stripPrefix: 'sk_live_',
    minEntropy: 3.2,
  },
  {
    id: 'sendgrid-key',
    provider: 'SendGrid',
    category: 'api-key',
    pattern: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/g,
    stripPrefix: 'SG.',
    minEntropy: 3.3,
  },
  {
    id: 'slack-token',
    provider: 'Slack',
    category: 'api-key',
    pattern: /\bxox[bp]-[A-Za-z0-9-]{20,}\b/g,
    stripPrefix: 'xoxb-',
    minEntropy: 3.0,
  },
  {
    id: 'google-api-key',
    provider: 'Google',
    category: 'api-key',
    pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    stripPrefix: 'AIza',
    minEntropy: 3.3,
    publicAmbiguous: true,
  },

  // --- Database URLs ---
  {
    id: 'database-url',
    provider: 'Database',
    category: 'database-url',
    pattern: /\b(?:postgresql|postgres|mongodb\+srv|mongodb|mysql|rediss|redis):\/\/[^/\s:@'"]+:[^/\s@'"]+@[^\s'"<>]+/g,
    minEntropy: 0,
    validate: (val) => !isLocalDatabaseUrl(val),
  },

  // --- Private Key Blocks (multi-line or escaped \n) ---
  {
    id: 'private-key-block',
    provider: 'Private Key',
    category: 'private-key',
    pattern: /-----BEGIN (?:RSA |OPENSSH |EC |DSA |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----(?:\\n|\r?\n)[A-Za-z0-9+/=\\\r\n]{24,}/g,
    minEntropy: 0,
  },

  // --- Browser SDK Footgun ---
  {
    id: 'browser-sdk-danger',
    provider: 'Browser SDK',
    category: 'browser-sdk',
    pattern: /\bdangerouslyAllowBrowser\s*:\s*true\b/g,
    minEntropy: 0,
  },
];