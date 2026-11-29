import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { GitFileStatus } from '../src/core/types';
import {
  isBinaryBuffer,
  MAX_FILE_BYTES,
  scanContent,
  shouldSkipPath,
} from '../src/core/scanner';

const IGNORED_CLEAN_GIT: GitFileStatus = {
  isGitRepo: true,
  isIgnored: true,
  isStaged: false,
  inHead: false,
  inRemote: false,
  hadPriorEnvHistory: false,
  isLatestCommitHead: false,
};

const FAKE_OPENAI = 'sk-proj-' + 'K9mP2xQ7vL4nR8wT1zB5cF3hJ6yD0sA2eG9uM4kN';
const FAKE_ANTHROPIC = 'sk-ant-' + 'api03-Q8wE2rT5yU9iO3pA6sD1fG4hJ7kL0zX9cV2bN5m';
const FAKE_GOOGLE = 'AIza' + 'SyD8kL2mP9qR4tV7wX1zB5cF3hJ6nM0sA2e';
const FAKE_GOOGLE_TRAILING_DASH = 'AIza' + 'SyD8kL2mP9qR4tV7wX1zB5cF3hJ6nM0sA2-';
const FAKE_BROWSER_FLAG = 'dangerouslyAllow' + 'Browser: true';

describe('API Seatbelt core scanner', () => {
  it('catches hardcoded OpenAI key in source code as High and strips rawValue', () => {
    const findings = scanContent({
      filePath: 'src/app.ts',
      content: `const apiKey = "${FAKE_OPENAI}";\n`,
    });
    assert.equal(findings.length, 1);
    assert.equal(findings[0].risk, 'high');
    assert.equal(findings[0].provider, 'OpenAI');
    assert.equal(findings[0].maskedValue, 'sk-proj...M4kN');
    assert.equal('rawValue' in findings[0], false);
  });

  it('marks private key inside an ignored, never-committed .env as Safe', () => {
    const findings = scanContent({
      filePath: '.env',
      content: `ANTHROPIC_API_KEY=${FAKE_ANTHROPIC}\n`,
      gitStatus: IGNORED_CLEAN_GIT,
    });
    assert.equal(findings.length, 1);
    assert.equal(findings[0].risk, 'safe');
  });

  it('flags NEXT_PUBLIC_ private key as Critical even inside an ignored .env.local', () => {
    const findings = scanContent({
      filePath: '.env.local',
      content: `NEXT_PUBLIC_OPENAI_KEY=${FAKE_OPENAI}\n`,
      gitStatus: IGNORED_CLEAN_GIT,
    });
    assert.equal(findings.length, 1);
    assert.equal(findings[0].risk, 'critical');
  });

  it('flags browser SDK danger option as Critical', () => {
    const findings = scanContent({
      filePath: 'src/chat.ts',
      content: `const client = new OpenAI({ apiKey: key, ${FAKE_BROWSER_FLAG} });\n`,
    });
    assert.equal(findings.length, 1);
    assert.equal(findings[0].risk, 'critical');
    assert.equal(findings[0].category, 'browser-sdk');
  });

  it('treats AIza key as Medium in frontend code, but High for backend Gemini', () => {
    const frontend = scanContent({
      filePath: 'client/src/firebase.ts',
      content: `export const firebaseConfig = { apiKey: "${FAKE_GOOGLE}" };\n`,
    });
    assert.equal(frontend.length, 1);
    assert.equal(frontend[0].risk, 'medium');

    const backend = scanContent({
      filePath: 'server.ts',
      content: `const GEMINI_API_KEY = "${FAKE_GOOGLE}";\n`,
    });
    assert.equal(backend.length, 1);
    assert.equal(backend[0].risk, 'high');
  });

  it('catches AIza keys that end with a hyphen (-)', () => {
    const findings = scanContent({
      filePath: 'server.ts',
      content: `const GEMINI_API_KEY = "${FAKE_GOOGLE_TRAILING_DASH}";\n`,
    });
    assert.equal(findings.length, 1);
    assert.equal(findings[0].risk, 'high');
  });

  it('ignores placeholder keys and localhost/IPv6/backtick database URLs', () => {
    const findings = scanContent({
      filePath: 'README.md',
      content: [
        'OPENAI_API_KEY=sk-proj-your_key_here_example_1234567890abcdef',
        'DATABASE_URL=postgres://admin:secretpass@localhost:5432/devdb',
        'Use `redis://default:pass@localhost` in local dev.',
        'IPv6 local: postgres://admin:pass@[::1]:5432/devdb',
      ].join('\n'),
    });
    assert.equal(findings.length, 0);
  });

  it('catches real DB password even when the hostname contains "example"', () => {
    const dbUrl = 'postgresql://admin:' + 'RealPass99!@my-example-app.supabase.co/prod';
    const findings = scanContent({
      filePath: 'src/db.ts',
      content: `const url = "${dbUrl}";\n`,
    });
    assert.equal(findings.length, 1);
    assert.equal(findings[0].risk, 'high');
    assert.ok(findings[0].maskedValue.includes(':****@'));
    assert.ok(!findings[0].maskedValue.includes('RealPass99!'));
  });

  it('ignores DB URL when the password itself is a placeholder', () => {
    const findings = scanContent({
      filePath: '.env.example',
      content: `DATABASE_URL=postgresql://admin:your_pass_here@ep-cool-123.neon.tech:5432/prod\n`,
    });
    assert.equal(findings.length, 0);
  });

  it('catches the git rm --cached .env trap as Critical (never Safe)', () => {
    const findings = scanContent({
      filePath: '.env',
      content: `OPENAI_API_KEY=${FAKE_OPENAI}\n`,
      gitStatus: {
        ...IGNORED_CLEAN_GIT,
        hadPriorEnvHistory: true,
      },
    });
    assert.equal(findings.length, 1);
    assert.equal(findings[0].risk, 'critical');
  });

  it('escalates pushed keys to Emergency', () => {
    const findings = scanContent({
      filePath: 'src/app.ts',
      content: `const key = "${FAKE_OPENAI}";\n`,
      gitStatus: {
        ...IGNORED_CLEAN_GIT,
        isIgnored: false,
        inHead: true,
        inRemote: true,
      },
    });
    assert.equal(findings.length, 1);
    assert.equal(findings[0].risk, 'emergency');
  });

  it('skips node_modules, dist, and Windows-cased Build/Dist folders', () => {
    assert.equal(shouldSkipPath('node_modules/openai/index.js'), true);
    assert.equal(shouldSkipPath('dist/bundle.js'), true);
    assert.equal(shouldSkipPath('Dist/bundle.js'), true);
    assert.equal(shouldSkipPath('Build/app.js'), true);
    assert.equal(shouldSkipPath('src/index.ts'), false);
  });

  it('ignores ordinary re_* identifiers while still catching real Resend API keys', () => {
    const safeFindings = scanContent({
      filePath: 'src/auth.ts',
      content: 'function re_validate_user_session(re_compute_cache_key: string) {}\n',
    });
    assert.equal(safeFindings.length, 0);

    const realKey = 're_' + 'K9mP2xQ7_' + 'vL4nR8wT1zB5cF3hJ6yD0sA2';
    const leakFindings = scanContent({
      filePath: 'src/email.ts',
      content: `const resendKey = "${realKey}";\n`,
    });
    assert.equal(leakFindings.length, 1);
    assert.equal(leakFindings[0].provider, 'Resend');
    assert.equal(leakFindings[0].risk, 'high');
  });

  it('catches and masks password-only Redis URLs without a username', () => {
    const redisUrl = 'rediss://' + ':SuperSecret99!@redis-prod.upstash.io:6379';
    const expectedMasked = 'rediss://' + ':****@redis-prod.upstash.io:6379';
    const findings = scanContent({
      filePath: 'src/cache.ts',
      content: `const url = "${redisUrl}";`,
    });
    assert.equal(findings.length, 1);
    assert.equal(findings[0].risk, 'high');
    assert.equal(findings[0].maskedValue, expectedMasked);
    assert.ok(!findings[0].maskedValue.includes('SuperSecret99!'));
  });

  it('keeps client/.env GOOGLE_API_KEY blocking and Emergency-eligible (not downgraded to medium)', () => {
    const staged = scanContent({
      filePath: 'client/.env',
      content: `GOOGLE_API_KEY=${FAKE_GOOGLE}\n`,
      gitStatus: { ...IGNORED_CLEAN_GIT, isIgnored: false, isStaged: true },
    });
    assert.equal(staged.length, 1);
    assert.equal(staged[0].risk, 'high');
    assert.ok(staged[0].message.includes('git reset -- "client/.env"'));

    const pushed = scanContent({
      filePath: 'client/.env',
      content: `GOOGLE_API_KEY=${FAKE_GOOGLE}\n`,
      gitStatus: { ...IGNORED_CLEAN_GIT, isIgnored: false, inHead: true, inRemote: true },
    });
    assert.equal(pushed.length, 1);
    assert.equal(pushed[0].risk, 'emergency');
  });

  it('ignores browser SDK danger option inside Markdown docs', () => {
    const findings = scanContent({
      filePath: 'README.md',
      content: `Catches \`${FAKE_BROWSER_FLAG}\` inside your app.\n`,
    });
    assert.equal(findings.length, 0);
  });

  it('marks pre-git-init .env files Safe once covered by .gitignore', () => {
    const unignored = scanContent({
      filePath: '.env',
      content: `OPENAI_API_KEY=${FAKE_OPENAI}\n`,
      gitStatus: { ...IGNORED_CLEAN_GIT, isGitRepo: false, isIgnored: false },
    });
    assert.equal(unignored.length, 1);
    assert.equal(unignored[0].risk, 'high');

    const ignored = scanContent({
      filePath: '.env',
      content: `OPENAI_API_KEY=${FAKE_OPENAI}\n`,
      gitStatus: { ...IGNORED_CLEAN_GIT, isGitRepo: false, isIgnored: true },
    });
    assert.equal(ignored.length, 1);
    assert.equal(ignored[0].risk, 'safe');
  });

  it('scans a 500 KB single-line minified JS file in under 250 ms', () => {
    const filler = 'var a=1;function f(x){return x+1;}'.repeat(15000);
    const content = `${filler}const k="${FAKE_OPENAI}";`;
    const start = performance.now();
    const findings = scanContent({ filePath: 'src/minified.js', content });
    const elapsedMs = performance.now() - start;

    assert.equal(findings.length, 1);
    assert.equal(findings[0].provider, 'OpenAI');
    assert.ok(elapsedMs < 250, `Expected <250ms, took ${elapsedMs.toFixed(1)}ms`);
  });

  it('skips strings exceeding MAX_FILE_BYTES without running regexes', () => {
    const huge = 'a'.repeat(MAX_FILE_BYTES) + FAKE_OPENAI;
    const findings = scanContent({ filePath: 'src/huge.txt', content: huge });
    assert.equal(findings.length, 0);
  });

  it('detects binary buffers via null bytes and passes plain UTF-8 text', () => {
    const binary = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x00, 0x0a]);
    const text = Buffer.from(`OPENAI_API_KEY=${FAKE_OPENAI}\n`, 'utf8');
    assert.equal(isBinaryBuffer(binary), true);
    assert.equal(isBinaryBuffer(text), false);
  });

  it('catches single-line escaped \\n PEM private keys in config files', () => {
    const pem =
      'PRIVATE_KEY="-----BEGIN ' +
      'PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7"';
    const findings = scanContent({ filePath: 'src/auth.ts', content: pem });
    assert.equal(findings.length, 1);
    assert.equal(findings[0].category, 'private-key');
    assert.equal(findings[0].maskedValue, '-----BEGIN PRIVATE KEY-----... (redacted)');
  });

  it('handles Windows backslash paths with spaces cleanly', () => {
    const findings = scanContent({
      filePath: 'My App\\Client Src\\public\\config.ts',
      content: `const k = "${FAKE_OPENAI}";\n`,
    });
    assert.equal(findings.length, 1);
    assert.equal(findings[0].risk, 'critical');
  });

  it('keeps sb_publishable_ keys Medium in standard .ts files and Safe in ignored .env', () => {
    const pubKey = 'sb_publishable_' + 'K9mP2xQ7vL4nR8wT1zB5cF3h';
    const tsFile = scanContent({
      filePath: 'src/lib/supabase.ts',
      content: `export const supabaseKey = "${pubKey}";\n`,
    });
    assert.equal(tsFile.length, 1);
    assert.equal(tsFile[0].risk, 'medium');

    const envFile = scanContent({
      filePath: '.env',
      content: `SUPABASE_PUBLISHABLE_KEY=${pubKey}\n`,
      gitStatus: IGNORED_CLEAN_GIT,
    });
    assert.equal(envFile.length, 1);
    assert.equal(envFile[0].risk, 'safe');
  });

  it('catches DB URLs whose raw password contains ? or #', () => {
    const dbUrl = 'postgresql://admin:' + 'Raw?Pass#99!@db.supabase.co:5432/prod';
    const findings = scanContent({
      filePath: 'src/db.ts',
      content: `const url = "${dbUrl}";\n`,
    });
    assert.equal(findings.length, 1);
    assert.equal(findings[0].risk, 'high');
    assert.ok(!findings[0].maskedValue.includes('Raw?Pass#99!'));
  });

  it('advises git rm --cached --amend when a .env file is committed in latest HEAD', () => {
    const findings = scanContent({
      filePath: '.env',
      content: `OPENAI_API_KEY=${FAKE_OPENAI}\n`,
      gitStatus: {
        ...IGNORED_CLEAN_GIT,
        isIgnored: false,
        inHead: true,
        isLatestCommitHead: true,
      },
    });
    assert.equal(findings.length, 1);
    assert.equal(findings[0].risk, 'critical');
    assert.ok(
      findings[0].message.includes('git rm --cached ".env" && git commit --amend --no-edit')
    );
  });
});