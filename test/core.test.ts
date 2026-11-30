import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { GitFileStatus } from '../src/core/types';
import {
  decodeTextBuffer,
  isBinaryBuffer,
  MAX_FILE_BYTES,
  scanContent,
  shouldSkipPath,
} from '../src/core/scanner';

const IGNORED_CLEAN_GIT: GitFileStatus = {
  isGitRepo: true,
  isIgnored: true,
  isStaged: false,
  isTracked: false,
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

  it('handles root-level api/, components/, and monorepo client/ paths for AIza keys', () => {
    const vercelRoute = scanContent({
      filePath: 'api/chat.tsx',
      content: `const key = "${FAKE_GOOGLE}";\n`,
    });
    assert.equal(vercelRoute.length, 1);
    assert.equal(vercelRoute[0].risk, 'high');

    const rootComponent = scanContent({
      filePath: 'components/Map.ts',
      content: `const key = "${FAKE_GOOGLE}";\n`,
    });
    assert.equal(rootComponent.length, 1);
    assert.equal(rootComponent[0].risk, 'medium');

    const monorepoClient = scanContent({
      filePath: 'apps/web/client/firebase.ts',
      content: `const key = "${FAKE_GOOGLE}";\n`,
    });
    assert.equal(monorepoClient.length, 1);
    assert.equal(monorepoClient[0].risk, 'medium');
  });

  it('catches AIza keys that end with a hyphen (-)', () => {
    const findings = scanContent({
      filePath: 'server.ts',
      content: `const GEMINI_API_KEY = "${FAKE_GOOGLE_TRAILING_DASH}";\n`,
    });
    assert.equal(findings.length, 1);
    assert.equal(findings[0].risk, 'high');
  });

  it('ignores placeholder keys and localhost/IPv6/backtick/punctuated database URLs', () => {
    const findings = scanContent({
      filePath: 'README.md',
      content: [
        'OPENAI_API_KEY=sk-proj-your_key_here_example_1234567890abcdef',
        'DATABASE_URL=postgres://admin:secretpass@localhost:5432/devdb',
        'Use `redis://default:pass@localhost` in local dev.',
        'IPv6 local: postgres://admin:pass@[::1]:5432/devdb',
        'Sentence end: postgres://dev:mySecret99@localhost.',
        'Comma list: redis://:mySecret99@127.0.0.1, postgres://dev:mySecret99@localhost;',
      ].join('\n'),
    });
    assert.equal(findings.length, 0);
  });

  it('catches real DB password even when the hostname contains "example" or ends with punctuation', () => {
    const dbUrl = 'postgresql://admin:' + 'RealPass99!@my-example-app.supabase.co/prod';
    const findings = scanContent({
      filePath: 'src/db.ts',
      content: `const url = ${dbUrl};\n`,
    });
    assert.equal(findings.length, 1);
    assert.equal(findings[0].risk, 'high');
    assert.ok(findings[0].maskedValue.includes(':****@'));
    assert.ok(!findings[0].maskedValue.includes('RealPass99!'));
    assert.ok(!findings[0].maskedValue.endsWith(';'));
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
    assert.ok(staged[0].message.includes('git rm --cached -- "client/.env"'));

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

  it('scopes NEXT_PUBLIC_ check to the current assignment in single-line JSON', () => {
    const content = `{"NEXT_PUBLIC_APP_URL":"https://example.com","OPENAI_API_KEY":"${FAKE_OPENAI}"}`;
    const findings = scanContent({ filePath: 'config.json', content });
    assert.equal(findings.length, 1);
    assert.equal(findings[0].risk, 'high');
    assert.equal(findings[0].isFrontendTrap, false);
  });

  it('skips strings exceeding MAX_FILE_BYTES without running regexes', () => {
    const huge = 'a'.repeat(MAX_FILE_BYTES) + FAKE_OPENAI;
    const findings = scanContent({ filePath: 'src/huge.txt', content: huge });
    assert.equal(findings.length, 0);
  });

  it('detects binary buffers while decoding UTF-8, UTF-16 LE, and UTF-16 BE text buffers', () => {
    const binary = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x00, 0x0a]);
    assert.equal(isBinaryBuffer(binary), true);
    assert.equal(decodeTextBuffer(binary), null);

    const rawText = `OPENAI_API_KEY=${FAKE_OPENAI}\n`;
    const utf8 = Buffer.from(rawText, 'utf8');
    assert.equal(isBinaryBuffer(utf8), false);
    assert.equal(decodeTextBuffer(utf8), rawText);

    // PowerShell 5.1 redirection creates UTF-16 LE with FF FE BOM
    const utf16le = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(rawText, 'utf16le')]);
    assert.equal(isBinaryBuffer(utf16le), false);
    const decodedLe = decodeTextBuffer(utf16le);
    assert.equal(decodedLe, rawText);
    const leFindings = scanContent({ filePath: '.env', content: decodedLe ?? '' });
    assert.equal(leFindings.length, 1);
    assert.equal(leFindings[0].provider, 'OpenAI');

    // UTF-16 BE with FE FF BOM
    const beBody = Buffer.from(rawText, 'utf16le');
    for (let i = 0; i < beBody.length; i += 2) {
      const tmp = beBody[i];
      beBody[i] = beBody[i + 1];
      beBody[i + 1] = tmp;
    }
    const utf16be = Buffer.concat([Buffer.from([0xfe, 0xff]), beBody]);
    assert.equal(isBinaryBuffer(utf16be), false);
    assert.equal(decodeTextBuffer(utf16be), rawText);
  });

  it('catches single-line escaped \\n/\\r\\n, encrypted PEM, and headered PGP private keys', () => {
    const escapedPem =
      'PRIVATE_KEY="-----BEGIN ' +
      'PRIVATE KEY-----\\r\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7"';
    const f1 = scanContent({ filePath: 'src/auth.ts', content: escapedPem });
    assert.equal(f1.length, 1);
    assert.equal(f1[0].category, 'private-key');

    const encryptedPem = [
      '-----BEGIN ' + 'RSA PRIVATE KEY-----',
      'Proc-Type: 4,ENCRYPTED',
      'DEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF',
      '',
      'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7',
    ].join('\n');
    const f2 = scanContent({ filePath: 'keys/id.pem', content: encryptedPem });
    assert.equal(f2.length, 1);
    assert.equal(f2[0].category, 'private-key');

    const pgpKey = [
      '-----BEGIN ' + 'PGP PRIVATE KEY BLOCK-----',
      'Version: GnuPG v2',
      'Comment: local test',
      '',
      'lQOYBGJ9zQ8BCADW3k8mP2xQ7vL4nR8wT1zB5cF3hJ6yD0sA2eG9u',
    ].join('\n');
    const f3 = scanContent({ filePath: 'keys/signing.asc', content: pgpKey });
    assert.equal(f3.length, 1);
    assert.equal(f3[0].category, 'private-key');
  });

  it('handles Windows backslash paths with spaces cleanly', () => {
    const findings = scanContent({
      filePath: 'My App\\Client Src\\public\\config.ts',
      content: `const k = "${FAKE_OPENAI}";\n`,
    });
    assert.equal(findings.length, 1);
    assert.equal(findings[0].risk, 'critical');
  });

  it('keeps sb_publishable_ keys Medium with accurate wording and Safe in ignored .env', () => {
    const pubKey = 'sb_publishable_' + 'K9mP2xQ7vL4nR8wT1zB5cF3h';
    const backendScript = scanContent({
      filePath: 'scripts/seed.ts',
      content: `const supabaseKey = "${pubKey}";\n`,
    });
    assert.equal(backendScript.length, 1);
    assert.equal(backendScript[0].risk, 'medium');
    assert.ok(!backendScript[0].message.includes('in frontend code'));

    const envFile = scanContent({
      filePath: '.env',
      content: `SUPABASE_PUBLISHABLE_KEY=${pubKey}\n`,
      gitStatus: IGNORED_CLEAN_GIT,
    });
    assert.equal(envFile.length, 1);
    assert.equal(envFile[0].risk, 'safe');
  });

  it('returns findings sorted by line and column regardless of rule order', () => {
    const content = [
      `const c = new OpenAI({ ${FAKE_BROWSER_FLAG} });`,
      `const k = "${FAKE_OPENAI}";`,
    ].join('\n');
    const findings = scanContent({ filePath: 'src/chat.ts', content });
    assert.equal(findings.length, 2);
    assert.equal(findings[0].line, 1);
    assert.equal(findings[1].line, 2);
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

  it('ignores template-variable database URLs in docker-compose and CI configs', () => {
    const findings = scanContent({
      filePath: 'docker-compose.yml',
      content: [
        'DATABASE_URL: postgres://admin:mySecret99@${DB_HOST}:5432/app',
        'REDIS_URL: redis://:mySecret99@$REDIS_HOST:6379',
        'STAGING_DB: postgresql://admin:mySecret99@db-${ENV}.internal:5432/app',
      ].join('\n'),
    });
    assert.equal(findings.length, 0);
  });

  it('catches indented PEM and encrypted PEM keys inside YAML files', () => {
    const yaml = [
      'services:',
      '  api:',
      '    environment:',
      '      PRIVATE_KEY: |',
      '        -----BEGIN ' + 'RSA PRIVATE KEY-----',
      '        Proc-Type: 4,ENCRYPTED',
      '        DEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF',
      '        ',
      '        MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7',
    ].join('\n');
    const findings = scanContent({ filePath: 'docker-compose.yml', content: yaml });
    assert.equal(findings.length, 1);
    assert.equal(findings[0].category, 'private-key');
  });

  it('handles Prettier-wrapped NEXT_PUBLIC_ and GEMINI_ assignments without bleeding across .env lines', () => {
    const wrappedFrontend = scanContent({
      filePath: 'src/config.ts',
      content: `const NEXT_PUBLIC_OPENAI_KEY =\n  "${FAKE_OPENAI}";\n`,
    });
    assert.equal(wrappedFrontend.length, 1);
    assert.equal(wrappedFrontend[0].risk, 'critical');

    const wrappedGemini = scanContent({
      filePath: 'src/components/Chat.tsx',
      content: `const GEMINI_API_KEY =\n  "${FAKE_GOOGLE}";\n`,
    });
    assert.equal(wrappedGemini.length, 1);
    assert.equal(wrappedGemini[0].risk, 'high');

    const envLines = scanContent({
      filePath: '.env',
      content: `NEXT_PUBLIC_APP_URL=https://example.com\nOPENAI_API_KEY=${FAKE_OPENAI}\n`,
      gitStatus: IGNORED_CLEAN_GIT,
    });
    assert.equal(envLines.length, 1);
    assert.equal(envLines[0].risk, 'safe');
  });
  
  it('flags an already-tracked .env file as High even when listed in .gitignore', () => {
    const findings = scanContent({
      filePath: '.env',
      content: `OPENAI_API_KEY=${FAKE_OPENAI}\n`,
      gitStatus: {
        ...IGNORED_CLEAN_GIT,
        isTracked: true,
      },
    });
    assert.equal(findings.length, 1);
    assert.equal(findings[0].risk, 'high');
    assert.ok(findings[0].message.includes('git rm --cached -- ".env"'));
  });

  it('ignores $VAR shell passwords in DB URLs while still catching real passwords containing $', () => {
    const templateFindings = scanContent({
      filePath: 'docker-compose.yml',
      content: 'DATABASE_URL: postgres://admin:$DB_PASS@prod.db.example.com:5432/app\n',
    });
    assert.equal(templateFindings.length, 0);

    const realDbUrl = 'postgres://admin:' + 'Pa$sword99!@prod.supabase.co:5432/app';
    const realFindings = scanContent({
      filePath: 'src/db.ts',
      content: `const url = "${realDbUrl}";\n`,
    });
    assert.equal(realFindings.length, 1);
    assert.equal(realFindings[0].risk, 'high');
  });
  
  it('gives prefix-removal advice for public-prefixed AIza keys already inside an ignored .env', () => {
    const findings = scanContent({
      filePath: '.env.local',
      content: `NEXT_PUBLIC_GOOGLE_API_KEY=${FAKE_GOOGLE}\n`,
      gitStatus: IGNORED_CLEAN_GIT,
    });
    assert.equal(findings.length, 1);
    assert.equal(findings[0].risk, 'medium');
    assert.ok(findings[0].message.includes('remove the public prefix'));
  });
});