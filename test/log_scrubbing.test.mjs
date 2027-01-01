import test from 'node:test';
import assert from 'node:assert/strict';
import { WeondClient, scrubSecrets } from '../src/client.mjs';
import { TOOLS } from '../src/server.mjs';

test('getDeploymentLogs and getRuntimeLogs scrub secrets before returning to LLM context', async () => {
  const token = 'weond_pat_supersecret1234567890';
  const mockFetch = async (url) => {
    if (String(url).endsWith('/req')) {
      return new Response(
        JSON.stringify({
          data: {
            deploymentLogs: {
              logs: [
                {
                  id: '1',
                  stream: 'stderr',
                  message: `Failed connecting to postgres://admin:TopSecretDBPass@db.internal:5432/prod with ${token}`,
                  createdAt: '2026-12-06T00:00:00Z',
                },
              ],
            },
          },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    return new Response(
      JSON.stringify({
        logs: [
          {
            timestamp: '2026-12-06T00:00:00Z',
            message: 'Auth header Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig failed on redis://user:RedisPass99@cache:6379',
          },
        ],
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  };

  const client = new WeondClient({
    apiUrl: 'https://api.weond.com',
    token,
    fetchImpl: mockFetch,
  });

  const buildLogs = await client.getDeploymentLogs('dep-123', 10);
  assert.equal(buildLogs.length, 1);
  assert.ok(!buildLogs[0].message.includes('TopSecretDBPass'), 'DB password must be scrubbed from deployment logs');
  assert.ok(!buildLogs[0].message.includes(token), 'PAT must be scrubbed from deployment logs');
  assert.ok(buildLogs[0].message.includes('[redacted]'));

  const runtimeLogs = await client.getRuntimeLogs('dep-123', { limit: 10 });
  assert.equal(runtimeLogs.logs.length, 1);
  assert.ok(!runtimeLogs.logs[0].message.includes('RedisPass99'), 'Redis password must be scrubbed from runtime logs');
  assert.ok(!runtimeLogs.logs[0].message.includes('eyJhbGciOiJIUzI1NiJ9'), 'Bearer token must be scrubbed from runtime logs');
});

test('scrubs newer Weond secrets, JWTs, PEM keys, cookies, nested runtime metadata, and domain/cron lastError', async () => {
  const jwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
  const draftSecret = 'wdm_live_secret_987654321';
  const gateToken = 'weond_gate_secret_abcdef1234';
  const pemKey = '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----';

  const mockFetch = async (url, init) => {
    if (String(url).includes('/logs/runtime')) {
      return new Response(
        JSON.stringify({
          logs: [
            {
              text: `cookie __weond_draft=signed_cookie_val x-weond-protection-bypass: bypass_val ${draftSecret} ${gateToken}`,
              stderr: `jwt=${jwt}`,
              metadata: { nested: pemKey },
            },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    const body = JSON.parse(init.body);
    if (body.operationName === 'WorkspaceCatalog') {
      return new Response(
        JSON.stringify({
          data: {
            catalog: {
              domains: [
                {
                  id: 'dom-1',
                  projectId: 'proj-1',
                  hostname: 'app.example.com',
                  lastError: `TLS check failed using https://ops:superpass@dns.internal/check (${draftSecret})`,
                },
              ],
            },
          },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    if (body.operationName === 'CronJobs') {
      return new Response(
        JSON.stringify({
          data: {
            cronJobs: [
              {
                id: 'cron-1',
                projectId: 'proj-1',
                name: 'nightly',
                lastError: `401 with weond_session=sess_secret_xyz and ${jwt}`,
              },
            ],
          },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    throw new Error(`Unexpected call: ${url}`);
  };

  const client = new WeondClient({
    apiUrl: 'https://api.weond.com',
    token: 'weond_pat_clienttok1234',
    fetchImpl: mockFetch,
  });

  await assert.rejects(
    () => client.getRuntimeLogs('dep-1', { since: '2026-12-21' }),
    /RFC3339/i
  );

  const runtime = await client.getRuntimeLogs('dep-1', { limit: 10, since: '2026-12-21T10:00:00Z' });
  const entry = runtime.logs[0];
  assert.ok(!entry.text.includes('signed_cookie_val'));
  assert.ok(!entry.text.includes('bypass_val'));
  assert.ok(!entry.text.includes(draftSecret));
  assert.ok(!entry.text.includes(gateToken));
  assert.ok(!entry.stderr.includes('eyJhbGciOi'));
  assert.ok(!entry.metadata.nested.includes('MIIEvQIBADAN'));

  const domains = await client.listDomains('ws-1');
  assert.ok(!domains[0].lastError.includes('superpass'));
  assert.ok(!domains[0].lastError.includes(draftSecret));

  const crons = await client.listCronJobs('proj-1');
  assert.ok(!crons[0].lastError.includes('sess_secret_xyz'));
  assert.ok(!crons[0].lastError.includes('eyJhbGciOi'));
});

test('keeps ordinary log text that only resembles a credential', () => {
  for (const line of [
    'Error: cannot find module core_js/store_utils',
    'GET /share_link2 200 at pre_deploy_step_12',
    'running task_test_42_integration',
    'Basic authentication failed, see basic usage',
    'Bearer token is missing',
  ]) {
    assert.equal(scrubSecrets(line), line);
  }
});

test('scrubs credentials in every common position', () => {
  // Assembled from two parts, so that secret scanners do not report this file.
  for (const [before, prefix, rest, after] of [
    ['key=', 're_', '9xKpQ2mZ_abc', ''],
    ['https://x.test/?k=%20', 'ghp_', 'Abc123', ''],
    ['STRIPE=', 'sk_live_', '4eC39HqLyjWD', ''],
    ['Authorization: Bearer ', 'abcd', 'efgh', ''],
    ['{"authorization":"Basic ', 'dXNl', 'cjpw', '"}'],
    ['sent Basic ', 'dXNl', 'cjpwYXNz', ' upstream'],
    ['curl -H "bearer ', 'a1b2', 'c3d4', '"'],
    ['hook /api/hooks/deploy/', 'wdh_', '0123456789abcdef', ''],
  ]) {
    const scrubbed = scrubSecrets(before + prefix + rest + after);
    assert.ok(!scrubbed.includes(rest), scrubbed);
  }
});

test('marks tools that read, change, or destroy', () => {
  const hints = Object.fromEntries(TOOLS.map((tool) => [tool.name, tool.annotations]));
  assert.deepEqual(hints.weond_get_runtime_logs, { readOnlyHint: true, destructiveHint: false });
  assert.deepEqual(hints.weond_queue_deployment, { readOnlyHint: false, destructiveHint: false });
  assert.deepEqual(hints.weond_delete_project, { readOnlyHint: false, destructiveHint: true });
  for (const [name, { destructiveHint }] of Object.entries(hints)) {
    if (/delete|unbind|cancel|close|rollback/.test(name)) assert.ok(destructiveHint, name);
  }
});

test('the answer of a change hides secrets too', async () => {
  const { runOperation } = await import('../src/operations.mjs');
  const client = {
    request: async () => ({ note: 'postgres://user:TopSecretDBPass@db.example/app' }),
    scrubValue: (value) => JSON.parse(scrubSecrets(JSON.stringify(value))),
  };
  const change = { id: 'demo set', kind: 'change', params: [], request: { method: 'POST', path: '/demo' }, answer: 'note' };
  const seen = JSON.stringify(await runOperation(client, change));
  assert.ok(seen.includes('db.example'), seen);
  assert.ok(!seen.includes('TopSecretDBPass'), seen);
});
