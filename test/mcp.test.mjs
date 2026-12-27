import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import {
  CONTAINER_LEVEL_SPECS,
  WeondClient,
  loadCliStoredToken,
  normalizeApiBase,
  resolveCliTokenPath,
  scrubSecrets,
} from '../src/client.mjs';
import { TOOLS, executeTool, handleJsonRpcMessage, startStdioServer } from '../src/server.mjs';
import { ToolValidationError } from '../src/validate.mjs';

const EXPECTED_TOOLS = [
  'weond_whoami',
  'weond_list_workspaces',
  'weond_list_projects',
  'weond_get_deployment_logs',
  'weond_queue_deployment',
  'weond_redeploy',
  'weond_rollback_deployment',
  'weond_set_env_var',
  'weond_delete_env_var',
  'weond_list_plugins',
  'weond_list_plugin_resources',
  'weond_bind_plugin',
  'weond_unbind_plugin',
  'weond_sync_plugin',
  'weond_manage_domains',
  'weond_manage_crons',
  'weond_get_runtime_logs',
  'weond_update_project_settings',
  'weond_create_project',
  'weond_delete_project',
  'weond_cancel_deployment',
  'weond_get_usage',
  'weond_get_project_analytics',
  'weond_list_env_groups',
  'weond_create_env_group',
  'weond_set_env_group_var',
  'weond_delete_env_group_var',
  'weond_link_env_group',
  'weond_list_templates',
  'weond_list_gates',
  'weond_get_gate_usage',
  'weond_close_gate',
  'weond_list_config_stores',
  'weond_get_config_store',
  'weond_create_config_store',
  'weond_change_config_items',
  'weond_find_operations',
  'weond_run_read_operation',
  'weond_run_change_operation',
  'weond_run_delete_operation',
];

function makeMockFetch(handler) {
  return async (url, opts) => {
    const result = await handler(url, opts);
    const status = result.status ?? 200;
    const ok = result.ok ?? (status >= 200 && status < 300);
    return {
      ok,
      status,
      statusText: result.statusText ?? (ok ? 'OK' : 'Error'),
      headers: result.headers,
      text: async () => (typeof result.body === 'string' ? result.body : JSON.stringify(result.body ?? {})),
    };
  };
}

test('normalizeApiBase enforces https, allows loopback http (incl. [::1]), and rejects credentials/query/hash', () => {
  assert.equal(normalizeApiBase('https://api.weond.com/'), 'https://api.weond.com');
  assert.equal(normalizeApiBase('https://api.weond.com/v1/'), 'https://api.weond.com/v1');
  assert.equal(normalizeApiBase('http://127.0.0.1:3000/'), 'http://127.0.0.1:3000');
  assert.equal(normalizeApiBase('http://localhost:8080/'), 'http://localhost:8080');
  assert.equal(normalizeApiBase('http://[::1]:3000/'), 'http://[::1]:3000');

  assert.throws(() => normalizeApiBase('http://api.weond.com'), /https/);
  assert.throws(() => normalizeApiBase('https://user:pass@api.weond.com'), /credentials/);
  assert.throws(() => normalizeApiBase('https://user@api.weond.com'), /credentials/);
  assert.throws(() => normalizeApiBase('https://:pass@api.weond.com'), /credentials/);
  assert.throws(() => normalizeApiBase('https://api.weond.com?foo=bar'), /query/);
  assert.throws(() => normalizeApiBase('https://api.weond.com?'), /query/);
  assert.throws(() => normalizeApiBase('https://api.weond.com#frag'), /fragment/);
  assert.throws(() => normalizeApiBase('https://api.weond.com#'), /fragment/);

  assert.throws(
    () => normalizeApiBase('not a url weond_pat_secret'),
    (err) => !err.message.includes('weond_pat_secret')
  );
});

test('scrubSecrets redacts all token/secret patterns without false positives', () => {
  const input = [
    'weond_pat_abc123456',
    'weond_cli_xyz987654',
    'weond_scim_token001',
    'Bearer jwt.token.sig',
    'Basic dXNlcjpwYXNz',
    'sbp_supa123',
    'sba_admin456',
    'napi_neon789',
    're_resend000',
    'sntrys_sentry111',
    'whsec_cron_abcdef012345',
    'whsec_polar_999',
    'postgres://dbuser:supersecret@db.neon.tech/app',
  ].join(' | ');

  const scrubbed = scrubSecrets(input);
  for (const secret of [
    'weond_pat_abc123456',
    'weond_cli_xyz987654',
    'weond_scim_token001',
    'jwt.token.sig',
    'dXNlcjpwYXNz',
    'sbp_supa123',
    'sba_admin456',
    'napi_neon789',
    're_resend000',
    'sntrys_sentry111',
    'whsec_cron_abcdef012345',
    'whsec_polar_999',
    'supersecret',
  ]) {
    assert.ok(!scrubbed.includes(secret), `Expected secret "${secret}" to be redacted`);
  }

  const benign = 'UPSTASH_REDIS_REST_TOKEN WEOND_API_TOKEN weond_create_project';
  assert.equal(scrubSecrets(benign), benign);
});

test('WeondClient scrubs custom token and fetch/GraphQL/timeout errors', async () => {
  const customToken = 'custom_nonprefixed_token_xyz';

  const httpClient = new WeondClient({
    apiUrl: 'https://api.weond.com',
    token: customToken,
    fetchImpl: makeMockFetch(async () => ({
      status: 401,
      body: { error: `Invalid token ${customToken} and napi_leak123` },
    })),
  });
  await assert.rejects(
    () => httpClient.whoami(),
    (err) => !err.message.includes(customToken) && !err.message.includes('napi_leak123') && err.message.includes('[redacted]')
  );

  const gqlClient = new WeondClient({
    apiUrl: 'https://api.weond.com',
    token: customToken,
    fetchImpl: makeMockFetch(async () => ({
      status: 200,
      body: { errors: [{ message: `Failed with ${customToken} and Basic dGVzdA==` }] },
    })),
  });
  await assert.rejects(
    () => gqlClient.listWorkspaces(),
    (err) => !err.message.includes(customToken) && !err.message.includes('dGVzdA==')
  );

  const networkClient = new WeondClient({
    apiUrl: 'https://api.weond.com',
    token: customToken,
    fetchImpl: async () => {
      throw new Error(`connect failed with ${customToken}`);
    },
  });
  await assert.rejects(
    () => networkClient.whoami(),
    (err) => !err.message.includes(customToken) && err.message.includes('Weond API request failed')
  );

  const abortClient = new WeondClient({
    apiUrl: 'https://api.weond.com',
    token: customToken,
    fetchImpl: async () => {
      const err = new Error('aborted');
      err.name = 'AbortError';
      throw err;
    },
  });
  await assert.rejects(() => abortClient.whoami(), /timed out/);
});

test('MCP initialize, ping, notifications, and tools/list return all tools without neon', async () => {
  const client = new WeondClient({ apiUrl: 'http://127.0.0.1:3000', token: 'weond_pat_test' });

  const init = await handleJsonRpcMessage({ jsonrpc: '2.0', id: 1, method: 'initialize' }, client);
  assert.equal(init.result.serverInfo.name, '@weond/mcp-server');

  const ping = await handleJsonRpcMessage({ jsonrpc: '2.0', id: 2, method: 'ping' }, client);
  assert.deepEqual(ping.result, {});

  const notif = await handleJsonRpcMessage({ jsonrpc: '2.0', method: 'notifications/initialized' }, client);
  assert.equal(notif, null);

  const badBatch = await handleJsonRpcMessage([], client);
  assert.equal(badBatch.error.code, -32600);

  const badMethod = await handleJsonRpcMessage({ jsonrpc: '2.0', id: 3, method: 123 }, client);
  assert.equal(badMethod.error.code, -32600);

  const unknownMethod = await handleJsonRpcMessage({ jsonrpc: '2.0', id: 4, method: 'foo/bar' }, client);
  assert.equal(unknownMethod.error.code, -32601);

  const listed = await handleJsonRpcMessage({ jsonrpc: '2.0', id: 5, method: 'tools/list' }, client);
  assert.equal(listed.result.tools.length, EXPECTED_TOOLS.length);
  assert.equal(TOOLS.length, EXPECTED_TOOLS.length);
  assert.deepEqual(
    listed.result.tools.map((t) => t.name),
    EXPECTED_TOOLS
  );

  const bindTool = listed.result.tools.find((t) => t.name === 'weond_bind_plugin');
  assert.deepEqual(bindTool.inputSchema.properties.provider.enum, ['supabase', 'upstash-redis', 'resend', 'sentry']);
  assert.equal(bindTool.inputSchema.properties.projectIds.maxItems, 50);
  assert.equal(bindTool.inputSchema.properties.projectIds.items.minLength, 1);

  const listPluginsTool = listed.result.tools.find((t) => t.name === 'weond_list_plugins');
  assert.ok(!/Neon/i.test(listPluginsTool.description));
});

test('MCP tools/call executes against mocked Weond API and returns isError when token missing', async () => {
  const calls = [];
  const client = new WeondClient({
    apiUrl: 'https://api.weond.com',
    token: 'weond_pat_demo',
    fetchImpl: makeMockFetch(async (url, opts) => {
      calls.push({ url, method: opts.method, auth: opts.headers.Authorization, body: opts.body });
      return {
        body: { data: { workspaces: [{ id: 'ws_1', name: 'Acme', slug: 'acme', role: 'owner' }] } },
      };
    }),
  });

  const res = await handleJsonRpcMessage(
    { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'weond_list_workspaces', arguments: {} } },
    client
  );
  assert.equal(res.result.isError, undefined);
  assert.equal(JSON.parse(res.result.content[0].text)[0].slug, 'acme');
  assert.equal(calls[0].url, 'https://api.weond.com/req');
  assert.equal(calls[0].auth, 'Bearer weond_pat_demo');

  const noTokenClient = new WeondClient({ apiUrl: 'https://api.weond.com', token: '' });
  const errRes = await handleJsonRpcMessage(
    { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'weond_whoami', arguments: {} } },
    noTokenClient
  );
  assert.equal(errRes.result.isError, true);
  assert.match(errRes.result.content[0].text, /wec connect/);
});

test('strict schema, prototype pollution, path safety, and cross-field validation map to -32602', async () => {
  const client = new WeondClient({
    apiUrl: 'https://api.weond.com',
    token: 'weond_pat_demo',
    fetchImpl: async () => {
      throw new Error('fetch should not be called for invalid arguments');
    },
  });

  const expectInvalidParams = async (name, args, msgPattern) => {
    const res = await handleJsonRpcMessage(
      { jsonrpc: '2.0', id: 99, method: 'tools/call', params: { name, arguments: args } },
      client
    );
    assert.equal(res.error?.code, -32602, `Expected -32602 for ${name}(${JSON.stringify(args)}), got ${JSON.stringify(res)}`);
    if (msgPattern) {
      assert.match(res.error.message, msgPattern);
    }
  };

  // Non-object params / arguments & unknown tool
  const badParams = await handleJsonRpcMessage(
    { jsonrpc: '2.0', id: 1, method: 'tools/call', params: [] },
    client
  );
  assert.equal(badParams.error.code, -32602);
  await expectInvalidParams('weond_unknown_tool', {}, /Unknown tool/);
  await expectInvalidParams('weond_whoami', [], /JSON object/);
  await expectInvalidParams('weond_whoami', null, /JSON object/);
  await expectInvalidParams('weond_whoami', 'str', /JSON object/);

  // Unexpected additionalProperties & prototype pollution
  await expectInvalidParams('weond_whoami', { extra: 1 }, /Unexpected argument/);
  const protoArgs = JSON.parse('{"__proto__":{"polluted":true}}');
  await expectInvalidParams('weond_whoami', protoArgs, /Disallowed property/);
  await expectInvalidParams('weond_whoami', { constructor: {} }, /Disallowed property/);

  // Missing required, wrong type, enum, bounds
  await expectInvalidParams('weond_list_projects', {}, /Missing required/);
  await expectInvalidParams('weond_list_projects', { workspaceId: '   ' }, /path traversal|non-empty/);
  await expectInvalidParams('weond_get_deployment_logs', { deploymentId: 'dep_1', limit: '10' }, /integer/);
  await expectInvalidParams('weond_get_deployment_logs', { deploymentId: 'dep_1', limit: 1.5 }, /integer/);
  await expectInvalidParams('weond_get_deployment_logs', { deploymentId: 'dep_1', limit: 501 }, /<= 500/);
  await expectInvalidParams('weond_bind_plugin', {
    workspaceId: 'ws_1',
    provider: 'mysql',
    resourceId: 'res_1',
    projectIds: ['proj_1'],
  });
  await expectInvalidParams('weond_bind_plugin', {
    workspaceId: 'ws_1',
    provider: 'neon',
    resourceId: 'res_1',
    projectIds: ['proj_1'],
  });
  await expectInvalidParams('weond_bind_plugin', {
    workspaceId: 'ws_1',
    provider: 'supabase',
    resourceId: 'res_1',
    projectIds: [],
  });
  await expectInvalidParams('weond_bind_plugin', {
    workspaceId: 'ws_1',
    provider: 'supabase',
    resourceId: 'res_1',
    projectIds: Array.from({ length: 51 }, (_, i) => `proj_${i}`),
  });

  // Path-traversal deploymentId & bad since
  for (const badId of ['..', '.', '../etc/passwd', 'a/b', 'dep?x=1', 'dep%2f1', 'dep_1..2']) {
    await expectInvalidParams('weond_get_runtime_logs', { deploymentId: badId });
  }
  await expectInvalidParams('weond_get_runtime_logs', { deploymentId: 'dep_1', since: 'yesterday' }, /RFC3339/);

  // Cross-field validation
  await expectInvalidParams('weond_create_project', { workspaceId: 'ws_1', name: 'App' }, /Missing required/);
  await expectInvalidParams('weond_create_project', { repoFullName: 'bad-repo-no-slash' }, /owner\/repo/);
  await expectInvalidParams('weond_create_project', { repoFullName: 'owner/..' }, /owner\/repo/);
  await expectInvalidParams('weond_create_project', { repoFullName: 'owner/app', rootDir: '../escape' }, /relative path/);
  await expectInvalidParams('weond_create_project', { repoFullName: 'owner/app', port: 0, cfMode: 'containers' }, /background_worker/);
  await expectInvalidParams('weond_create_project', { repoFullName: 'owner/app', envVars: { '123BAD': 'x' } }, /key/);
  await expectInvalidParams('weond_link_env_group', { groupId: 'evg_1' }, /projectId/);
  await expectInvalidParams('weond_link_env_group', { groupId: 'evg_1', action: 'unlink', projectIds: ['p1', 'p2'] }, /exactly one/);
  await expectInvalidParams('weond_get_project_analytics', { projectId: 'p1', window: '90d' }, /24h, 7d, 30d/);
  await expectInvalidParams('weond_manage_domains', { action: 'list' }, /workspaceId/);
  await expectInvalidParams('weond_manage_domains', { action: 'add', workspaceId: 'ws_1' }, /hostname/);
  await expectInvalidParams('weond_manage_domains', { action: 'verify' }, /domainId/);
  await expectInvalidParams('weond_manage_crons', { action: 'create', projectId: 'p1', name: 'c', schedule: '* * * *', path: '/ok' }, /length >= 9/);
  await expectInvalidParams('weond_manage_crons', { action: 'create', projectId: 'p1', name: 'c', schedule: '10 10 10 *', path: '/ok' }, /5-field/);
  await expectInvalidParams('weond_manage_crons', { action: 'create', projectId: 'p1', name: 'c', schedule: '*/5 * * * *', path: '//bad' }, /start with "\/"/);
  await expectInvalidParams('weond_manage_crons', { action: 'toggle', cronId: 'c1' }, /enabled/);
  await expectInvalidParams('weond_update_project_settings', { projectId: 'p1' }, /At least one project setting/);
  await expectInvalidParams('weond_update_project_settings', { projectId: 'p1', port: 0, cfMode: 'containers' }, /background_worker/);
  await expectInvalidParams('weond_update_project_settings', { projectId: 'p1', previewPassword: 'secret' }, /Unexpected argument/);

  // Direct executeTool also enforces ToolValidationError
  await assert.rejects(() => executeTool(client, 'weond_get_runtime_logs', { deploymentId: '../bad' }), ToolValidationError);
});

test('weond_bind_plugin and all 4 new tools route and transform payloads properly', async () => {
  const requests = [];

  const client = new WeondClient({
    apiUrl: 'https://api.weond.com',
    token: 'weond_pat_demo',
    fetchImpl: makeMockFetch(async (url, opts) => {
      const parsedBody = opts.body ? JSON.parse(opts.body) : undefined;
      requests.push({ url, method: opts.method, body: parsedBody });

      if (url.endsWith('/api/plugins/supabase/bind')) {
        return { body: { ok: true, provider: 'supabase', bound: 1 } };
      }
      if (url.includes('/req/deployments/dep_42/logs/runtime')) {
        return { body: { status: 'ok', mode: 'cloudflare', logs: [{ id: '1', stream: 'stdout', message: 'ready' }] } };
      }
      if (url.endsWith('/req')) {
        const op = parsedBody.operationName;
        if (op === 'WorkspaceCatalog') {
          return {
            body: {
              data: {
                catalog: {
                  domains: [
                    { id: 'd1', projectId: 'p1', hostname: 'a.example.com' },
                    { id: 'd2', projectId: 'p2', hostname: 'b.example.com' },
                  ],
                },
              },
            },
          };
        }
        if (op === 'AddDomain') return { body: { data: { addDomain: { id: 'd3', hostname: parsedBody.variables.hostname } } } };
        if (op === 'VerifyDomain') return { body: { data: { verifyDomain: { id: parsedBody.variables.id, status: 'verified' } } } };
        if (op === 'UpdateDomain') return { body: { data: { updateDomain: { id: parsedBody.variables.id, redirectStatus: 307 } } } };
        if (op === 'DeleteDomain') return { body: { data: { deleteDomain: { deleted: true } } } };
        if (op === 'CronJobs') return { body: { data: { cronJobs: [{ id: 'c1', name: 'nightly', hasSecret: true }] } } };
        if (op === 'CreateCronJob') return { body: { data: { createCronJob: { id: 'c2', name: parsedBody.variables.input.name, hasSecret: true } } } };
        if (op === 'UpdateCronJob') return { body: { data: { updateCronJob: { id: parsedBody.variables.id, schedule: '0 * * * *', hasSecret: true } } } };
        if (op === 'ToggleCronJob') return { body: { data: { toggleCronJob: { status: 'ok' } } } };
        if (op === 'DeleteCronJob') return { body: { data: { deleteCronJob: { deleted: true } } } };
        if (op === 'RunCronJobNow') return { body: { data: { runCronJobNow: { id: parsedBody.variables.id, lastStatus: 200 } } } };
        if (op === 'UpdateProject') return { body: { data: { updateProject: { id: parsedBody.variables.id } } } };
      }
      return { status: 500, body: { message: 'unexpected mock route' } };
    }),
  });

  const callTool = (name, args) =>
    handleJsonRpcMessage({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }, client);

  // 1. Supabase bind
  const bindRes = await callTool('weond_bind_plugin', {
    workspaceId: 'ws_1',
    provider: 'supabase',
    resourceId: 'sb-proj-123',
    projectIds: ['p1'],
  });
  assert.equal(bindRes.result.isError, undefined);
  assert.equal(requests.at(-1).url, 'https://api.weond.com/api/plugins/supabase/bind');

  // 2. Domains
  const domList = await callTool('weond_manage_domains', { action: 'list', workspaceId: 'ws_1', projectId: 'p2' });
  assert.deepEqual(JSON.parse(domList.result.content[0].text).map((d) => d.id), ['d2']);
  const domAdd = await callTool('weond_manage_domains', { action: 'add', projectId: 'p1', hostname: 'app.example.com' });
  assert.equal(JSON.parse(domAdd.result.content[0].text).hostname, 'app.example.com');
  const domVerify = await callTool('weond_manage_domains', { action: 'verify', domainId: 'd3' });
  assert.equal(JSON.parse(domVerify.result.content[0].text).status, 'verified');
  const domUpdate = await callTool('weond_manage_domains', { action: 'update', domainId: 'alias:p1', redirectStatus: 307 });
  assert.equal(JSON.parse(domUpdate.result.content[0].text).redirectStatus, 307);
  const domDel = await callTool('weond_manage_domains', { action: 'delete', domainId: 'd3' });
  assert.equal(JSON.parse(domDel.result.content[0].text).deleted, true);

  // 4. Crons (verify signingSecret is NOT requested in CronJobs)
  const cronList = await callTool('weond_manage_crons', { action: 'list', projectId: 'p1' });
  assert.equal(JSON.parse(cronList.result.content[0].text)[0].hasSecret, true);
  assert.ok(!requests.at(-1).body.query.includes('signingSecret'));
  await callTool('weond_manage_crons', { action: 'create', projectId: 'p1', name: 'sync', schedule: '*/15 * * * *', path: '/api/cron' });
  await callTool('weond_manage_crons', { action: 'update', cronId: 'c2', schedule: '0 * * * *' });
  await callTool('weond_manage_crons', { action: 'toggle', cronId: 'c2', enabled: false });
  await callTool('weond_manage_crons', { action: 'run', cronId: 'c2' });
  await callTool('weond_manage_crons', { action: 'delete', cronId: 'c2' });

  // 5. Runtime logs
  const rtLogs = await callTool('weond_get_runtime_logs', {
    deploymentId: 'dep_42',
    limit: 50,
    since: '2026-11-26T20:00:00Z',
  });
  assert.equal(JSON.parse(rtLogs.result.content[0].text).logs[0].message, 'ready');
  assert.ok(requests.at(-1).url.includes('/req/deployments/dep_42/logs/runtime?limit=50&since=2026-11-26T20%3A00%3A00Z'));

  // 6. Update project settings (derives cpuLimit/memoryLimit from containerLevel, allows port: null and port: 0 for background_worker)
  const upd1 = await callTool('weond_update_project_settings', {
    projectId: 'p1',
    containerLevel: 'level-pulse',
    port: null,
    healthcheckPath: '/healthz',
    releaseCommand: 'npm run db:migrate',
    regionPolicy: 'eu',
  });
  assert.equal(JSON.parse(upd1.result.content[0].text).id, 'p1');
  const upd1Vars = requests.at(-1).body.variables.input;
  assert.equal(upd1Vars.containerLevel, 'level-pulse');
  assert.equal(upd1Vars.cpuLimit, '2');
  assert.equal(upd1Vars.memoryLimit, '2048m');
  assert.equal(upd1Vars.port, null);

  const upd2 = await callTool('weond_update_project_settings', {
    projectId: 'p1',
    cfMode: 'background_worker',
    port: 0,
  });
  assert.equal(JSON.parse(upd2.result.content[0].text).id, 'p1');
  assert.equal(requests.at(-1).body.variables.input.port, 0);
});

test('all 8 parity MCP tools (create_project, delete_project, cancel_deployment, get_usage, get_project_analytics, env_groups, templates) route properly', async () => {
  const requests = [];

  const client = new WeondClient({
    apiUrl: 'https://api.weond.com',
    token: 'weond_pat_parity',
    fetchImpl: makeMockFetch(async (url, opts) => {
      const parsedBody = opts.body ? JSON.parse(opts.body) : undefined;
      requests.push({ url, method: opts.method, body: parsedBody });

      if (url.endsWith('/api/projects/deploy') && opts.method === 'POST') {
        return {
          status: 201,
          body: {
            ok: true,
            project: {
              id: 'proj_created_1',
              slug: parsedBody.projectName,
              workspaceId: parsedBody.workspaceId || 'ws_1',
              activeDeploymentId: 'dep_first_1',
            },
            previewUrl: `https://${parsedBody.projectName}.weond.app`,
          },
        };
      }
      if (url.includes('/api/payouts/subscription?workspaceId=ws_1')) {
        return { body: { workspaceId: 'ws_1', plan: 'pro', billingCycle: 'monthly', status: 'active' } };
      }
      if (url.includes('/api/payouts/credits?workspaceId=ws_1')) {
        return { body: { workspaceId: 'ws_1', balanceCents: 2500 } };
      }
      if (url.endsWith('/api/env-groups?workspaceId=ws_1') && opts.method === 'GET') {
        return {
          body: {
            groups: [{ id: 'evg_1', name: 'shared-api', variables: [{ key: 'API_KEY', environments: ['production'] }], linkedProjectIds: [] }],
            canManage: true,
          },
        };
      }
      if (url.endsWith('/api/env-groups/evg_1/projects') && opts.method === 'POST') {
        return { body: { ok: true, linkedProjectIds: parsedBody.projectIds } };
      }
      if (url.endsWith('/api/env-groups/evg_1/projects/p1') && opts.method === 'DELETE') {
        return { body: { ok: true } };
      }
      if (url.includes('/api/templates')) {
        return {
          body: {
            templates: [{ slug: 'nextjs-starter', name: 'Next.js Starter', framework: 'Next.js' }],
            repo: 'weondhq/templates',
          },
        };
      }
      if (url.endsWith('/req') && opts.method === 'POST') {
        const op = parsedBody.operationName;
        if (op === 'InspectRepo') {
          return {
            body: {
              data: {
                inspectRepo: {
                  repoFullName: parsedBody.variables.input.repoFullName,
                  defaultBranch: 'main',
                  resolvedBranch: 'main',
                  framework: 'FastAPI',
                  runtime: 'python',
                  recommendedTarget: 'edge-containers',
                  mode: 'service',
                  installCommand: 'pip install -r requirements.txt',
                  buildCommand: '',
                  startCommand: 'uvicorn app:app --host 0.0.0.0 --port 8080',
                  outputDir: 'dist',
                  port: 8080,
                  basePath: '',
                },
              },
            },
          };
        }
        if (op === 'DeleteProject') {
          return { body: { data: { deleteProject: { deleted: true } } } };
        }
        if (op === 'StopDeployment') {
          return { body: { data: { stopDeployment: { id: parsedBody.variables.id, status: 'canceled' } } } };
        }
        if (op === 'WorkspaceUsage') {
          return {
            body: {
              data: {
                usage: {
                  workspaceId: parsedBody.variables.workspaceId,
                  plan: 'pro',
                  projectsCount: 4,
                  projectsLimit: 25,
                  requestsCount: 50000,
                  requestsLimit: 8000000,
                },
              },
            },
          };
        }
        if (op === 'ProjectAnalytics') {
          return {
            body: {
              data: {
                projectAnalytics: {
                  projectId: parsedBody.variables.projectId,
                  range: parsedBody.variables.range,
                  requestsCount: 4200,
                  errorRatePercent: 0.05,
                  p95LatencyMs: 32,
                  series: [],
                },
              },
            },
          };
        }
        if (op === 'ProjectUptime') {
          return {
            body: {
              data: {
                projectUptime: {
                  projectId: parsedBody.variables.projectId,
                  status: 'operational',
                  uptimePercent: 99.99,
                  checks: 720,
                  days: [],
                },
              },
            },
          };
        }
      }
      return { status: 500, body: { message: `unexpected route: ${opts.method} ${url}` } };
    }),
  });

  const callTool = (name, args) =>
    handleJsonRpcMessage({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }, client);

  // 1a. weond_create_project with commands omitted -> triggers InspectRepo first, then POST /api/projects/deploy
  const createAuto = await callTool('weond_create_project', {
    workspaceId: 'ws_1',
    repoFullName: 'weondhq/py-api',
    name: 'py-api',
    envVars: { ENV_NAME: 'prod' },
  });
  assert.equal(createAuto.result.isError, undefined);
  assert.equal(JSON.parse(createAuto.result.content[0].text).project.id, 'proj_created_1');
  assert.equal(requests.at(-2).body.operationName, 'InspectRepo');
  const deployBody = requests.at(-1).body;
  assert.equal(deployBody.cfMode, 'containers');
  assert.equal(deployBody.framework, 'FastAPI');
  assert.equal(deployBody.port, 8080);
  assert.equal(deployBody.envVars.ENV_NAME, 'prod');

  // 1b. weond_create_project with all explicit commands -> skips InspectRepo and calls POST /api/projects/deploy directly
  const beforeExplicitLen = requests.length;
  const createExplicit = await callTool('weond_create_project', {
    workspaceId: 'ws_1',
    repoFullName: 'weondhq/static-site',
    installCommand: 'npm ci',
    buildCommand: 'npm run build',
    startCommand: '',
    outputDir: 'out',
  });
  assert.equal(createExplicit.result.isError, undefined);
  assert.equal(requests.length, beforeExplicitLen + 1);
  assert.ok(requests.at(-1).url.endsWith('/api/projects/deploy'));

  // 1c. weond_create_project with only partial commands -> still calls InspectRepo to fill omitted commands
  const beforePartialLen = requests.length;
  const createPartial = await callTool('weond_create_project', {
    workspaceId: 'ws_1',
    repoFullName: 'weondhq/partial-site',
    buildCommand: 'npm run build',
  });
  assert.equal(createPartial.result.isError, undefined);
  assert.equal(requests.length, beforePartialLen + 2);
  assert.equal(requests.at(-2).body.operationName, 'InspectRepo');
  assert.ok(requests.at(-1).url.endsWith('/api/projects/deploy'));
  assert.equal(requests.at(-1).body.buildCommand, 'npm run build');
  assert.equal(requests.at(-1).body.installCommand, 'pip install -r requirements.txt');

  // 2. weond_delete_project
  const delRes = await callTool('weond_delete_project', { projectId: 'proj_created_1' });
  assert.equal(JSON.parse(delRes.result.content[0].text).deleted, true);

  // 3. weond_cancel_deployment
  const cancelRes = await callTool('weond_cancel_deployment', { deploymentId: 'dep_first_1' });
  assert.equal(JSON.parse(cancelRes.result.content[0].text).status, 'canceled');

  // 4. weond_get_usage
  const usageRes = await callTool('weond_get_usage', { workspaceId: 'ws_1' });
  const usageData = JSON.parse(usageRes.result.content[0].text);
  assert.equal(usageData.subscription.plan, 'pro');
  assert.equal(usageData.credits.balanceCents, 2500);
  assert.equal(usageData.usage.projectsCount, 4);

  // 5. weond_get_project_analytics
  const analyticsRes = await callTool('weond_get_project_analytics', { projectId: 'p1', window: '7d' });
  const analyticsData = JSON.parse(analyticsRes.result.content[0].text);
  assert.equal(analyticsData.window, '7d');
  assert.equal(analyticsData.analytics.requestsCount, 4200);
  assert.equal(analyticsData.uptime.uptimePercent, 99.99);

  // 6. weond_list_env_groups & weond_link_env_group (link + unlink)
  const egList = await callTool('weond_list_env_groups', { workspaceId: 'ws_1' });
  assert.equal(JSON.parse(egList.result.content[0].text).groups[0].name, 'shared-api');

  const egLink = await callTool('weond_link_env_group', { groupId: 'evg_1', projectId: 'p1' });
  assert.deepEqual(JSON.parse(egLink.result.content[0].text).linkedProjectIds, ['p1']);
  assert.equal(requests.at(-1).body.mode, 'add');

  const egUnlink = await callTool('weond_link_env_group', { groupId: 'evg_1', projectId: 'p1', action: 'unlink' });
  assert.equal(JSON.parse(egUnlink.result.content[0].text).ok, true);
  assert.equal(requests.at(-1).method, 'DELETE');

  // 7. weond_list_templates
  const tplRes = await callTool('weond_list_templates', { refresh: true });
  assert.equal(JSON.parse(tplRes.result.content[0].text).templates[0].slug, 'nextjs-starter');
  assert.ok(requests.at(-1).url.endsWith('/api/templates?refresh=1'));
});

test('startStdioServer handles chunked NDJSON, ordering, parse/size errors, and EPIPE cleanly', async () => {
  const input = new PassThrough();
  const output = new PassThrough();
  const chunks = [];
  output.on('data', (d) => chunks.push(d.toString('utf8')));

  const client = new WeondClient({
    apiUrl: 'https://api.weond.com',
    token: 'weond_pat_demo',
    fetchImpl: makeMockFetch(async () => {
      await new Promise((r) => setTimeout(r, 25));
      return { body: { id: 'u1', email: 'dev@weond.com' } };
    }),
  });

  const rl = startStdioServer(client, { input, output, maxLineBytes: 512 });

  // Split request across chunks, followed by slow tool call, fast ping, notification, bad json, oversized line
  input.write('{"jsonrpc":"2.0","id":1,');
  input.write('"method":"initialize"}\n');
  input.write('{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"weond_whoami","arguments":{}}}\n');
  input.write('{"jsonrpc":"2.0","id":3,"method":"ping"}\n');
  input.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');
  input.write('{bad json\n');
  input.write(`{"jsonrpc":"2.0","id":4,"method":"ping","pad":"${'a'.repeat(600)}"}\n`);

  await rl.idle();

  const lines = chunks
    .join('')
    .trim()
    .split('\n')
    .map((l) => JSON.parse(l));

  assert.equal(lines.length, 5);
  assert.equal(lines[0].id, 1);
  assert.equal(lines[1].id, 2);
  assert.equal(lines[2].id, 3);
  assert.equal(lines[3].error.code, -32700);
  assert.equal(lines[4].error.code, -32600);

  // EPIPE on output should close rl without uncaught exception
  const epipeErr = new Error('broken pipe');
  epipeErr.code = 'EPIPE';
  output.emit('error', epipeErr);
  input.end();
});

test('package.json has zero external dependencies, publishConfig, files, and README documents all tools without Neon', () => {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  assert.equal(pkg.dependencies, undefined);
  assert.equal(pkg.devDependencies, undefined);
  assert.deepEqual(pkg.publishConfig, { access: 'public' });
  assert.deepEqual(pkg.files, ['bin/', 'src/', 'README.md']);

  const readme = readFileSync(new URL('../README.md', import.meta.url), 'utf8');
  assert.ok(!/Neon/i.test(readme));

  for (const toolName of EXPECTED_TOOLS) {
    assert.ok(readme.includes(toolName), `README.md missing ${toolName}`);
  }
});

test('Audit fixes: new plugin/env-group tools, protocolVersion negotiation, empty domain clear, WEOND_TOKEN fallback, level-xl, and 4 MiB response cap', async () => {
  // 1. level-xl maps to max Hetzner VPS tier (2 vCPU / 2048m)
  assert.deepEqual(CONTAINER_LEVEL_SPECS['level-xl'], { cpuLimit: '2', memoryLimit: '2048m' });

  // 2. WEOND_TOKEN fallback when WEOND_API_TOKEN is unset
  const prevApiTok = process.env.WEOND_API_TOKEN;
  const prevTok = process.env.WEOND_TOKEN;
  try {
    delete process.env.WEOND_API_TOKEN;
    process.env.WEOND_TOKEN = 'weond_pat_fallback_tok';
    const fallbackClient = new WeondClient({ apiUrl: 'https://api.weond.com' });
    assert.equal(fallbackClient.token, 'weond_pat_fallback_tok');
  } finally {
    if (prevApiTok === undefined) delete process.env.WEOND_API_TOKEN;
    else process.env.WEOND_API_TOKEN = prevApiTok;
    if (prevTok === undefined) delete process.env.WEOND_TOKEN;
    else process.env.WEOND_TOKEN = prevTok;
  }

  // 3. Protocol version negotiation
  const dummyClient = new WeondClient({ apiUrl: 'https://api.weond.com', token: 'weond_pat_demo' });
  for (const ver of ['2024-11-05', '2025-03-26', '2025-06-18']) {
    const res = await handleJsonRpcMessage(
      { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: ver } },
      dummyClient
    );
    assert.equal(res.result.protocolVersion, ver);
  }
  const unsupportedVer = await handleJsonRpcMessage(
    { jsonrpc: '2.0', id: 2, method: 'initialize', params: { protocolVersion: '2099-01-01' } },
    dummyClient
  );
  assert.equal(unsupportedVer.result.protocolVersion, '2024-11-05');

  // 4. Streaming response size cap aborts oversized responses
  let cancelled = false;
  const bigClient = new WeondClient({
    apiUrl: 'https://api.weond.com',
    token: 'weond_pat_demo',
    maxResponseBytes: 1024,
    fetchImpl: async () => ({
      ok: true,
      status: 200,
      headers: new Headers(),
      body: new ReadableStream({
        pull(controller) {
          controller.enqueue(new Uint8Array(600).fill(65));
        },
        cancel() {
          cancelled = true;
        },
      }),
    }),
  });
  await assert.rejects(() => bigClient.whoami(), /exceeded 1024 bytes limit/);
  assert.equal(cancelled, true);

  // 5. All 6 new tools + clearing domain redirectTarget/gitBranch with ""
  const calls = [];
  const client = new WeondClient({
    apiUrl: 'https://api.weond.com',
    token: 'weond_pat_demo',
    fetchImpl: makeMockFetch(async (url, opts) => {
      const body = opts.body ? JSON.parse(opts.body) : undefined;
      calls.push({ url, method: opts.method, body });
      if (url.includes('/api/plugins/supabase/resources')) {
        return { body: { resources: [{ id: 'proj_ref_1', name: 'Prod DB' }] } };
      }
      if (url.endsWith('/api/plugin-bindings/bind_1') && opts.method === 'DELETE') {
        return { body: { ok: true } };
      }
      if (url.endsWith('/api/plugin-bindings/bind_1/sync') && opts.method === 'POST') {
        return { body: { synced: true } };
      }
      if (url.endsWith('/api/env-groups') && opts.method === 'POST') {
        return { status: 201, body: { group: { id: 'evg_new', name: body.name } } };
      }
      if (url.endsWith('/api/env-groups/evg_new/vars') && opts.method === 'POST') {
        return { body: { ok: true, key: body.key } };
      }
      if (url.endsWith('/api/env-groups/evg_new/vars/API_KEY') && opts.method === 'DELETE') {
        return { body: { ok: true } };
      }
      if (url.endsWith('/req') && body?.operationName === 'UpdateDomain') {
        return { body: { data: { updateDomain: { id: 'dom_1', redirectTarget: '', gitBranch: '' } } } };
      }
      return { status: 500, body: { message: `unexpected ${opts.method} ${url}` } };
    }),
  });

  const callTool = (name, args) =>
    handleJsonRpcMessage({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }, client);

  const resList = await callTool('weond_list_plugin_resources', { workspaceId: 'ws_1', provider: 'supabase' });
  assert.equal(JSON.parse(resList.result.content[0].text).resources[0].id, 'proj_ref_1');

  const resSync = await callTool('weond_sync_plugin', { bindingId: 'bind_1' });
  assert.equal(JSON.parse(resSync.result.content[0].text).synced, true);

  const resUnbind = await callTool('weond_unbind_plugin', { bindingId: 'bind_1' });
  assert.equal(JSON.parse(resUnbind.result.content[0].text).ok, true);

  const resCreateEg = await callTool('weond_create_env_group', {
    workspaceId: 'ws_1',
    name: 'shared-secrets',
    description: 'Core secrets',
    variables: [{ key: 'API_KEY', value: 's3cr3t', environments: ['production'] }],
  });
  assert.equal(JSON.parse(resCreateEg.result.content[0].text).group.id, 'evg_new');

  const resSetVar = await callTool('weond_set_env_group_var', {
    groupId: 'evg_new',
    key: 'API_KEY',
    value: 'new_s3cr3t',
  });
  assert.equal(JSON.parse(resSetVar.result.content[0].text).ok, true);

  const resDelVar = await callTool('weond_delete_env_group_var', {
    groupId: 'evg_new',
    key: 'API_KEY',
  });
  assert.equal(JSON.parse(resDelVar.result.content[0].text).ok, true);

  const resClearDom = await callTool('weond_manage_domains', {
    action: 'update',
    domainId: 'dom_1',
    redirectTarget: '',
    gitBranch: '',
  });
  assert.equal(resClearDom.error, undefined);
  assert.equal(JSON.parse(resClearDom.result.content[0].text).redirectTarget, '');

  // 6. Bounded chunked reader rejects oversized multi-chunk line immediately and recovers for next line
  const input = new PassThrough();
  const output = new PassThrough();
  const outChunks = [];
  output.on('data', (d) => outChunks.push(d.toString('utf8')));
  const srv = startStdioServer(dummyClient, { input, output, maxLineBytes: 128 });
  input.write('{"jsonrpc":"2.0","pad":"' + 'x'.repeat(100));
  input.write('y'.repeat(100));
  input.write('z'.repeat(100) + '"}\n');
  input.write('{"jsonrpc":"2.0","id":7,"method":"ping"}\n');
  await srv.idle();
  const parsedOut = outChunks
    .join('')
    .trim()
    .split('\n')
    .map((l) => JSON.parse(l));
  assert.equal(parsedOut.length, 2);
  assert.equal(parsedOut[0].error.code, -32600);
  assert.equal(parsedOut[1].id, 7);
  srv.close();
});

test('stdin EOF still writes in-flight and queued responses and ignores later input', async () => {
  const input = new PassThrough();
  const output = new PassThrough();
  const chunks = [];
  output.on('data', (d) => chunks.push(d.toString('utf8')));

  let release;
  const gate = new Promise((resolve) => {
    release = resolve;
  });
  const client = new WeondClient({
    apiUrl: 'https://api.weond.com',
    token: 'weond_pat_demo',
    fetchImpl: makeMockFetch(async () => {
      await gate;
      return { body: { id: 'u1', email: 'dev@weond.com' } };
    }),
  });

  const srv = startStdioServer(client, { input, output });
  input.write('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"weond_whoami","arguments":{}}}\n');
  input.write('{"jsonrpc":"2.0","id":2,"method":"ping"}\n');
  input.write('{"jsonrpc":"2.0","id":3,"method":"ping"}');
  input.end();

  await new Promise((resolve) => setImmediate(resolve));
  input.emit('data', Buffer.from('{"jsonrpc":"2.0","id":4,"method":"ping"}\n'));
  release();
  await srv.idle();

  const lines = chunks
    .join('')
    .trim()
    .split('\n')
    .filter(Boolean)
    .map((line) => JSON.parse(line));
  assert.deepEqual(lines.map((line) => line.id), [1, 2, 3]);
  assert.equal(lines[0].result.isError, undefined);
  assert.equal(JSON.parse(lines[0].result.content[0].text).id, 'u1');
  assert.deepEqual(lines[1].result, {});
  assert.deepEqual(lines[2].result, {});
});

test('HTML 200 from the API is an error instead of an empty workspace list', async () => {
  const client = new WeondClient({
    apiUrl: 'https://api.weond.com',
    token: 'weond_pat_demo',
    fetchImpl: makeMockFetch(async () => ({
      status: 200,
      headers: new Headers({ 'content-type': 'text/html; charset=utf-8' }),
      body: '<!DOCTYPE html><html><title>gateway</title></html>',
    })),
  });

  await assert.rejects(() => client.listWorkspaces(), /non-JSON response \(HTTP 200, text\/html\)/);

  const res = await handleJsonRpcMessage(
    { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'weond_list_workspaces', arguments: {} } },
    client
  );
  assert.equal(res.result.isError, true);
  assert.match(res.result.content[0].text, /non-JSON response/);
  assert.equal(res.result.status, 200);
});

test('API status and error code are included on the MCP tool error without replacing the message', async () => {
  const client = new WeondClient({
    apiUrl: 'https://api.weond.com',
    token: 'weond_pat_demo',
    fetchImpl: makeMockFetch(async () => ({
      status: 200,
      body: { errors: [{ message: 'workspace denied', extensions: { status: 403, code: 'FORBIDDEN' } }] },
    })),
  });

  const res = await handleJsonRpcMessage(
    { jsonrpc: '2.0', id: 9, method: 'tools/call', params: { name: 'weond_list_workspaces', arguments: {} } },
    client
  );
  assert.equal(res.result.isError, true);
  assert.match(res.result.content[0].text, /workspace denied/);
  assert.equal(res.result.status, 403);
  assert.equal(res.result.code, 'FORBIDDEN');
  assert.equal(res.result.structuredContent.status, 403);
  assert.equal(res.result.structuredContent.code, 'FORBIDDEN');
  assert.match(res.result.structuredContent.message, /workspace denied/);
});

test('MCP security hardening: trimmed relative paths, URL/domain/env validation, id: null, token scrubbing, and queue cap', async () => {
  const secretToken = 'custom_tok+with/chars=123';
  const encodedToken = encodeURIComponent(secretToken);
  const client = new WeondClient({
    apiUrl: 'https://api.weond.com',
    token: secretToken,
    fetchImpl: async () => {
      throw new Error(`upstream leaked ${secretToken} and ${encodedToken}`);
    },
  });

  const expectInvalidParams = async (name, args, msgPattern) => {
    const res = await handleJsonRpcMessage(
      { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } },
      client
    );
    assert.equal(res.error?.code, -32602, `Expected -32602 for ${name}(${JSON.stringify(args)}), got ${JSON.stringify(res)}`);
    if (msgPattern) {
      assert.match(res.error.message, msgPattern);
    }
  };

  // Trimmed leading-whitespace absolute and traversal paths rejected
  await expectInvalidParams('weond_create_project', { repoFullName: 'owner/app', rootDir: ' /etc' }, /relative path/);
  await expectInvalidParams('weond_create_project', { repoFullName: 'owner/app', rootDir: ' ../secret' }, /relative path/);
  await expectInvalidParams('weond_create_project', { repoFullName: 'owner/app', outputDir: ' /etc' }, /relative path/);
  await expectInvalidParams('weond_update_project_settings', { projectId: 'p1', rootDir: ' /etc' }, /relative path/);
  await expectInvalidParams('weond_update_project_settings', { projectId: 'p1', outputDir: ' ../secret' }, /relative path/);
  await expectInvalidParams('weond_update_project_settings', { projectId: 'p1', ignoredPaths: [' ../secret'] }, /relative path/);

  // URL path fields reject //, .., \, ?, #
  for (const badPath of ['//evil', '/a/../b', '/a\\b', '/health?x=1', '/health#frag']) {
    await expectInvalidParams('weond_update_project_settings', { projectId: 'p1', healthcheckPath: badPath });
    await expectInvalidParams('weond_update_project_settings', { projectId: 'p1', basePath: badPath });
  }

  // Domain hostname and redirectTarget validation
  for (const badHost of ['a.com?x=1', 'a.com#frag', 'user@a.com', 'a.com:8080', 'a.com/path']) {
    await expectInvalidParams('weond_manage_domains', { action: 'add', workspaceId: 'ws_1', hostname: badHost });
  }
  for (const badTarget of ['javascript:alert(1)', 'https://user:pass@example.com', 'user@example.com']) {
    await expectInvalidParams('weond_manage_domains', { action: 'update', domainId: 'd1', redirectTarget: badTarget });
  }

  // weond_set_env_var enforces ENV_KEY_RE and maxLength
  await expectInvalidParams('weond_set_env_var', { projectId: 'p1', key: '123BAD', value: 'ok' }, /Invalid environment variable key/);
  await expectInvalidParams('weond_set_env_var', { projectId: 'p1', key: 'VALID_KEY', value: 'x'.repeat(8193) }, /<= 8192/);

  // JSON-RPC id: null is handled as a request, not swallowed as a notification
  const nullIdPing = await handleJsonRpcMessage({ jsonrpc: '2.0', id: null, method: 'ping' }, client);
  assert.deepEqual(nullIdPing, { jsonrpc: '2.0', id: null, result: {} });

  // Token scrubbing (raw and URI-encoded) across all server.mjs error paths
  const unknownToolErr = await handleJsonRpcMessage(
    { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: `bad_${secretToken}_${encodedToken}`, arguments: {} } },
    client
  );
  assert.ok(!unknownToolErr.error.message.includes(secretToken));
  assert.ok(!unknownToolErr.error.message.includes(encodedToken));

  const unknownMethodErr = await handleJsonRpcMessage(
    { jsonrpc: '2.0', id: 3, method: `bad/${secretToken}/${encodedToken}` },
    client
  );
  assert.ok(!unknownMethodErr.error.message.includes(secretToken));
  assert.ok(!unknownMethodErr.error.message.includes(encodedToken));

  const toolCallErr = await handleJsonRpcMessage(
    { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'weond_whoami', arguments: {} } },
    client
  );
  assert.equal(toolCallErr.result.isError, true);
  assert.ok(!toolCallErr.result.content[0].text.includes(secretToken));
  assert.ok(!toolCallErr.result.content[0].text.includes(encodedToken));
});

test('weond gate MCP tools list gates, report monthly usage, close gates, and reject traversal IDs', async () => {
  const calls = [];
  const client = new WeondClient({
    apiUrl: 'https://api.weond.com',
    token: 'weond_pat_gate_test_token',
    fetchImpl: makeMockFetch(async (url, opts) => {
      calls.push({ url, method: opts.method });
      if (url.endsWith('/api/gates') && opts.method === 'GET') {
        return {
          status: 200,
          body: {
            gates: [
              {
                id: 'gate_abc123',
                slug: 'amber-cedar-falcon',
                hostname: 'amber-cedar-falcon.weond.app',
                url: 'https://amber-cedar-falcon.weond.app',
                status: 'active',
                localPort: 3000,
                requestsCount: 12,
                bandwidthBytes: 4096,
              },
              {
                id: 'gate_old456',
                slug: 'birch-coral-delta',
                hostname: 'birch-coral-delta.weond.app',
                url: 'https://birch-coral-delta.weond.app',
                status: 'expired',
                localPort: 8080,
                requestsCount: 3,
                bandwidthBytes: 512,
              },
            ],
            usage: {
              month: '2026-12',
              used: 2,
              limit: 20,
              remaining: 18,
              activeCount: 1,
              maxConcurrent: 1,
              maxDurationSeconds: 10800,
              maxTransferBytes: 524288000,
              totalAllTime: 2,
              totalRequests: 15,
              totalBandwidthBytes: 4608,
            },
          },
        };
      }
      if (url.endsWith('/api/gates/gate_abc123') && opts.method === 'DELETE') {
        return {
          status: 200,
          body: {
            status: 'closed',
            id: 'gate_abc123',
            requestsCount: 12,
            bandwidthBytes: 4096,
          },
        };
      }
      throw new Error(`unexpected call: ${opts.method} ${url}`);
    }),
  });

  const listed = await executeTool(client, 'weond_list_gates', {});
  assert.equal(listed.gates.length, 2);
  assert.equal(listed.usage.limit, 20);
  assert.equal(listed.usage.remaining, 18);

  const usage = await executeTool(client, 'weond_get_gate_usage', {});
  assert.equal(usage.usage.used, 2);
  assert.equal(usage.activeGates.length, 1);
  assert.equal(usage.activeGates[0].id, 'gate_abc123');

  const closed = await executeTool(client, 'weond_close_gate', { gateId: 'gate_abc123' });
  assert.equal(closed.status, 'closed');

  // Traversal gateId must be rejected by JSON-RPC validation.
  const badClose = await handleJsonRpcMessage(
    {
      jsonrpc: '2.0',
      id: 99,
      method: 'tools/call',
      params: { name: 'weond_close_gate', arguments: { gateId: '../admin' } },
    },
    client
  );
  assert.equal(badClose.error.code, -32602);
  assert.equal(calls.length, 3);
});

test('WeondClient auto-loads wec connect session dynamically without manual token, rejects symlinks, and scrubs token', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'weond-mcp-cli-sess-'));
  try {
    const tokenPath = join(dir, 'token.json');
    const seenAuth = [];
    const client = new WeondClient({
      apiUrl: 'https://api.weond.com',
      cliTokenPath: tokenPath,
      useCliSession: true,
      fetchImpl: makeMockFetch(async (_url, opts) => {
        seenAuth.push(opts.headers.Authorization);
        return {
          status: 200,
          body: { user: { id: 'u_cli', email: 'dev@weond.com' } },
        };
      }),
    });

    // 1. Before `wec connect`, calling an account tool prompts the user to run `wec connect`.
    const before = await handleJsonRpcMessage(
      { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'weond_whoami', arguments: {} } },
      client
    );
    assert.equal(before.result.isError, true);
    assert.match(before.result.content[0].text, /wec connect/);

    // 2. Symlink token files MUST be refused.
    const realTarget = join(dir, 'real.json');
    writeFileSync(realTarget, JSON.stringify({ access_token: 'weond_cli_symlink_secret' }));
    symlinkSync(realTarget, tokenPath);
    assert.equal(loadCliStoredToken(tokenPath), '');
    rmSync(tokenPath);

    // 3. After `wec connect` writes token.json, the same running MCP client picks it up dynamically without restart.
    const cliSecret = 'weond_cli_live_session_token_999';
    writeFileSync(tokenPath, JSON.stringify({ access_token: cliSecret, token_type: 'Bearer' }));
    const after = await handleJsonRpcMessage(
      { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'weond_whoami', arguments: {} } },
      client
    );
    assert.equal(after.result.isError, undefined);
    assert.equal(seenAuth[0], `Bearer ${cliSecret}`);
    assert.ok(!client.scrub(`failed with ${cliSecret}`).includes(cliSecret));

    // 4. The CLI keeps its session in the folder it had under its old name.
    assert.ok(resolveCliTokenPath({ platform: 'linux', env: { XDG_CONFIG_HOME: '/tmp/xdg' }, homeDir: '/home/u' }).endsWith('/tmp/xdg/weonc/token.json'));
    assert.ok(resolveCliTokenPath({ platform: 'darwin', env: {}, homeDir: '/Users/u' }).includes('Library/Application Support/weonc/token.json'));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('MCP executes list/deploy/env/plugin tools, validates delete_env_var key & create port:0, and stdio bin responds to initialize', async () => {
  const calls = [];
  const client = new WeondClient({
    apiUrl: 'http://127.0.0.1:3000',
    token: 'weond_pat_test',
    fetchImpl: makeMockFetch((url, init) => {
      calls.push({ url, method: init?.method || 'GET', body: init?.body || '' });
      if (url.includes('/req/graphql')) {
        const parsed = JSON.parse(String(init?.body || '{}'));
        const q = String(parsed.query || '');
        if (q.includes('workspaceCatalog')) return { status: 200, body: { data: { workspaceCatalog: { projects: [{ id: 'p1', slug: 'app' }] } } } };
        if (q.includes('queueProjectDeployment')) return { status: 200, body: { data: { queueProjectDeployment: { id: 'd1', status: 'queued' } } } };
        if (q.includes('redeployDeployment')) return { status: 200, body: { data: { redeployDeployment: { id: 'd2', status: 'queued' } } } };
        if (q.includes('rollbackDeployment')) return { status: 200, body: { data: { rollbackDeployment: { id: 'd3', status: 'live' } } } };
        if (q.includes('upsertProjectEnvVar')) return { status: 200, body: { data: { upsertProjectEnvVar: { id: 'e1', key: 'API_KEY' } } } };
        if (q.includes('deleteProjectEnvVar')) return { status: 200, body: { data: { deleteProjectEnvVar: true } } };
      }
      if (url.includes('/plugins')) return { status: 200, body: { providers: [], connections: [], bindings: [] } };
      return { status: 200, body: { ok: true } };
    }),
  });

  for (const [name, args] of [
    ['weond_list_projects', { workspaceId: 'ws_1' }],
    ['weond_queue_deployment', { projectId: 'p1', branch: 'main' }],
    ['weond_redeploy', { deploymentId: 'd1' }],
    ['weond_rollback_deployment', { projectId: 'p1', deploymentId: 'd1' }],
    ['weond_set_env_var', { projectId: 'p1', key: 'API_KEY', value: 'v1' }],
    ['weond_delete_env_var', { projectId: 'p1', key: 'API_KEY' }],
    ['weond_list_plugins', { workspaceId: 'ws_1' }],
  ]) {
    const res = await handleJsonRpcMessage(
      { jsonrpc: '2.0', id: name, method: 'tools/call', params: { name, arguments: args } },
      client
    );
    assert.equal(res.result.isError, undefined, `tool ${name} unexpectedly errored: ${res.result.content?.[0]?.text}`);
  }

  // Negative validation: invalid env key on weond_delete_env_var
  const badDel = await handleJsonRpcMessage(
    { jsonrpc: '2.0', id: 'bad-del', method: 'tools/call', params: { name: 'weond_delete_env_var', arguments: { projectId: 'p1', key: '123-BAD!' } } },
    client
  );
  assert.equal(badDel.error?.code, -32602);

  // Negative validation: port 0 on weond_create_project without background_worker cfMode
  const badPort = await handleJsonRpcMessage(
    { jsonrpc: '2.0', id: 'bad-port', method: 'tools/call', params: { name: 'weond_create_project', arguments: { repoFullName: 'acme/app', port: 0 } } },
    client
  );
  assert.equal(badPort.error?.code, -32602);

  // Subprocess smoke test of bin/weond-mcp.mjs
  const { execFileSync } = await import('node:child_process');
  const binOut = execFileSync(process.execPath, [join(import.meta.dirname, '../bin/weond-mcp.mjs')], {
    input: JSON.stringify({ jsonrpc: '2.0', id: 99, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test', version: '1.0.0' } } }) + '\n',
    encoding: 'utf8',
    timeout: 10000,
  });
  assert.match(binOut, /"serverInfo"/);
});
