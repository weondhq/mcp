import test from 'node:test';
import assert from 'node:assert/strict';
import { WeondClient } from '../src/client.mjs';
import { OPERATIONS, OPERATION_TOOLS, findOperations, operationById, runOperation } from '../src/operations.mjs';
import { executeTool, handleJsonRpcMessage, toolsFor } from '../src/server.mjs';
import { ToolValidationError } from '../src/validate.mjs';

const WORKSPACES = { data: { workspaces: [{ id: 'ws_1', slug: 'acme' }] } };
const PROJECTS = { data: { projects: [{ id: 'p1', slug: 'shop', workspaceId: 'ws_2' }] } };

/** A client whose requests get the given answers in turn. */
function clientWith(...answers) {
  const calls = [];
  const client = new WeondClient({
    apiUrl: 'https://api.test',
    token: 'secret-token',
    fetchImpl: async (url, options) => {
      calls.push({ url: url.replace('https://api.test', ''), ...options, body: options.body && JSON.parse(options.body) });
      const answer = answers.shift();
      assert.ok(answer, `unexpected request ${url}`);
      return new Response(JSON.stringify(answer), { headers: { 'content-type': 'application/json' } });
    },
  });
  return { client, calls };
}

test('every operation is a valid tool with a unique name', () => {
  const names = OPERATION_TOOLS.map((tool) => tool.name);
  assert.equal(new Set(names).size, OPERATIONS.length);
  for (const tool of OPERATION_TOOLS) {
    assert.match(tool.name, /^[a-z][a-z0-9_]{2,63}$/);
    assert.ok(tool.description);
    for (const name of tool.inputSchema.required) assert.ok(tool.inputSchema.properties[name]);
  }
  const remove = OPERATION_TOOLS.find((tool) => tool.name === 'weond_config_delete');
  assert.deepEqual(remove.annotations, { readOnlyHint: false, destructiveHint: true });
});

test('WEOND_MCP_TOOLS=all replaces the search tools by one tool per operation', () => {
  const all = toolsFor('all').map((tool) => tool.name);
  assert.equal(new Set(all).size, all.length);
  assert.ok(all.length > OPERATIONS.length);
  assert.ok(!all.includes('weond_run_read_operation'));
  assert.ok(toolsFor('').some((tool) => tool.name === 'weond_find_operations'));
});

test('finds operations by what they do', () => {
  const found = findOperations({ query: 'invite member' }).operations;
  assert.equal(found[0].operation.split(' ')[0], 'members');
  assert.ok(found[0].arguments.properties);
  assert.equal(findOperations().operations.length, OPERATIONS.length);
});

test('a Live Config store is found by name and changed in one request', async () => {
  const store = { stores: [{ id: 'cfg_9', name: 'Flags' }] };
  const { client, calls } = clientWith(WORKSPACES, store, { store: { id: 'cfg_9' } });
  const items = [{ operation: 'upsert', key: 'beta', value: false }];
  const answer = await executeTool(client, 'weond_change_config_items', { store: 'flags', items });
  assert.equal(answer.store.id, 'cfg_9');
  assert.equal(calls[2].method, 'PATCH');
  assert.equal(calls[2].url, '/api/workspaces/ws_1/config-stores/cfg_9/items');
  assert.deepEqual(calls[2].body, { items });
});

test('a project decides its own workspace', async () => {
  const catalog = { data: { catalog: { projects: [{ id: 'p1', deployments: [{ id: 'd1' }] }] } } };
  const { client, calls } = clientWith(PROJECTS, catalog);
  const answer = await executeTool(client, 'weond_run_read_operation', {
    operation: 'deployments list',
    arguments: { project: 'shop' },
  });
  assert.deepEqual(answer, [{ id: 'd1' }]);
  assert.equal(calls[1].body.operationName, 'WorkspaceCatalog');
  assert.deepEqual(calls[1].body.variables, { workspaceId: 'ws_2' });
});

test('each run tool only takes operations of its own kind', async () => {
  const { client, calls } = clientWith();
  await assert.rejects(
    executeTool(client, 'weond_run_read_operation', { operation: 'config delete', arguments: { store: 'x' } }),
    ToolValidationError
  );
  await assert.rejects(
    executeTool(client, 'weond_run_change_operation', { operation: 'config delete', arguments: { store: 'x' } }),
    /weond_run_delete_operation/
  );
  assert.equal(calls.length, 0);
});

test('wrong arguments and paths are refused before a request', async () => {
  const { client, calls } = clientWith();
  const run = (id, args) => runOperation(client, operationById(id), args);
  await assert.rejects(run('config list', { nope: 1 }), ToolValidationError);
  await assert.rejects(run('deployments get', { deployment: '..' }), ToolValidationError);
  assert.throws(() => operationById('config explode'), /weond_find_operations/);
  assert.equal(calls.length, 0);
});

test('a new secret reaches the user, secrets in read answers do not', async () => {
  const made = OPERATIONS.find((op) => op.id === 'tokens create');
  assert.equal(made.showsSecret, true);
  const { client } = clientWith({ token: 'weond_pat_abc123', data: { token: 'weond_pat_abc123' } }, [
    { note: 'weond_pat_abc123' },
  ]);
  const args = Object.fromEntries(
    made.params.filter((p) => p.required).map((p) => [p.name, p.type === 'strings' ? ['read'] : 'ci'])
  );
  assert.match(JSON.stringify(await runOperation(client, made, args)), /weond_pat_abc123/);
  const listed = await runOperation(client, { ...made, kind: 'read', showsSecret: false, answer: '', params: [], request: { method: 'GET', path: '/api/x' } }, {});
  assert.doesNotMatch(JSON.stringify(listed), /weond_pat_abc123/);
});

test('the server tells agents how to work with it', async () => {
  const { client } = clientWith();
  const answer = await handleJsonRpcMessage({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }, client);
  assert.match(answer.result.instructions, /weond_find_operations/);
  assert.equal(answer.result.serverInfo.version, '2.5.1');
});

test('the project list keeps what helps and leaves the settings out', async () => {
  const deployment = { id: 'd1', status: 'failed', commitSha: 'abc', commitMessage: 'Fix', deployProvider: 'edge', artifactBytes: 1, previewHost: null, error: 'token weond_pat_abcdefghijklmnop1' };
  const { client } = clientWith({
    data: {
      catalog: {
        projects: [{
          id: 'p1', name: 'Shop', slug: 'shop', primaryHost: '', customHost: 'shop.example', wafBlockedCountries: [], cpuLimit: '1',
          deployments: Array.from({ length: 9 }, () => deployment),
          env: [{ id: 'KEY', key: 'KEY', environments: ['production'], values: [{ fingerprint: 'f', readable: false }] }],
          domains: [{ hostname: 'shop.example' }],
        }],
        domains: [{ id: 'dom1', projectId: 'p1', hostname: 'shop.example', status: 'verified', dnsProvider: 'x', addedBy: { name: 'Ada' } }],
      },
    },
  });
  const { projects, domains } = await executeTool(client, 'weond_list_projects', { workspaceId: 'ws_1' });
  assert.deepEqual(Object.keys(projects[0]), ['id', 'name', 'slug', 'customHost', 'deployments', 'env']);
  assert.equal(projects[0].deployments.length, 5);
  assert.deepEqual(Object.keys(projects[0].deployments[0]), ['id', 'status', 'commitSha', 'commitMessage', 'error']);
  assert.doesNotMatch(projects[0].deployments[0].error, /weond_pat_/);
  assert.deepEqual(projects[0].env, [{ key: 'KEY', environments: ['production'] }]);
  assert.deepEqual(domains, [{ id: 'dom1', projectId: 'p1', hostname: 'shop.example', status: 'verified' }]);
});

test('usage does not show the numbers of the payment provider', async () => {
  const { client } = clientWith({ plan: 'pro', polarCustomerId: 'c', polarSubscriptionId: 's', mockMode: false }, { balanceCents: 0 }, { data: { usage: { plan: 'pro' } } });
  const answer = await executeTool(client, 'weond_get_usage', { workspaceId: 'ws_1' });
  assert.deepEqual(answer.subscription, { plan: 'pro' });
});
