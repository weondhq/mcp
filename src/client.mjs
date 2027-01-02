import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { ToolValidationError, assertSafeDomainId, assertSafePathId } from './validate.mjs';

const DEFAULT_API_URL = 'https://api.weond.com';
const MAX_RESPONSE_BYTES = 4 * 1024 * 1024; // 4 MiB
const MAX_CLI_TOKEN_FILE_BYTES = 16 * 1024; // 16 KiB

export function resolveCliTokenPath({
  platform = process.platform,
  env = process.env,
  homeDir = os.homedir(),
} = {}) {
  let configBase;
  if (platform === 'darwin') {
    configBase = path.join(homeDir, 'Library', 'Application Support');
  } else if (platform === 'win32') {
    configBase = env.APPDATA || path.join(homeDir, 'AppData', 'Roaming');
  } else {
    configBase = env.XDG_CONFIG_HOME || path.join(homeDir, '.config');
  }
  return path.join(configBase, 'weonc', 'token.json');
}

export function loadCliStoredToken(tokenPath = resolveCliTokenPath()) {
  if (!tokenPath) {
    return '';
  }
  try {
    const st = fs.lstatSync(tokenPath);
    if (!st.isFile() || st.isSymbolicLink() || st.size <= 0 || st.size > MAX_CLI_TOKEN_FILE_BYTES) {
      return '';
    }
    const raw = fs.readFileSync(tokenPath, 'utf8');
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed.access_token === 'string') {
      return parsed.access_token.trim();
    }
  } catch {
    // Missing or unreadable CLI token file simply means not signed in via `wec connect`.
  }
  return '';
}
// Every pattern has to stay linear: a log line can be megabytes long and its author may not be friendly.
// A key without its end hides the rest of the text.
const PEM_PRIVATE_KEY_RE =
  /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----|[\s\S]*)/g;
const HEADER_COOKIE_SECRET_RE =
  /((?:x-weond-protection-bypass|x-api-key|x-auth-token)\s*[:=]\s*|(?:__weond_draft|weond_session)\s*=\s*)[^\s,;'"`]+/gi;
const TOKEN_SCRUB_RE =
  /(weond_(?:pat|con|ref|cli|scim|gate|hook|bypass)_[a-zA-Z0-9_-]+|wd[mh]_[a-zA-Z0-9_-]+|polar_oat_[a-zA-Z0-9_-]+|github_pat_[a-zA-Z0-9_-]+|gh[oprsu]_[a-zA-Z0-9_-]+|sntrys_[a-zA-Z0-9_=-]+|sb_secret_[a-zA-Z0-9_-]+|ASIA[0-9A-Z]{16}|whsec_(?:cron_)?[a-zA-Z0-9_+/=-]+|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|eyJ[a-zA-Z0-9_-]{10,2000}\.[a-zA-Z0-9_-]{10,8000}\.[a-zA-Z0-9_-]{10,})/gi;
// These prefixes also occur inside ordinary words such as "core_js" and "task_test_run", so they count only
// at the start of a word and with a digit.
const SHORT_PREFIX_TOKEN_RE =
  /(?<![a-zA-Z0-9_])(?:re|sbp|sba|napi|(?:sk|rk)_(?:live|test))_(?=[a-zA-Z0-9_-]*\d)[a-zA-Z0-9_-]{6,}/gi;
const DASH_PREFIX_TOKEN_RE = /(?<![a-zA-Z0-9_-])(?:glpat-[a-zA-Z0-9_-]{16,}|sk-[a-zA-Z0-9_-]{20,}|xox[abeprs]-[a-zA-Z0-9-]{10,}|npm_[a-zA-Z0-9]{30,})/g;
// A variable with a telling name, as programs print it: DATABASE_PASSWORD=value, or API_KEY: value in capitals.
const SECRET_NAME = '(?:SECRET|PASSWORD|PASSWD|TOKEN|API_?KEY|PRIVATE_KEY|ACCESS_KEY|AUTH_KEY|SIGNING_KEY|ENCRYPTION_KEY|DATABASE_URL|POSTGRES_URL|MYSQL_URL|REDIS_URL|MONGO(?:DB)?_URI|SMTP_PASS|JWT_KEY)';
const SECRET_VALUE = `("[^"\\r\\n]*"|'[^'\\r\\n]*'|[^\\s,;&}{"']{3,})`;
const SECRET_ASSIGNMENT_RE = new RegExp(`(?<![a-zA-Z0-9_])([A-Z0-9_]{0,80}${SECRET_NAME}[A-Z0-9_]{0,80}["']?=)${SECRET_VALUE}`, 'gi');
const SECRET_SETTING_RE = new RegExp(`(?<![a-zA-Z0-9_])([A-Z0-9_]{0,80}${SECRET_NAME}[A-Z0-9_]{0,80}["']?\\s*:\\s*)${SECRET_VALUE}`, 'g');
const AUTHORIZATION_HEADER_RE = /(authorization["']?\s*[:=]\s*["']?(?:bearer|basic)\s+)[^\s,;'"`]+/gi;
const AUTHORIZATION_SCHEME_RE = /(?<![a-zA-Z0-9_])(bearer|basic)(\s+)([a-zA-Z0-9._~+/=-]+)/gi;
const URL_CREDENTIALS_RE = /([a-zA-Z][a-zA-Z0-9+.-]{0,30}:\/\/)([^:\s/@]*):([^@\s/]+)@/g;
const RFC3339_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/i;
const LOG_TEXT_FIELDS = ['message', 'line', 'text', 'error', 'stderr', 'stdout', 'detail', 'raw'];

export const CONTAINER_LEVEL_SPECS = Object.freeze({
  'level-spark': { cpuLimit: '0.5', memoryLimit: '512m' },
  basic: { cpuLimit: '0.5', memoryLimit: '512m' },
  'level-micro': { cpuLimit: '0.5', memoryLimit: '512m' },
  'level-core': { cpuLimit: '1', memoryLimit: '1024m' },
  'standard-1': { cpuLimit: '1', memoryLimit: '1024m' },
  'level-small': { cpuLimit: '1', memoryLimit: '1024m' },
  'level-pulse': { cpuLimit: '2', memoryLimit: '2048m' },
  'standard-2': { cpuLimit: '2', memoryLimit: '2048m' },
  'level-medium': { cpuLimit: '2', memoryLimit: '2048m' },
  // Legacy aliases retained for backward-compatible client inputs
  'level-nano': { cpuLimit: '0.5', memoryLimit: '512m' },
  lite: { cpuLimit: '0.5', memoryLimit: '512m' },
  'level-surge': { cpuLimit: '2', memoryLimit: '2048m' },
  'standard-3': { cpuLimit: '2', memoryLimit: '2048m' },
  'level-large': { cpuLimit: '2', memoryLimit: '2048m' },
  'level-xl': { cpuLimit: '2', memoryLimit: '2048m' },
  'level-apex': { cpuLimit: '2', memoryLimit: '2048m' },
  'standard-4': { cpuLimit: '2', memoryLimit: '2048m' },
});

const PROJECT_FIELDS = [
  'id', 'name', 'slug', 'repoFullName', 'productionBranch', 'framework', 'cfMode',
  'primaryHost', 'customHost', 'activeDeploymentId', 'activeDeploymentStatus', 'createdAt', 'updatedAt',
];
const DEPLOYMENT_FIELDS = ['id', 'status', 'gitRef', 'environment', 'previewHost', 'commitSha', 'commitMessage', 'createdAt', 'finishedAt'];
const LISTED_DEPLOYMENTS = 5;

/** The named fields, without those that say nothing. */
function pick(source, names) {
  return Object.fromEntries(names.filter((name) => source[name] !== undefined && source[name] !== null && source[name] !== '').map((name) => [name, source[name]]));
}

function without(source, names) {
  return source && typeof source === 'object' ? Object.fromEntries(Object.entries(source).filter(([name]) => !names.includes(name))) : source;
}

function stripUndefined(obj) {
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (v !== undefined) {
      out[k] = v;
    }
  }
  return out;
}

function mapInspectionToCfMode(mode, recommendedTarget) {
  const m = String(mode || '').trim().toLowerCase();
  const rt = String(recommendedTarget || '').trim().toLowerCase();
  if (m === 'background_worker' || m === 'background-worker' || m === 'worker_bg' || m === 'background') {
    return 'background_worker';
  }
  if (m === 'service' || m === 'containers' || m === 'container' || rt === 'edge-containers') {
    return 'containers';
  }
  if (m === 'workers' || m === 'worker' || rt === 'edge-functions') {
    return 'workers';
  }
  return 'pages';
}

// Tells "Bearer jwt.token.sig" from prose such as "Basic authentication failed".
function looksLikeCredential(scheme, value) {
  if (value.length >= 20 || value.endsWith('=')) return true;
  if (scheme.toLowerCase() === 'basic') return Buffer.from(value, 'base64').toString('latin1').includes(':');
  return /\d/.test(value) || /\w\.\w/.test(value);
}

export function scrubSecrets(text, extraSecrets = []) {
  let out = String(text ?? '')
    .replace(PEM_PRIVATE_KEY_RE, '[redacted]')
    .replace(URL_CREDENTIALS_RE, '$1[redacted]:[redacted]@')
    .replace(HEADER_COOKIE_SECRET_RE, '$1[redacted]')
    .replace(TOKEN_SCRUB_RE, '[redacted]')
    .replace(SHORT_PREFIX_TOKEN_RE, '[redacted]')
    .replace(DASH_PREFIX_TOKEN_RE, '[redacted]')
    .replace(SECRET_ASSIGNMENT_RE, '$1[redacted]')
    .replace(SECRET_SETTING_RE, '$1[redacted]')
    .replace(AUTHORIZATION_HEADER_RE, '$1[redacted]')
    .replace(AUTHORIZATION_SCHEME_RE, (match, scheme, _gap, value) =>
      looksLikeCredential(scheme, value) ? '[redacted]' : match
    );
  for (const secret of extraSecrets) {
    if (typeof secret === 'string' && secret.length >= 4) {
      out = out.split(secret).join('[redacted]');
    }
  }
  return out;
}

export function normalizeApiBase(rawUrl) {
  const raw =
    rawUrl === undefined || rawUrl === null || String(rawUrl).trim() === ''
      ? DEFAULT_API_URL
      : String(rawUrl).trim();
  if (raw.includes('?') || raw.includes('#')) {
    throw new Error('WEOND_API_URL must not contain query parameters or fragments.');
  }
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error('WEOND_API_URL must be a valid URL.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('WEOND_API_URL must not contain embedded credentials.');
  }
  if (parsed.search || parsed.hash) {
    throw new Error('WEOND_API_URL must not contain query parameters or fragments.');
  }
  const host = parsed.hostname.toLowerCase();
  const isLoopback = host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || host === '::1';
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopback)) {
    throw new Error('WEOND_API_URL must use https:// (http:// is only allowed for localhost).');
  }
  const normalizedPath = parsed.pathname.replace(/\/+$/, '');
  return `${parsed.origin}${normalizedPath}`;
}

async function readBoundedText(res, maxBytes = MAX_RESPONSE_BYTES, controller) {
  const clHeader = res?.headers?.get?.('content-length');
  if (clHeader) {
    const parsedLen = Number.parseInt(clHeader, 10);
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      await res.body?.cancel?.().catch(() => undefined);
      controller?.abort?.();
      const err = new Error(`Weond API response exceeded ${maxBytes} bytes limit`);
      err.code = 'RESPONSE_TOO_LARGE';
      throw err;
    }
  }

  if (res?.body && typeof res.body.getReader === 'function') {
    const reader = res.body.getReader();
    const chunks = [];
    let totalBytes = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        const buf = value instanceof Uint8Array ? value : Buffer.from(value);
        totalBytes += buf.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel().catch(() => undefined);
          controller?.abort?.();
          const err = new Error(`Weond API response exceeded ${maxBytes} bytes limit`);
          err.code = 'RESPONSE_TOO_LARGE';
          throw err;
        }
        chunks.push(buf);
      }
    } finally {
      reader.releaseLock?.();
    }
    return Buffer.concat(chunks, totalBytes).toString('utf8');
  }

  const text = await res.text();
  if (Buffer.byteLength(text, 'utf8') > maxBytes) {
    const err = new Error(`Weond API response exceeded ${maxBytes} bytes limit`);
    err.code = 'RESPONSE_TOO_LARGE';
    throw err;
  }
  return text;
}

export class WeondClient {
  constructor(options = {}) {
    const {
      apiUrl = process.env.WEOND_API_URL || DEFAULT_API_URL,
      token,
      cliTokenPath,
      useCliSession,
      fetchImpl = fetch,
      maxResponseBytes = MAX_RESPONSE_BYTES,
    } = options;
    this.apiUrl = normalizeApiBase(apiUrl);
    const hasExplicitToken = Object.hasOwn(options, 'token') && token !== undefined;
    const envToken = String(process.env.WEOND_API_TOKEN || process.env.WEOND_TOKEN || '').trim();
    this.token = hasExplicitToken ? String(token || '').trim() : envToken;
    this.cliTokenPath = cliTokenPath;
    this.useCliSession =
      useCliSession !== undefined ? Boolean(useCliSession) : !hasExplicitToken && !this.token;
    this.lastLoadedCliToken = '';
    this.fetch = fetchImpl;
    this.maxResponseBytes = maxResponseBytes;
  }

  scrub(text) {
    const extra = [];
    for (const candidate of [this.token, this.lastLoadedCliToken]) {
      if (candidate) {
        extra.push(candidate);
        try {
          const encoded = encodeURIComponent(candidate);
          if (encoded && encoded !== candidate) {
            extra.push(encoded);
          }
        } catch {
          // Ignore URI encoding edge cases.
        }
      }
    }
    return scrubSecrets(text, extra);
  }

  scrubValue(value, depth = 0) {
    if (depth > 8 || value === null || value === undefined) return value;
    if (typeof value === 'string') return this.scrub(value);
    if (Array.isArray(value)) return value.map((item) => this.scrubValue(item, depth + 1));
    if (typeof value === 'object') {
      const out = {};
      for (const [k, v] of Object.entries(value)) {
        out[k] = this.scrubValue(v, depth + 1);
      }
      return out;
    }
    return value;
  }

  scrubLogEntry(entry) {
    if (typeof entry === 'string') return this.scrub(entry);
    if (!entry || typeof entry !== 'object') return entry;
    const copy = { ...entry };
    for (const field of LOG_TEXT_FIELDS) {
      if (typeof copy[field] === 'string') {
        copy[field] = this.scrub(copy[field]);
      }
    }
    if (copy.metadata && typeof copy.metadata === 'object') {
      copy.metadata = this.scrubValue(copy.metadata, 1);
    }
    if (copy.fields && typeof copy.fields === 'object') {
      copy.fields = this.scrubValue(copy.fields, 1);
    }
    return copy;
  }

  scrubLastError(record) {
    if (!record || typeof record !== 'object') return record;
    if (typeof record.lastError !== 'string') return record;
    return { ...record, lastError: this.scrub(record.lastError) };
  }

  resolveAuthToken() {
    if (this.token) {
      return this.token;
    }
    if (this.useCliSession) {
      const cliTok = loadCliStoredToken(this.cliTokenPath || resolveCliTokenPath());
      if (cliTok) {
        this.lastLoadedCliToken = cliTok;
        return cliTok;
      }
    }
    return '';
  }

  requireToken() {
    const resolved = this.resolveAuthToken();
    if (!resolved) {
      throw new Error(
        "Not signed in to Weond. Run 'wec connect' in your terminal to sign in with your Weond account (no manual token required)."
      );
    }
    return resolved;
  }

  async request(path, { method = 'GET', body, bearer, timeoutMs = 20000 } = {}) {
    const token = bearer ?? this.requireToken();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let res;
    let raw;
    try {
      res = await this.fetch(`${this.apiUrl}${path}`, {
        method,
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: 'application/json',
          'User-Agent': 'weond-mcp-server/2.5.1',
          ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
        redirect: 'manual',
        signal: controller.signal,
      });

      raw = await readBoundedText(res, this.maxResponseBytes, controller);
    } catch (err) {
      if (err?.code === 'RESPONSE_TOO_LARGE') {
        throw err;
      }
      if (err?.name === 'AbortError') {
        throw new Error(`Weond API request timed out after ${timeoutMs}ms`);
      }
      throw new Error(`Weond API request failed: ${this.scrub(err?.message || String(err))}`);
    } finally {
      clearTimeout(timer);
    }

    let parsed = null;
    if (raw) {
      try {
        parsed = JSON.parse(raw);
      } catch {
        // Some routes answer a success with plain text.
        if (res.ok && bearer) return { ok: true };
        const contentType = String(res.headers?.get?.('content-type') || '')
          .split(';')[0]
          .trim();
        const detail = contentType ? `HTTP ${res.status}, ${contentType}` : `HTTP ${res.status}`;
        const err = new Error(`Weond API returned a non-JSON response (${detail})`);
        err.status = res.status;
        throw err;
      }
    }

    if (!res.ok) {
      const msg =
        (typeof parsed?.error === 'string' ? parsed.error : parsed?.error?.message) ||
        parsed?.errors?.[0]?.message ||
        parsed?.error_description ||
        parsed?.detail ||
        parsed?.message ||
        res.statusText ||
        `HTTP ${res.status}`;
      const err = new Error(`Weond API error (${res.status}): ${this.scrub(msg)}`);
      err.status = res.status;
      const errCode = parsed?.error?.code || parsed?.errors?.[0]?.extensions?.code;
      if (errCode) {
        err.code = errCode;
      }
      throw err;
    }
    return parsed;
  }

  async graphql(query, variables = {}, operationName) {
    const payload = await this.request('/req', {
      method: 'POST',
      body: { query, variables, ...(operationName ? { operationName } : {}) },
    });
    if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) {
      throw new Error('Weond API returned an invalid response');
    }
    if (Array.isArray(payload?.errors) && payload.errors.length > 0) {
      const first = payload.errors[0];
      const err = new Error(`Weond GraphQL error: ${this.scrub(first?.message || 'Request failed')}`);
      if (first?.extensions?.status) {
        err.status = first.extensions.status;
      }
      if (first?.extensions?.code) {
        err.code = first.extensions.code;
      }
      throw err;
    }
    return payload?.data;
  }

  whoami() {
    return this.request('/req/auth/me');
  }

  async listWorkspaces() {
    const data = await this.graphql(
      `query Workspaces {
        workspaces { id publicId name slug role projectCount maxProjects maxConcurrentBuilds createdAt updatedAt }
      }`,
      {},
      'Workspaces'
    );
    return data?.workspaces ?? [];
  }

  async listProjects(workspaceId) {
    const data = await this.graphql(
      `query WorkspaceCatalog($workspaceId: UUID!) {
        catalog(workspaceId: $workspaceId, deploymentLimit: 5) {
          projects {
            id name slug gitProvider repoFullName productionBranch runtime
            primaryHost customHost activeDeploymentId createdAt updatedAt
            deployments { id status gitRef environment previewHost commitSha commitMessage createdAt finishedAt error }
            env { id key environments values { environment fingerprint updatedAt readable } }
          }
          domains { id projectId hostname environment status sslStatus }
        }
      }`,
      { workspaceId },
      'WorkspaceCatalog'
    );
    // The API answers with every setting of each project. The operation "projects get" is there for one of them.
    const catalog = data?.catalog ?? {};
    return {
      projects: (catalog.projects ?? []).map((p) => ({
        ...pick(p, PROJECT_FIELDS),
        deployments: (p.deployments ?? []).slice(0, LISTED_DEPLOYMENTS).map((d) => ({
          ...pick(d, DEPLOYMENT_FIELDS),
          ...(d.error ? { error: this.scrub(d.error) } : {}),
        })),
        env: (p.env ?? []).map((variable) => pick(variable, ['key', 'environments'])),
      })),
      domains: (catalog.domains ?? []).map((d) => pick(d, ['id', 'projectId', 'hostname', 'environment', 'redirectTarget', 'status', 'sslStatus'])),
    };
  }

  async getDeploymentLogs(deploymentId, limit = 200) {
    const safeLimit = Math.max(1, Math.min(Number(limit) || 200, 500));
    const data = await this.graphql(
      `query DeploymentLogs($deploymentId: UUID!, $limit: Int) {
        deploymentLogs(deploymentId: $deploymentId, limit: $limit) {
          logs { id stream message createdAt }
        }
      }`,
      { deploymentId, limit: safeLimit },
      'DeploymentLogs'
    );
    const logs = data?.deploymentLogs?.logs ?? [];
    return logs.map((entry) => this.scrubLogEntry(entry));
  }

  async queueDeployment(projectId, branch) {
    const data = await this.graphql(
      `mutation QueueDeployment($projectId: UUID!, $branch: String) {
        queueDeployment(projectId: $projectId, branch: $branch) { id }
      }`,
      { projectId, ...(branch ? { branch } : {}) },
      'QueueDeployment'
    );
    return data?.queueDeployment;
  }

  async redeployDeployment(deploymentId) {
    const data = await this.graphql(
      `mutation RedeployDeployment($id: UUID!) {
        redeployDeployment(id: $id) { id }
      }`,
      { id: deploymentId },
      'RedeployDeployment'
    );
    return data?.redeployDeployment;
  }

  async rollbackDeployment(projectId, deploymentId) {
    const data = await this.graphql(
      `mutation RollbackDeployment($projectId: UUID!, $deploymentId: UUID!) {
        rollbackDeployment(projectId: $projectId, deploymentId: $deploymentId) { activeDeploymentId }
      }`,
      { projectId, deploymentId },
      'RollbackDeployment'
    );
    return data?.rollbackDeployment;
  }

  async setEnvVar(projectId, key, value, environments = ['production', 'preview', 'development']) {
    const data = await this.graphql(
      `mutation SetEnvVar($projectId: UUID!, $key: String!, $value: String!, $environments: [String!]!) {
        setEnvVar(projectId: $projectId, key: $key, value: $value, environments: $environments) { key environments }
      }`,
      { projectId, key, value, environments },
      'SetEnvVar'
    );
    return data?.setEnvVar;
  }

  async deleteEnvVar(projectId, key, environments = ['production', 'preview', 'development']) {
    const data = await this.graphql(
      `mutation DeleteEnvVar($projectId: UUID!, $key: String!, $environments: [String!]!) {
        deleteEnvVar(projectId: $projectId, key: $key, environments: $environments) { deleted }
      }`,
      { projectId, key, environments },
      'DeleteEnvVar'
    );
    return data?.deleteEnvVar;
  }

  async listPlugins(workspaceId) {
    assertSafePathId(workspaceId, 'workspaceId');
    const qs = new URLSearchParams({ workspaceId });
    const answer = await this.request(`/api/plugins/catalog?${qs.toString()}`);
    // The rest of the catalog is text for the dashboard.
    if (!Array.isArray(answer?.catalog)) return answer;
    return { ...answer, catalog: answer.catalog.map((plugin) => pick(plugin, ['id', 'name', 'category', 'tagline', 'resourceLabel', 'envPreviewKeys'])) };
  }

  listPluginResources(provider, workspaceId) {
    assertSafePathId(provider, 'provider');
    assertSafePathId(workspaceId, 'workspaceId');
    const qs = new URLSearchParams({ workspaceId });
    return this.request(`/api/plugins/${encodeURIComponent(provider)}/resources?${qs.toString()}`);
  }

  bindPlugin(provider, payload) {
    assertSafePathId(provider, 'provider');
    if (payload?.workspaceId) {
      assertSafePathId(payload.workspaceId, 'workspaceId');
    }
    return this.request(`/api/plugins/${encodeURIComponent(provider)}/bind`, {
      method: 'POST',
      body: payload,
    });
  }

  unbindPlugin(bindingId) {
    assertSafePathId(bindingId, 'bindingId');
    return this.request(`/api/plugin-bindings/${encodeURIComponent(bindingId)}`, {
      method: 'DELETE',
    });
  }

  syncPlugin(bindingId) {
    assertSafePathId(bindingId, 'bindingId');
    return this.request(`/api/plugin-bindings/${encodeURIComponent(bindingId)}/sync`, {
      method: 'POST',
    });
  }

  async listDomains(workspaceId, projectId) {
    assertSafePathId(workspaceId, 'workspaceId');
    if (projectId !== undefined) {
      assertSafePathId(projectId, 'projectId');
    }
    const data = await this.graphql(
      `query WorkspaceCatalog($workspaceId: UUID!) {
        catalog(workspaceId: $workspaceId, deploymentLimit: 1) {
          domains {
            id projectId hostname environment gitBranch redirectTarget redirectStatus status sslStatus dnsProvider lastError createdAt
            verification { type name value }
            cname { name value }
          }
        }
      }`,
      { workspaceId },
      'WorkspaceCatalog'
    );
    const domains = (data?.catalog?.domains ?? []).map((d) => this.scrubLastError(d));
    return projectId ? domains.filter((d) => d.projectId === projectId) : domains;
  }

  async addDomain(input) {
    if (input.workspaceId !== undefined) assertSafePathId(input.workspaceId, 'workspaceId');
    if (input.projectId !== undefined) assertSafePathId(input.projectId, 'projectId');
    const data = await this.graphql(
      `mutation AddDomain($workspaceId: UUID, $projectId: UUID, $hostname: String!, $environment: String, $gitBranch: String, $redirectTarget: String, $redirectStatus: Int) {
        addDomain(workspaceId: $workspaceId, projectId: $projectId, hostname: $hostname, environment: $environment, gitBranch: $gitBranch, redirectTarget: $redirectTarget, redirectStatus: $redirectStatus) {
          id projectId hostname environment gitBranch redirectTarget redirectStatus status sslStatus dnsProvider lastError createdAt
          verification { type name value }
          cname { name value }
        }
      }`,
      stripUndefined({
        workspaceId: input.workspaceId,
        projectId: input.projectId,
        hostname: input.hostname,
        environment: input.environment,
        gitBranch: input.gitBranch,
        redirectTarget: input.redirectTarget,
        redirectStatus: input.redirectStatus,
      }),
      'AddDomain'
    );
    return this.scrubLastError(data?.addDomain);
  }

  async verifyDomain(domainId) {
    assertSafeDomainId(domainId, 'domainId');
    const data = await this.graphql(
      `mutation VerifyDomain($id: UUID!) {
        verifyDomain(id: $id) {
          id projectId hostname environment gitBranch redirectTarget redirectStatus status sslStatus dnsProvider lastError createdAt
          verification { type name value }
          cname { name value }
        }
      }`,
      { id: domainId },
      'VerifyDomain'
    );
    return this.scrubLastError(data?.verifyDomain);
  }

  async updateDomain(domainId, input) {
    assertSafeDomainId(domainId, 'domainId');
    if (input.workspaceId !== undefined) assertSafePathId(input.workspaceId, 'workspaceId');
    if (input.projectId !== undefined) assertSafePathId(input.projectId, 'projectId');
    const data = await this.graphql(
      `mutation UpdateDomain($id: UUID!, $workspaceId: UUID, $projectId: UUID, $environment: String, $gitBranch: String, $redirectTarget: String, $redirectStatus: Int) {
        updateDomain(id: $id, workspaceId: $workspaceId, projectId: $projectId, environment: $environment, gitBranch: $gitBranch, redirectTarget: $redirectTarget, redirectStatus: $redirectStatus) {
          id projectId hostname environment gitBranch redirectTarget redirectStatus status sslStatus dnsProvider lastError createdAt
          verification { type name value }
          cname { name value }
        }
      }`,
      stripUndefined({
        id: domainId,
        workspaceId: input.workspaceId,
        projectId: input.projectId,
        environment: input.environment,
        gitBranch: input.gitBranch,
        redirectTarget: input.redirectTarget,
        redirectStatus: input.redirectStatus,
      }),
      'UpdateDomain'
    );
    return this.scrubLastError(data?.updateDomain);
  }

  async deleteDomain(domainId) {
    assertSafeDomainId(domainId, 'domainId');
    const data = await this.graphql(
      `mutation DeleteDomain($id: UUID!) {
        deleteDomain(id: $id) { deleted }
      }`,
      { id: domainId },
      'DeleteDomain'
    );
    return data?.deleteDomain;
  }

  async listCronJobs(projectId) {
    assertSafePathId(projectId, 'projectId');
    const data = await this.graphql(
      `query CronJobs($projectId: UUID!) {
        cronJobs(projectId: $projectId) {
          id projectId name schedule timeZone path httpMethod maxRetries hasSecret enabled lastRunAt nextRunAt lastStatus lastError
        }
      }`,
      { projectId },
      'CronJobs'
    );
    return (data?.cronJobs ?? []).map((c) => this.scrubLastError(c));
  }

  async createCronJob(input) {
    assertSafePathId(input.projectId, 'projectId');
    const data = await this.graphql(
      `mutation CreateCronJob($input: CreateCronJobInput!) {
        createCronJob(input: $input) {
          id projectId name schedule timeZone path httpMethod maxRetries hasSecret signingSecret enabled lastRunAt nextRunAt lastStatus lastError
        }
      }`,
      {
        input: stripUndefined({
          projectId: input.projectId,
          name: input.name,
          schedule: input.schedule,
          timeZone: input.timeZone,
          path: input.path,
          httpMethod: input.httpMethod,
          maxRetries: input.maxRetries,
          secret: input.secret,
          generateSecret: input.generateSecret,
        }),
      },
      'CreateCronJob'
    );
    return this.scrubLastError(data?.createCronJob);
  }

  async updateCronJob(cronId, input) {
    assertSafePathId(cronId, 'cronId');
    const data = await this.graphql(
      `mutation UpdateCronJob($id: UUID!, $input: UpdateCronJobInput!) {
        updateCronJob(id: $id, input: $input) {
          id projectId name schedule timeZone path httpMethod maxRetries hasSecret signingSecret enabled lastRunAt nextRunAt lastStatus lastError
        }
      }`,
      {
        id: cronId,
        input: stripUndefined({
          name: input.name,
          schedule: input.schedule,
          timeZone: input.timeZone,
          path: input.path,
          httpMethod: input.httpMethod,
          maxRetries: input.maxRetries,
          secret: input.secret,
          regenerateSecret: input.regenerateSecret,
        }),
      },
      'UpdateCronJob'
    );
    return this.scrubLastError(data?.updateCronJob);
  }

  async toggleCronJob(cronId, enabled) {
    assertSafePathId(cronId, 'cronId');
    const data = await this.graphql(
      `mutation ToggleCronJob($id: UUID!, $enabled: Boolean!) {
        toggleCronJob(id: $id, enabled: $enabled) { status }
      }`,
      { id: cronId, enabled },
      'ToggleCronJob'
    );
    return data?.toggleCronJob;
  }

  async deleteCronJob(cronId) {
    assertSafePathId(cronId, 'cronId');
    const data = await this.graphql(
      `mutation DeleteCronJob($id: UUID!) {
        deleteCronJob(id: $id) { deleted }
      }`,
      { id: cronId },
      'DeleteCronJob'
    );
    return data?.deleteCronJob;
  }

  async runCronJobNow(cronId) {
    assertSafePathId(cronId, 'cronId');
    const data = await this.graphql(
      `mutation RunCronJobNow($id: UUID!) {
        runCronJobNow(id: $id) {
          id projectId name schedule timeZone path httpMethod maxRetries hasSecret enabled lastRunAt nextRunAt lastStatus lastError
        }
      }`,
      { id: cronId },
      'RunCronJobNow'
    );
    return this.scrubLastError(data?.runCronJobNow);
  }

  async getRuntimeLogs(deploymentId, { limit, since } = {}) {
    assertSafePathId(deploymentId, 'deploymentId');
    const qs = new URLSearchParams();
    if (limit !== undefined) {
      if (typeof limit !== 'number' || !Number.isInteger(limit) || limit < 1 || limit > 500) {
        throw new ToolValidationError('limit must be an integer between 1 and 500.');
      }
      qs.set('limit', String(limit));
    }
    if (since !== undefined) {
      if (typeof since !== 'string' || !RFC3339_RE.test(since) || Number.isNaN(Date.parse(since))) {
        throw new ToolValidationError('since must be a valid RFC3339/ISO-8601 timestamp.');
      }
      qs.set('since', since);
    }
    const query = qs.toString();
    const res = await this.request(
      `/req/deployments/${encodeURIComponent(deploymentId)}/logs/runtime${query ? `?${query}` : ''}`
    );
    const scrubEntry = (entry) => this.scrubLogEntry(entry);
    if (Array.isArray(res)) {
      return res.map(scrubEntry);
    }
    if (res && typeof res === 'object') {
      if (Array.isArray(res.logs)) {
        return { ...res, logs: res.logs.map(scrubEntry) };
      }
      if (Array.isArray(res.entries)) {
        return { ...res, entries: res.entries.map(scrubEntry) };
      }
      if (res.data && Array.isArray(res.data.logs)) {
        return { ...res, data: { ...res.data, logs: res.data.logs.map(scrubEntry) } };
      }
    }
    return res;
  }

  async updateProjectSettings(projectId, settings = {}) {
    assertSafePathId(projectId, 'projectId');
    const input = stripUndefined({
      containerLevel: settings.containerLevel,
      port: settings.port,
      healthcheckPath: settings.healthcheckPath,
      releaseCommand: settings.releaseCommand,
      regionPolicy: settings.regionPolicy,
      cfMode: settings.cfMode,
      cpuLimit: settings.cpuLimit,
      memoryLimit: settings.memoryLimit,
      productionBranch: settings.productionBranch,
      rootDir: settings.rootDir,
      installCommand: settings.installCommand,
      buildCommand: settings.buildCommand,
      startCommand: settings.startCommand,
      outputDir: settings.outputDir,
      basePath: settings.basePath,
      previewEnabled: settings.previewEnabled,
      ignoredPaths: settings.ignoredPaths,
    });

    if (input.containerLevel) {
      const spec = CONTAINER_LEVEL_SPECS[input.containerLevel];
      if (spec) {
        if (input.cpuLimit === undefined) input.cpuLimit = spec.cpuLimit;
        if (input.memoryLimit === undefined) input.memoryLimit = spec.memoryLimit;
      }
    }

    const data = await this.graphql(
      `mutation UpdateProject($id: UUID!, $input: PatchProjectInput!) {
        updateProject(id: $id, input: $input) { id }
      }`,
      { id: projectId, input },
      'UpdateProject'
    );
    return data?.updateProject;
  }

  async inspectRepo({ provider = 'github', repoFullName, branch, rootDir }) {
    const input = stripUndefined({
      provider,
      repoFullName,
      branch: branch?.trim() || undefined,
      rootDir: rootDir && rootDir.trim() !== '.' ? rootDir.trim() : undefined,
    });
    const data = await this.graphql(
      `query InspectRepo($input: InspectRepoInput!) {
        inspectRepo(input: $input) {
          repoFullName defaultBranch resolvedBranch
          framework runtime recommendedTarget mode
          installCommand buildCommand startCommand outputDir
          port basePath hasDockerfile hasApiDir confidence notes
        }
      }`,
      { input },
      'InspectRepo'
    );
    return data?.inspectRepo;
  }

  async createProject(input = {}) {
    if (input.workspaceId !== undefined) {
      assertSafePathId(input.workspaceId, 'workspaceId');
    }
    const [repoOwner = '', repoName = ''] = String(input.repoFullName || '').trim().split('/');
    if (!repoOwner || !repoName) {
      throw new ToolValidationError('repoFullName must be in "owner/repo" format.');
    }

    const needsInspection =
      input.installCommand === undefined ||
      input.buildCommand === undefined ||
      input.startCommand === undefined;

    let inspection = null;
    if (needsInspection) {
      inspection = await this.inspectRepo({
        provider: 'github',
        repoFullName: `${repoOwner}/${repoName}`,
        branch: input.branch,
        rootDir: input.rootDir,
      });
    }

    const branch =
      input.branch?.trim() ||
      inspection?.resolvedBranch?.trim() ||
      inspection?.defaultBranch?.trim() ||
      'main';
    const framework = input.framework?.trim() || inspection?.framework?.trim() || 'Auto';
    const cfMode =
      input.cfMode ||
      (inspection ? mapInspectionToCfMode(inspection.mode, inspection.recommendedTarget) : 'pages');
    const rootDir = (input.rootDir ?? '.').trim().replace(/^\.\//, '') || '.';
    const installCommand = (input.installCommand ?? inspection?.installCommand ?? '').trim();
    const buildCommand = (input.buildCommand ?? inspection?.buildCommand ?? '').trim();
    const rawStart = (input.startCommand ?? inspection?.startCommand ?? '').trim();
    const startCommand = rawStart === '—' ? '' : rawStart;
    const outputDir = (input.outputDir ?? inspection?.outputDir ?? 'dist').trim() || 'dist';
    const port =
      input.port !== undefined
        ? input.port
        : cfMode === 'background_worker'
          ? 0
          : inspection?.port ?? undefined;
    const basePath = input.basePath ?? inspection?.basePath ?? '';

    const payload = stripUndefined({
      gitProvider: 'github',
      workspaceId: input.workspaceId,
      projectName: input.name?.trim() || repoName,
      repoOwner,
      repoName,
      branch,
      framework,
      cfMode,
      regionPolicy: input.regionPolicy,
      containerLevel: input.containerLevel,
      rootDir,
      installCommand,
      buildCommand,
      startCommand,
      releaseCommand: input.releaseCommand?.trim(),
      outputDir,
      port: port === null ? undefined : port,
      basePath,
      envVars: input.envVars ?? {},
    });

    return this.request('/api/projects/deploy', {
      method: 'POST',
      body: payload,
      timeoutMs: 45000,
    });
  }

  async deleteProject(projectId) {
    assertSafePathId(projectId, 'projectId');
    const data = await this.graphql(
      `mutation DeleteProject($id: UUID!) {
        deleteProject(id: $id) { deleted }
      }`,
      { id: projectId },
      'DeleteProject'
    );
    return data?.deleteProject;
  }

  async cancelDeployment(deploymentId) {
    assertSafePathId(deploymentId, 'deploymentId');
    const data = await this.graphql(
      `mutation StopDeployment($id: UUID!) {
        stopDeployment(id: $id) { id status }
      }`,
      { id: deploymentId },
      'StopDeployment'
    );
    return data?.stopDeployment;
  }

  async getUsage(workspaceId) {
    assertSafePathId(workspaceId, 'workspaceId');
    const qs = new URLSearchParams({ workspaceId }).toString();

    const fetchOptionalBilling = async (path) => {
      try {
        return await this.request(path);
      } catch (err) {
        if (err?.status === 503) {
          return null;
        }
        throw err;
      }
    };

    const [subscription, credits, usageData] = await Promise.all([
      fetchOptionalBilling(`/api/payouts/subscription?${qs}`),
      fetchOptionalBilling(`/api/payouts/credits?${qs}`),
      this.graphql(
        `query WorkspaceUsage($workspaceId: UUID!) {
          usage(workspaceId: $workspaceId) {
            workspaceId plan billingCycle periodStart
            bandwidthBytes bandwidthLimitBytes
            buildMinutes buildMinutesLimit
            requestsCount requestsLimit
            storageBytes storageLimitBytes
            projectsCount projectsLimit
            domainsCount domainsLimit
            seatsUsed seatsLimit
            totalDeployments readyDeployments buildingDeployments failedDeployments
            containerRamGibHours containerRamLimitGibHours
            containerCpuVcpuHours containerCpuLimitVcpuHours
            containerEgressGb containerEgressLimitGb
          }
        }`,
        { workspaceId },
        'WorkspaceUsage'
      ),
    ]);

    return {
      workspaceId,
      // The numbers of the payment provider mean nothing outside of it.
      subscription: without(subscription, ['polarCustomerId', 'polarSubscriptionId', 'mockMode']),
      credits,
      usage: usageData?.usage ?? null,
    };
  }

  async getProjectAnalytics(projectId, window = '24h') {
    assertSafePathId(projectId, 'projectId');
    const safeWindow = ['24h', '7d', '30d'].includes(window) ? window : '24h';
    const [analyticsData, uptimeData] = await Promise.all([
      this.graphql(
        `query ProjectAnalytics($projectId: UUID!, $range: String) {
          projectAnalytics(projectId: $projectId, range: $range) {
            projectId workspaceId range requestsCount totalRequests bandwidthBytes
            totalDeployments readyDeployments failedDeployments avgBuildDurationMs
            errorRatePercent avgLatencyMs p95LatencyMs
            series { timestamp requests bandwidthBytes errors avgLatencyMs }
          }
        }`,
        { projectId, range: safeWindow },
        'ProjectAnalytics'
      ),
      this.graphql(
        `query ProjectUptime($projectId: UUID!) {
          projectUptime(projectId: $projectId) {
            projectId workspaceId status uptimePercent avgLatencyMs checks
            healthcheckPath primaryHost lastCheckedAt
            days { date status uptimePercent avgLatencyMs checks }
          }
        }`,
        { projectId },
        'ProjectUptime'
      ),
    ]);

    return {
      projectId,
      window: safeWindow,
      analytics: analyticsData?.projectAnalytics ?? null,
      uptime: uptimeData?.projectUptime ?? null,
    };
  }

  listEnvGroups(workspaceId) {
    assertSafePathId(workspaceId, 'workspaceId');
    const qs = new URLSearchParams({ workspaceId });
    return this.request(`/api/env-groups?${qs.toString()}`);
  }

  createEnvGroup({ workspaceId, name, description = '', projectIds, variables }) {
    assertSafePathId(workspaceId, 'workspaceId');
    if (Array.isArray(projectIds)) {
      for (let i = 0; i < projectIds.length; i += 1) {
        assertSafePathId(projectIds[i], `projectIds[${i}]`);
      }
    }
    return this.request('/api/env-groups', {
      method: 'POST',
      body: stripUndefined({
        workspaceId,
        name,
        description,
        projectIds,
        variables,
      }),
    });
  }

  setEnvGroupVar(groupId, { key, value, environments = ['production', 'preview', 'development'] }) {
    assertSafePathId(groupId, 'groupId');
    return this.request(`/api/env-groups/${encodeURIComponent(groupId)}/vars`, {
      method: 'POST',
      body: { key, value, environments },
    });
  }

  deleteEnvGroupVar(groupId, key) {
    assertSafePathId(groupId, 'groupId');
    if (typeof key !== 'string' || !/^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(key)) {
      throw new ToolValidationError('key must be a valid environment variable identifier.');
    }
    return this.request(
      `/api/env-groups/${encodeURIComponent(groupId)}/vars/${encodeURIComponent(key)}`,
      { method: 'DELETE' }
    );
  }

  linkEnvGroup({ groupId, projectId, projectIds, action = 'link', mode = 'add' }) {
    assertSafePathId(groupId, 'groupId');
    const merged = [];
    if (projectId !== undefined) {
      assertSafePathId(projectId, 'projectId');
      merged.push(projectId);
    }
    if (Array.isArray(projectIds)) {
      for (let i = 0; i < projectIds.length; i += 1) {
        assertSafePathId(projectIds[i], `projectIds[${i}]`);
        if (!merged.includes(projectIds[i])) {
          merged.push(projectIds[i]);
        }
      }
    }

    if (action === 'unlink') {
      if (merged.length !== 1) {
        throw new ToolValidationError('Exactly one projectId is required when action is "unlink".');
      }
      return this.request(
        `/api/env-groups/${encodeURIComponent(groupId)}/projects/${encodeURIComponent(merged[0])}`,
        { method: 'DELETE' }
      );
    }

    return this.request(`/api/env-groups/${encodeURIComponent(groupId)}/projects`, {
      method: 'POST',
      body: {
        projectIds: merged,
        mode: mode === 'set' ? 'set' : 'add',
      },
    });
  }

  listTemplates({ refresh = false } = {}) {
    const suffix = refresh ? '?refresh=1' : '';
    return this.request(`/api/templates${suffix}`);
  }

  listGates({ workspaceId } = {}) {
    if (workspaceId !== undefined && workspaceId !== '') {
      assertSafePathId(workspaceId, 'workspaceId');
      const qs = new URLSearchParams({ workspaceId });
      return this.request(`/api/gates?${qs.toString()}`);
    }
    return this.request('/api/gates');
  }

  async getGateUsage({ workspaceId } = {}) {
    const data = await this.listGates({ workspaceId });
    const gates = Array.isArray(data?.gates) ? data.gates : [];
    return {
      usage: data?.usage ?? null,
      activeGates: gates.filter((g) => g?.status === 'active'),
    };
  }

  closeGate(gateId) {
    assertSafePathId(gateId, 'gateId');
    return this.request(`/api/gates/${encodeURIComponent(gateId)}`, {
      method: 'DELETE',
    });
  }
}
