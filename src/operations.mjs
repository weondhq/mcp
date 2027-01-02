// Everything the Weond API can do, described in operations.json. The command line uses the same file.
import CATALOG from './operations.json' with { type: 'json' };
import { ToolValidationError, validateSchema } from './validate.mjs';

export const OPERATIONS = CATALOG.operations;
export const GROUPS = CATALOG.groups;

// These only add something. Every other change replaces a value that existed before.
const ADDS = /^(?:create|test|schedule|report-check|connect|resend|use|link|check|read)/;

// These add something too, but they give others access or send data to them, so a client should ask as well.
const OPENS_ACCESS = /^(?:tokens|webhooks|drains|hooks|deploy-hooks) create$/;

const JSON_TYPES = {
  integer: { type: 'integer' },
  number: { type: 'number' },
  boolean: { type: 'boolean' },
  integers: { type: 'array', items: { type: 'integer' } },
  strings: { type: 'array', items: { type: 'string' } },
};

function schemaOfParam(param) {
  // A JSON value can have any type, so it gets no type.
  const schema = param.type === 'json' ? {} : { ...(JSON_TYPES[param.type] ?? { type: 'string' }) };
  if (param.enum) {
    if (schema.type === 'array') schema.items = { type: 'string', enum: param.enum };
    else schema.enum = param.enum;
  }
  if (param.default !== undefined) schema.default = param.default;
  schema.description = param.about
    .replace(' The CLI falls back to the linked folder.', '')
    .replace(' Defaults to your default workspace.', ' Leave it out when you have only one, or when you give a project.')
    .replace(/ Use (?:- to read it from standard input|@file to read a file)\./, '');
  return schema;
}

export function schemaOfOperation(op) {
  return {
    type: 'object',
    properties: Object.fromEntries(op.params.map((param) => [param.name, schemaOfParam(param)])),
    required: op.params
      .filter((param) => param.required && param.default === undefined && (param.type !== 'workspace' || param.explicit))
      .map((param) => param.name),
    additionalProperties: false,
  };
}

export function annotationsOfOperation(op) {
  const verb = op.id.split(' ')[1];
  return {
    readOnlyHint: op.kind === 'read',
    destructiveHint: op.kind === 'delete' || (op.kind === 'change' && (!ADDS.test(verb) || OPENS_ACCESS.test(op.id))),
  };
}

export const toolNameOfOperation = (op) => `weond_${op.id.replace(/[ -]/g, '_')}`;

function descriptionOf(op) {
  return op.personal ? `${op.about} Needs a session from 'wec connect'; access tokens cannot do this.` : op.about;
}

/** Every operation as a tool of its own, for clients without a limit on the number of tools. */
export const OPERATION_TOOLS = OPERATIONS.map((op) => ({
  name: toolNameOfOperation(op),
  title: op.id[0].toUpperCase() + op.id.slice(1),
  description: descriptionOf(op),
  inputSchema: schemaOfOperation(op),
  annotations: annotationsOfOperation(op),
}));

export function findOperations({ query = '', group = '' } = {}, operations = OPERATIONS) {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  const matches = operations.map((op) => {
    const [ownGroup] = op.id.split(' ');
    if (group && ownGroup !== group) return null;
    const text = `${op.id} ${op.about} ${GROUPS[ownGroup]}`.toLowerCase();
    const score = words.filter((word) => text.includes(word)).length;
    return words.length === 0 || score > 0 ? { op, score } : null;
  })
    .filter(Boolean)
    .sort((a, b) => b.score - a.score);
  if (words.length === 0 && !group) {
    const used = new Set(operations.map((op) => op.id.split(' ')[0]));
    return {
      groups: Object.fromEntries(Object.entries(GROUPS).filter(([name]) => used.has(name))),
      operations: operations.map((op) => op.id),
    };
  }
  return {
    operations: matches.slice(0, 20).map(({ op }) => ({
      operation: op.id,
      description: descriptionOf(op),
      kind: op.kind,
      arguments: schemaOfOperation(op),
    })),
    ...(matches.length > 20 ? { more: matches.slice(20).map(({ op }) => op.id) } : {}),
  };
}

export function operationById(id, kinds, operations = OPERATIONS) {
  const wanted = String(id).trim().replace(/^wec /, '');
  const op = operations.find((candidate) => candidate.id === wanted);
  if (!op) {
    throw new ToolValidationError(`Unknown operation "${id}". Use weond_find_operations to search for it.`);
  }
  if (kinds && !kinds.includes(op.kind)) {
    throw new ToolValidationError(`"${op.id}" is a ${op.kind} operation. Call weond_run_${op.kind}_operation.`);
  }
  return op;
}

/** Writes a value at "items.0.key", creating objects and lists on the way. */
function insert(target, key, value) {
  const parts = key.split('.');
  let at = target;
  parts.forEach((part, i) => {
    if (i === parts.length - 1) {
      at[part] = value;
      return;
    }
    at[part] ??= /^\d+$/.test(parts[i + 1]) ? [] : {};
    at = at[part];
  });
}

/** Follows "catalog.projects[project].deployments". The brackets pick the entry with the id of that argument. */
function select(answer, path, ids) {
  let at = answer;
  for (const part of (path ?? '').split('.').filter(Boolean)) {
    const [, key, param] = /^([^[]+)(?:\[(\w+)\])?$/.exec(part);
    at = at?.[key] ?? null;
    if (param) {
      at = Array.isArray(at) ? at.find((item) => item?.id === ids[param]) : undefined;
      if (at === undefined) throw new Error(`${param} not found`);
    }
  }
  return at;
}

const same = (a, b) => typeof a === 'string' && a.toLowerCase() === b.toLowerCase();
const looksLikeId = (text) => (text.match(/[0-9a-f]/gi) ?? []).length >= 24 && !text.includes(' ');

function fill(template, values) {
  return template.replace(/\{(\w+)\}/g, (_, key) => {
    const value = String(values[key]);
    if (value === '.' || value === '..' || value === '') {
      throw new ToolValidationError(`"${value}" is not a valid ${key}.`);
    }
    return encodeURIComponent(value);
  });
}

async function resolveProject(client, wanted) {
  const answer = await client.request('/api/projects');
  const projects = answer?.data?.projects ?? [];
  const found = projects.find((p) => p.id === wanted) ?? projects.find((p) => same(p.slug, wanted));
  if (!found) throw new ToolValidationError(`Project "${wanted}" not found.`);
  return found;
}

async function resolveWorkspace(client, wanted) {
  const workspaces = await client.listWorkspaces();
  if (wanted) {
    // An address can look like the ID of another workspace, so a real ID counts first.
    const found =
      workspaces.find((w) => w.id === wanted) ??
      workspaces.find((w) => same(w.publicId, wanted)) ??
      workspaces.find((w) => same(w.slug, wanted));
    if (!found) throw new ToolValidationError(`Workspace "${wanted}" not found.`);
    return found.id;
  }
  if (workspaces.length === 1) return workspaces[0].id;
  throw new ToolValidationError(`Say which workspace: ${workspaces.map((w) => w.slug || w.id).join(', ')}.`);
}

async function findByName(client, lookup, name, known) {
  const answer = await client.request(fill(lookup.path, known));
  const found = (answer?.[lookup.answer] ?? []).find((item) => same(item.id, name) || same(item.name, name));
  if (!found) throw new ToolValidationError(`"${name}" not found in this workspace.`);
  return found.id;
}

const ORDER = { project: 0, workspace: 1 };

export async function runOperation(client, op, args = {}) {
  validateSchema(schemaOfOperation(op), args);
  const ids = {};
  const inPath = {};
  const query = new URLSearchParams(op.fixedQuery ?? {});
  const body = structuredClone(op.fixed ?? {});
  let bearer;
  let workspaceOfProject;

  // A project decides the workspace unless one is given, and lookups by name need the workspace.
  const params = [...op.params].sort((a, b) => (ORDER[a.type] ?? 2) - (ORDER[b.type] ?? 2));
  for (const param of params) {
    let value = args[param.name] ?? param.default;
    if (param.type === 'project' && value !== undefined) {
      const project = await resolveProject(client, value);
      value = project.id;
      workspaceOfProject = project.workspaceId;
      if (op.workspaceOf === param.name) body.workspaceId = project.workspaceId;
    } else if (param.type === 'workspace') {
      value = !value && workspaceOfProject ? workspaceOfProject : await resolveWorkspace(client, value);
      ids.workspaceId = value;
    }
    if (value === undefined) continue;
    if (param.lookup && !looksLikeId(value)) value = await findByName(client, param.lookup, value, ids);
    ids[param.name] = value;
    const key = param.key ?? param.name;
    if (param.in === 'path') inPath[key] = value;
    else if (param.in === 'query') query.set(key, String(value));
    else if (param.in === 'body') insert(body, key, value);
    else if (param.in === 'bearer') bearer = value;
  }

  let answer;
  if (op.request.graphql) {
    const name = op.request.graphql;
    const word = op.kind === 'read' ? 'query' : 'mutation';
    answer = await client.graphql(`${word} ${name} { ${name[0].toLowerCase()}${name.slice(1)} }`, body, name);
  } else {
    const { method, path } = op.request;
    const search = query.size > 0 ? `?${query}` : '';
    answer = await client.request(`${fill(path, inPath)}${search}`, {
      method,
      body: method === 'GET' || method === 'DELETE' ? undefined : body,
      bearer,
    });
  }
  const result = select(answer, op.answer, ids) ?? (op.kind === 'read' ? null : { ok: true });
  if (op.showsSecret) {
    return { note: 'This answer has a secret that is shown only once. Give it to the user and do not repeat it later.', result };
  }
  return typeof client.scrubValue === 'function' ? client.scrubValue(result) : result;
}
