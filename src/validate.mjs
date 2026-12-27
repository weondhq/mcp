export class ToolValidationError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ToolValidationError';
  }
}

const PROTOTYPE_KEYS = ['__proto__', 'constructor', 'prototype'];
const SAFE_PATH_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const SAFE_DOMAIN_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const RFC3339_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/i;
const GITHUB_OWNER_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const GITHUB_REPO_RE = /^[A-Za-z0-9._-]{1,100}$/;
const ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;

export function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function assertSafePathId(value, fieldName = 'id') {
  if (typeof value !== 'string' || value.length === 0 || value.length > 128) {
    throw new ToolValidationError(`${fieldName} must be a non-empty string up to 128 characters.`);
  }
  if (value === '.' || value === '..' || value.includes('..') || !SAFE_PATH_ID_RE.test(value)) {
    throw new ToolValidationError(`${fieldName} contains disallowed characters or path traversal segments.`);
  }
  return value;
}

export function assertSafeDomainId(value, fieldName = 'domainId') {
  if (typeof value !== 'string' || value.length === 0 || value.length > 128) {
    throw new ToolValidationError(`${fieldName} must be a non-empty string up to 128 characters.`);
  }
  if (value === '.' || value === '..' || value.includes('..') || !SAFE_DOMAIN_ID_RE.test(value)) {
    throw new ToolValidationError(`${fieldName} contains disallowed characters or path traversal segments.`);
  }
  return value;
}

function assertNonBlankString(value, fieldName, { allowWhitespace = true } = {}) {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new ToolValidationError(`${fieldName} must be a non-empty, non-blank string.`);
  }
  if (/[\x00\r\n]/.test(value)) {
    throw new ToolValidationError(`${fieldName} must not contain control characters or newlines.`);
  }
  if (!allowWhitespace && /\s/.test(value)) {
    throw new ToolValidationError(`${fieldName} must not contain whitespace.`);
  }
}

function matchesSchemaType(typeName, value) {
  switch (typeName) {
    case 'null':
      return value === null;
    case 'boolean':
      return typeof value === 'boolean';
    case 'integer':
      return typeof value === 'number' && Number.isInteger(value);
    case 'number':
      return typeof value === 'number' && Number.isFinite(value);
    case 'string':
      return typeof value === 'string';
    case 'array':
      return Array.isArray(value);
    case 'object':
      return isPlainObject(value);
    default:
      return false;
  }
}

function checkPrototypeKeys(value, path) {
  if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
    for (const key of PROTOTYPE_KEYS) {
      if (Object.hasOwn(value, key)) {
        throw new ToolValidationError(`Disallowed property "${key}" at ${path}.`);
      }
    }
  }
}

export function validateSchema(schema, value, path = 'arguments') {
  if (!schema || typeof schema !== 'object') {
    return;
  }

  checkPrototypeKeys(value, path);

  if (schema.type !== undefined) {
    const allowedTypes = Array.isArray(schema.type) ? schema.type : [schema.type];
    const matched = allowedTypes.some((t) => matchesSchemaType(t, value));
    if (!matched) {
      throw new ToolValidationError(`${path} must be of type ${allowedTypes.join(' | ')}.`);
    }
  }

  if (Array.isArray(schema.enum) && !schema.enum.includes(value)) {
    throw new ToolValidationError(`${path} must be one of: ${schema.enum.map(String).join(', ')}.`);
  }

  if (typeof value === 'string') {
    if (value.includes('\0')) {
      throw new ToolValidationError(`${path} must not contain null bytes.`);
    }
    if (typeof schema.minLength === 'number' && value.length < schema.minLength) {
      throw new ToolValidationError(`${path} must have length >= ${schema.minLength}.`);
    }
    if (typeof schema.maxLength === 'number' && value.length > schema.maxLength) {
      throw new ToolValidationError(`${path} must have length <= ${schema.maxLength}.`);
    }
    if (schema.pattern !== undefined) {
      const re = schema.pattern instanceof RegExp ? schema.pattern : new RegExp(schema.pattern);
      if (!re.test(value)) {
        throw new ToolValidationError(`${path} does not match the required format.`);
      }
    }
  }

  if (typeof value === 'number') {
    if (typeof schema.minimum === 'number' && value < schema.minimum) {
      throw new ToolValidationError(`${path} must be >= ${schema.minimum}.`);
    }
    if (typeof schema.maximum === 'number' && value > schema.maximum) {
      throw new ToolValidationError(`${path} must be <= ${schema.maximum}.`);
    }
  }

  if (Array.isArray(value)) {
    if (typeof schema.minItems === 'number' && value.length < schema.minItems) {
      throw new ToolValidationError(`${path} must contain at least ${schema.minItems} item(s).`);
    }
    if (typeof schema.maxItems === 'number' && value.length > schema.maxItems) {
      throw new ToolValidationError(`${path} must contain at most ${schema.maxItems} item(s).`);
    }
    if (isPlainObject(schema.items)) {
      for (let i = 0; i < value.length; i += 1) {
        validateSchema(schema.items, value[i], `${path}[${i}]`);
      }
    }
  }

  if (isPlainObject(value)) {
    if (Array.isArray(schema.required)) {
      for (const reqKey of schema.required) {
        if (!Object.hasOwn(value, reqKey) || value[reqKey] === undefined) {
          throw new ToolValidationError(`Missing required argument "${path}.${reqKey}".`);
        }
      }
    }

    for (const key of Object.keys(value)) {
      if (schema.properties && Object.hasOwn(schema.properties, key)) {
        if (value[key] !== undefined) {
          validateSchema(schema.properties[key], value[key], `${path}.${key}`);
        }
      } else if (schema.additionalProperties === false) {
        throw new ToolValidationError(`Unexpected argument "${path}.${key}".`);
      } else if (isPlainObject(schema.additionalProperties)) {
        if (value[key] !== undefined) {
          validateSchema(schema.additionalProperties, value[key], `${path}.${key}`);
        }
      }
    }
  }
}

function validateUrlPathField(value, fieldName) {
  if (
    !value.startsWith('/') ||
    value.includes('//') ||
    value.includes('..') ||
    value.includes('\\') ||
    value.includes('?') ||
    value.includes('#') ||
    /[\s\x00-\x1f\x7f]/.test(value)
  ) {
    throw new ToolValidationError(
      `${fieldName} must start with "/" and contain no "//", "..", "\\", "?", "#", whitespace, or control characters.`
    );
  }
}

function validateRelativeRepoPath(value, fieldName) {
  if (/[\x00-\x1f\x7f]/.test(value)) {
    throw new ToolValidationError(`${fieldName} must not contain control characters.`);
  }
  const normalized = value.trim();
  if (normalized.startsWith('/') || normalized.includes('\\') || normalized.split('/').includes('..')) {
    throw new ToolValidationError(`${fieldName} must be a relative path inside the repository.`);
  }
  return normalized;
}

function validateCronPath(value, fieldName) {
  if (!value.startsWith('/') || value.startsWith('//') || /[\s#\x00-\x1f]/.test(value)) {
    throw new ToolValidationError(
      `${fieldName} must start with "/" (not "//") and contain no "#", whitespace, or control characters.`
    );
  }
}

function validateCronSchedule(value, fieldName) {
  assertNonBlankString(value, fieldName);
  const fields = value.trim().split(/\s+/);
  if (fields.length !== 5) {
    throw new ToolValidationError(`${fieldName} must be a 5-field cron expression.`);
  }
}

export function validateToolArguments(tool, rawArgs) {
  if (!tool || typeof tool !== 'object') {
    throw new ToolValidationError('Invalid tool definition.');
  }
  if (rawArgs !== undefined && !isPlainObject(rawArgs)) {
    throw new ToolValidationError('Tool arguments must be a JSON object.');
  }

  const args = rawArgs === undefined ? {} : rawArgs;
  validateSchema(tool.inputSchema, args, 'arguments');

  if (args.workspaceId !== undefined) assertSafePathId(args.workspaceId, 'arguments.workspaceId');
  if (args.projectId !== undefined) assertSafePathId(args.projectId, 'arguments.projectId');
  if (args.deploymentId !== undefined) assertSafePathId(args.deploymentId, 'arguments.deploymentId');
  if (args.cronId !== undefined) assertSafePathId(args.cronId, 'arguments.cronId');
  if (args.groupId !== undefined) assertSafePathId(args.groupId, 'arguments.groupId');
  if (args.bindingId !== undefined) assertSafePathId(args.bindingId, 'arguments.bindingId');
  if (args.domainId !== undefined) assertSafeDomainId(args.domainId, 'arguments.domainId');
  if (Array.isArray(args.projectIds)) {
    for (let i = 0; i < args.projectIds.length; i += 1) {
      assertSafePathId(args.projectIds[i], `arguments.projectIds[${i}]`);
    }
  }

  if (args.resourceId !== undefined) assertNonBlankString(args.resourceId, 'arguments.resourceId');
  if (args.key !== undefined) assertNonBlankString(args.key, 'arguments.key', { allowWhitespace: false });
  if (args.branch !== undefined) assertNonBlankString(args.branch, 'arguments.branch', { allowWhitespace: false });
  if (args.productionBranch !== undefined) {
    assertNonBlankString(args.productionBranch, 'arguments.productionBranch', { allowWhitespace: false });
  }

  switch (tool.name) {
    case 'weond_set_env_var':
    case 'weond_delete_env_var': {
      if (!ENV_KEY_RE.test(args.key)) {
        throw new ToolValidationError(`Invalid environment variable key "${args.key}" in arguments.key.`);
      }
      break;
    }

    case 'weond_manage_domains': {
      if (args.hostname !== undefined) {
        assertNonBlankString(args.hostname, 'arguments.hostname', { allowWhitespace: false });
        if (/[?#@:/\\]/.test(args.hostname) || args.hostname.includes('://')) {
          throw new ToolValidationError('arguments.hostname must be a bare domain name without scheme, path, port, userinfo, query, or fragment.');
        }
      }
      if (args.redirectTarget !== undefined && args.redirectTarget !== '') {
        assertNonBlankString(args.redirectTarget, 'arguments.redirectTarget', { allowWhitespace: false });
        if (/[\x00-\x1f\x7f]/.test(args.redirectTarget)) {
          throw new ToolValidationError('arguments.redirectTarget must not contain control characters.');
        }
        const trimmedTarget = args.redirectTarget.trim();
        if (trimmedTarget.includes('@')) {
          throw new ToolValidationError('arguments.redirectTarget must not contain userinfo.');
        }
        if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmedTarget)) {
          let parsedTarget;
          try {
            parsedTarget = new URL(trimmedTarget);
          } catch {
            throw new ToolValidationError('arguments.redirectTarget must be a valid hostname or http(s) URL.');
          }
          if (parsedTarget.protocol !== 'https:' && parsedTarget.protocol !== 'http:') {
            throw new ToolValidationError('arguments.redirectTarget must use http:// or https:// when a scheme is specified.');
          }
          if (parsedTarget.username || parsedTarget.password) {
            throw new ToolValidationError('arguments.redirectTarget must not contain userinfo.');
          }
        }
      }
      if (args.gitBranch !== undefined && args.gitBranch !== '') {
        assertNonBlankString(args.gitBranch, 'arguments.gitBranch', { allowWhitespace: false });
      }

      switch (args.action) {
        case 'list':
          if (!args.workspaceId) {
            throw new ToolValidationError('arguments.workspaceId is required when action is "list".');
          }
          break;
        case 'add':
          if (!args.hostname) {
            throw new ToolValidationError('arguments.hostname is required when action is "add".');
          }
          if (!args.workspaceId && !args.projectId) {
            throw new ToolValidationError('arguments.workspaceId or arguments.projectId is required when action is "add".');
          }
          break;
        case 'verify':
        case 'delete':
          if (!args.domainId) {
            throw new ToolValidationError(`arguments.domainId is required when action is "${args.action}".`);
          }
          break;
        case 'update':
          if (!args.domainId) {
            throw new ToolValidationError('arguments.domainId is required when action is "update".');
          }
          if (
            args.workspaceId === undefined &&
            args.projectId === undefined &&
            args.environment === undefined &&
            args.gitBranch === undefined &&
            args.redirectTarget === undefined &&
            args.redirectStatus === undefined
          ) {
            throw new ToolValidationError('At least one domain field to update must be provided when action is "update".');
          }
          break;
      }
      break;
    }

    case 'weond_manage_crons': {
      if (args.name !== undefined) assertNonBlankString(args.name, 'arguments.name');
      if (args.schedule !== undefined) validateCronSchedule(args.schedule, 'arguments.schedule');
      if (args.path !== undefined) validateCronPath(args.path, 'arguments.path');

      switch (args.action) {
        case 'list':
          if (!args.projectId) {
            throw new ToolValidationError('arguments.projectId is required when action is "list".');
          }
          break;
        case 'create':
          if (!args.projectId) {
            throw new ToolValidationError('arguments.projectId is required when action is "create".');
          }
          if (!args.name) {
            throw new ToolValidationError('arguments.name is required when action is "create".');
          }
          if (!args.schedule) {
            throw new ToolValidationError('arguments.schedule is required when action is "create".');
          }
          if (!args.path) {
            throw new ToolValidationError('arguments.path is required when action is "create".');
          }
          break;
        case 'update':
          if (!args.cronId) {
            throw new ToolValidationError('arguments.cronId is required when action is "update".');
          }
          if (
            args.name === undefined &&
            args.schedule === undefined &&
            args.timeZone === undefined &&
            args.path === undefined &&
            args.httpMethod === undefined &&
            args.maxRetries === undefined &&
            args.secret === undefined &&
            args.regenerateSecret === undefined
          ) {
            throw new ToolValidationError('At least one cron field to update must be provided when action is "update".');
          }
          break;
        case 'toggle':
          if (!args.cronId) {
            throw new ToolValidationError('arguments.cronId is required when action is "toggle".');
          }
          if (typeof args.enabled !== 'boolean') {
            throw new ToolValidationError('arguments.enabled is required when action is "toggle".');
          }
          break;
        case 'delete':
        case 'run':
          if (!args.cronId) {
            throw new ToolValidationError(`arguments.cronId is required when action is "${args.action}".`);
          }
          break;
      }
      break;
    }

    case 'weond_get_runtime_logs': {
      if (args.since !== undefined) {
        if (!RFC3339_RE.test(args.since) || Number.isNaN(Date.parse(args.since))) {
          throw new ToolValidationError('arguments.since must be a valid RFC3339/ISO-8601 timestamp.');
        }
      }
      break;
    }

    case 'weond_update_project_settings': {
      const hasSetting = Object.keys(args).some((k) => k !== 'projectId' && args[k] !== undefined);
      if (!hasSetting) {
        throw new ToolValidationError('At least one project setting must be provided alongside arguments.projectId.');
      }
      if (args.port === 0 && args.cfMode !== undefined && args.cfMode !== 'background_worker') {
        throw new ToolValidationError('arguments.port 0 is only allowed when cfMode is "background_worker".');
      }
      if (args.rootDir !== undefined && args.rootDir !== null) {
        args.rootDir = validateRelativeRepoPath(args.rootDir, 'arguments.rootDir');
      }
      if (args.outputDir !== undefined && args.outputDir !== null) {
        args.outputDir = validateRelativeRepoPath(args.outputDir, 'arguments.outputDir');
      }
      if (Array.isArray(args.ignoredPaths)) {
        args.ignoredPaths = args.ignoredPaths.map((p, i) =>
          validateRelativeRepoPath(p, `arguments.ignoredPaths[${i}]`)
        );
      }
      if (args.healthcheckPath !== undefined && args.healthcheckPath !== null) {
        validateUrlPathField(args.healthcheckPath, 'arguments.healthcheckPath');
      }
      if (args.basePath !== undefined && args.basePath !== null) {
        validateUrlPathField(args.basePath, 'arguments.basePath');
      }
      break;
    }

    case 'weond_create_project': {
      assertNonBlankString(args.repoFullName, 'arguments.repoFullName', { allowWhitespace: false });
      const parts = args.repoFullName.split('/');
      if (
        parts.length !== 2 ||
        !GITHUB_OWNER_RE.test(parts[0]) ||
        !GITHUB_REPO_RE.test(parts[1]) ||
        parts[1] === '.' ||
        parts[1] === '..'
      ) {
        throw new ToolValidationError('arguments.repoFullName must be a valid GitHub "owner/repo" identifier.');
      }
      if (args.name !== undefined) {
        assertNonBlankString(args.name, 'arguments.name');
      }
      if (args.rootDir !== undefined) {
        args.rootDir = validateRelativeRepoPath(args.rootDir, 'arguments.rootDir');
      }
      if (args.outputDir !== undefined) {
        args.outputDir = validateRelativeRepoPath(args.outputDir, 'arguments.outputDir');
      }
      if (args.basePath !== undefined && args.basePath !== '') {
        validateUrlPathField(args.basePath, 'arguments.basePath');
      }
      if (args.port === 0 && args.cfMode !== 'background_worker') {
        throw new ToolValidationError('arguments.port 0 is only allowed when cfMode is "background_worker".');
      }
      if (args.envVars !== undefined) {
        const keys = Object.keys(args.envVars);
        if (keys.length > 100) {
          throw new ToolValidationError('arguments.envVars cannot exceed 100 variables.');
        }
        for (const k of keys) {
          if (!ENV_KEY_RE.test(k)) {
            throw new ToolValidationError(`Invalid environment variable key "${k}" in arguments.envVars.`);
          }
        }
      }
      break;
    }

    case 'weond_link_env_group': {
      const action = args.action ?? 'link';
      const ids = [
        ...(args.projectId ? [args.projectId] : []),
        ...(Array.isArray(args.projectIds) ? args.projectIds : []),
      ];
      if (action === 'unlink') {
        if (ids.length !== 1) {
          throw new ToolValidationError(
            'Provide exactly one project via arguments.projectId (or single-element projectIds) when action is "unlink".'
          );
        }
      } else if (ids.length === 0 && args.mode !== 'set') {
        throw new ToolValidationError('Provide arguments.projectId or arguments.projectIds to link to the environment group.');
      }
      break;
    }

    case 'weond_create_env_group': {
      assertNonBlankString(args.name, 'arguments.name');
      if (args.description !== undefined && /[\x00\r\n]/.test(args.description)) {
        throw new ToolValidationError('arguments.description must not contain control characters or newlines.');
      }
      if (Array.isArray(args.variables)) {
        for (let i = 0; i < args.variables.length; i += 1) {
          const item = args.variables[i];
          if (!ENV_KEY_RE.test(item.key)) {
            throw new ToolValidationError(`Invalid environment variable key "${item.key}" at arguments.variables[${i}].key.`);
          }
        }
      }
      break;
    }

    case 'weond_set_env_group_var':
    case 'weond_delete_env_group_var': {
      if (!ENV_KEY_RE.test(args.key)) {
        throw new ToolValidationError(`Invalid environment variable key "${args.key}" in arguments.key.`);
      }
      break;
    }

    case 'weond_list_gates':
    case 'weond_get_gate_usage': {
      if (args.workspaceId !== undefined) {
        assertSafePathId(args.workspaceId, 'arguments.workspaceId');
      }
      break;
    }

    case 'weond_close_gate': {
      assertSafePathId(args.gateId, 'arguments.gateId');
      break;
    }
  }

  return args;
}
