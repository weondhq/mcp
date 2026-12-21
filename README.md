# Official Weond MCP Server (`@weond/mcp-server`)

Model Context Protocol (MCP) server for managing Weond workspaces, projects, deployments, logs, analytics, encrypted environment variables, shared environment groups, custom domains, cron jobs, starter templates, project settings, and workspace plugins from AI coding clients (Antigravity, Cursor, Claude Code, Claude Desktop, Windsurf, VS Code, GitHub Copilot, and Gemini CLI).

## Prerequisites

1. Node.js 20+
2. *(Optional, required for account actions)* Sign in once with `weonc connect` in your terminal. You do not need to paste an API token into your editor configuration.

## Configuration (Cursor, Claude, Windsurf, Antigravity, VS Code, Gemini CLI)

```json
{
  "mcpServers": {
    "weond": {
      "command": "npx",
      "args": ["-y", "@weond/mcp-server@latest"]
    }
  }
}
```

When you invoke an account-scoped tool (projects, deployments, Gates, environment variables, or domains), `@weond/mcp-server` reads your active `weonc connect` session without requiring a manual token or editor restart. If you have not signed in yet, it prompts you to run `weonc connect`.

## Available Tools (32)

| Tool | Description |
| --- | --- |
| `weond_whoami` | Verify the authenticated Weond user using `WEOND_API_TOKEN`, `WEOND_TOKEN`, or the active `weonc connect` CLI session. |
| `weond_list_workspaces` | List accessible Weond workspaces. |
| `weond_list_projects` | List projects, recent deployments, env keys, and domains in a workspace. |
| `weond_create_project` | Create a new project from a GitHub repository (`owner/repo`), auto-inspecting build/runtime settings via `InspectRepo` when omitted, and trigger its first deployment. |
| `weond_delete_project` | Permanently delete a Weond project and clean up its routes and deployments. |
| `weond_get_deployment_logs` | Read build and deployment logs for a deployment. |
| `weond_get_runtime_logs` | Fetch live runtime logs for a deployment with optional `limit` and `since` timestamp. |
| `weond_queue_deployment` | Trigger a new deployment on a project/branch. |
| `weond_cancel_deployment` | Cancel an active queued or building deployment. |
| `weond_redeploy` | Redeploy an existing deployment. |
| `weond_rollback_deployment` | Roll back a project to a previous deployment. |
| `weond_get_usage` | Fetch workspace subscription plan, prepaid credit balance, quotas, and cycle resource metering. |
| `weond_get_project_analytics` | Fetch traffic analytics, latency percentiles, error rate, and 90-day uptime history for a project. |
| `weond_set_env_var` | Set an encrypted environment variable across selected environments. |
| `weond_delete_env_var` | Delete an environment variable key from selected environments. |
| `weond_list_env_groups` | List shared workspace environment variable groups, variable keys, and linked project IDs. |
| `weond_create_env_group` | Create a new shared workspace environment variable group with optional initial variables and linked projects. |
| `weond_set_env_group_var` | Create or update an encrypted environment variable in a shared environment group. |
| `weond_delete_env_group_var` | Delete an environment variable key from a shared environment group. |
| `weond_link_env_group` | Link or unlink one or more projects to a shared workspace environment variable group. |
| `weond_manage_domains` | List, add, verify, update, or delete custom domains and redirects (`307`/`308`). |
| `weond_manage_crons` | List, create, update, toggle, delete, or trigger scheduled 5-field UTC cron jobs. |
| `weond_update_project_settings` | Update project container level, port, healthcheck path, release command, region policy, execution mode, and build settings. |
| `weond_list_plugins` | List workspace plugins (Supabase, Upstash Redis, Resend, Sentry), active connections, and project bindings. |
| `weond_list_plugin_resources` | List available external resources for a connected workspace plugin provider. |
| `weond_bind_plugin` | Link a connected plugin resource (Supabase, Upstash Redis, Resend, Sentry) to one or more projects. |
| `weond_unbind_plugin` | Remove an existing plugin binding and its managed environment variables. |
| `weond_sync_plugin` | Re-sync credentials and managed environment variables for an existing plugin binding. |
| `weond_list_templates` | List official Weond starter templates with framework, build commands, and recommended plugins. |
| `weond_list_gates` | List active and recent temporary Weond Gate preview URLs along with monthly quota usage (max 20/month, 3-hour max lifetime). |
| `weond_get_gate_usage` | Inspect monthly Weond Gate quota (`used`/`limit`/`remaining`), active count, and total requests & transfer bytes. |
| `weond_close_gate` | Immediately close an active Weond Gate and tear down its public edge route. |

## Test

```bash
cd services/mcp && npm test
```
