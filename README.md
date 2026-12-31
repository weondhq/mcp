<a href="https://weond.com"><img align="right" src="https://weond.com/brand/badge/runs-on-weond-dark.svg" alt="Runs on Weond"></a>

# Weond MCP server

`@weond/mcp-server` lets AI agents run your [Weond](https://weond.com) account. They can deploy projects, read logs, release in steps, change settings in running apps, and manage domains, members and billing. It works with Claude Code, Claude Desktop, Codex, Cursor, VS Code, Copilot, Gemini CLI, Windsurf, Antigravity and every other client that starts MCP servers over stdio.

## In Claude

Claude needs no installation. Add `https://mcp.weond.com` as a custom connector under [Connectors](https://claude.ai/customize/connectors), or in Claude Code:

```bash
claude mcp add --transport http weond https://mcp.weond.com
claude mcp login weond
```

You sign in on weond.com and choose what Claude may do. More about it: [developers.weond.com/mcp](https://developers.weond.com/mcp).

## Set up on your computer

This package runs on your computer and works with every client.

You need Node.js 20.10 or newer. In Claude Code or Codex, run:

```bash
claude mcp add weond -- npx -y @weond/mcp-server@latest
codex mcp add weond -- npx -y @weond/mcp-server@latest
```

Other clients take this configuration. VS Code calls the outer key `servers`.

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

Then sign in once with the [Weond CLI](https://github.com/weondhq/cli):

```bash
curl -fsSL https://weond.com/cli | sh
export PATH="$HOME/.wec/bin:$PATH"
wec connect
```

The server reads that session whenever it needs it. No key goes into the editor config, and no restart is needed. Without a CLI session, set `WEOND_API_TOKEN` to an access token.

## Try it

- "Deploy my-web and tell me when it is live. If the build fails, fix the cause."
- "Show the runtime logs for my-api and find the 500 errors."
- "Turn the maintenance flag on in the flags store."
- "Invite ada@example.com as a developer."

## Tools

| Tool | What it does |
| --- | --- |
| `weond_whoami` | Show the signed-in account |
| `weond_list_workspaces` | List workspaces |
| `weond_get_usage` | Show plan, credit and use of this month |
| `weond_list_projects` | List projects with recent deployments, variable names and domains |
| `weond_create_project` | Create a project from a repository and deploy it |
| `weond_update_project_settings` | Change build and runtime settings |
| `weond_delete_project` | Delete a project |
| `weond_list_templates` | List starter templates |
| `weond_queue_deployment` | Deploy a branch |
| `weond_redeploy` | Build a deployment again |
| `weond_cancel_deployment` | Stop a build |
| `weond_rollback_deployment` | Go back to an earlier deployment |
| `weond_get_deployment_logs` | Read the build log |
| `weond_get_runtime_logs` | Read the logs of a running app |
| `weond_get_project_analytics` | Show traffic, latency, errors and uptime |
| `weond_list_config_stores` | List Live Config stores |
| `weond_get_config_store` | Show a store with its items and versions |
| `weond_create_config_store` | Create a store |
| `weond_change_config_items` | Create, change or delete items |
| `weond_set_env_var` | Set an environment variable |
| `weond_delete_env_var` | Delete an environment variable |
| `weond_list_env_groups` | List shared variable groups |
| `weond_create_env_group` | Create a group |
| `weond_set_env_group_var` | Set a variable in a group |
| `weond_delete_env_group_var` | Delete a variable from a group |
| `weond_link_env_group` | Link projects to a group |
| `weond_list_domains` | List domains with their DNS records |
| `weond_add_domain` | Add a domain |
| `weond_verify_domain` | Check the DNS records of a domain now |
| `weond_update_domain` | Change a domain or its redirect |
| `weond_delete_domain` | Delete a domain |
| `weond_list_crons` | List cron jobs |
| `weond_create_cron` | Create a cron job |
| `weond_update_cron` | Change a cron job |
| `weond_toggle_cron` | Turn a cron job on or off |
| `weond_run_cron` | Run a cron job now |
| `weond_delete_cron` | Delete a cron job |
| `weond_list_plugins` | List connected services |
| `weond_list_plugin_resources` | List databases or stores of a service |
| `weond_bind_plugin` | Give projects access to one |
| `weond_sync_plugin` | Write its variables again |
| `weond_unbind_plugin` | Remove the access |
| `weond_list_gates` | List temporary addresses of local servers |
| `weond_get_gate_usage` | Show how many are left this month |
| `weond_close_gate` | Close one |
| `weond_find_operations` | Search everything else Weond can do |
| `weond_run_read_operation` | Run an operation that only reads |
| `weond_run_change_operation` | Run an operation that creates or changes something |
| `weond_run_delete_operation` | Run an operation that deletes, stops or replaces something |

### Operations

The last four tools cover the rest of the platform: scheduled releases, canary, deploy hooks, alerts, webhooks, log drains, members, tokens, billing, the firewall, previews, live redirects and maintenance mode, ready-made images, certificates, single sign-on and more. Each operation has the name of its CLI command, for example `releases schedule`.

```json
{
  "name": "weond_run_change_operation",
  "arguments": {
    "operation": "releases schedule",
    "arguments": { "project": "my-app", "at": "2027-01-18T09:00:00Z" }
  }
}
```

Projects, workspaces and stores can be given by name or id. The full list is in the [command reference](https://developers.weond.com/cli-reference).

## Options

| Variable | Meaning |
| --- | --- |
| `WEOND_API_TOKEN` or `WEOND_TOKEN` | Access token, used in place of the CLI session |
| `WEOND_MCP_TOOLS` | `all` gives every operation a tool of its own, for clients that handle long tool lists well |
| `WEOND_API_URL` | Other API address |

## Safety

- Every tool says whether it reads, changes or deletes, so your client can ask you at the right moment.
- Keys and tokens in logs and answers are removed before the model sees them. A new token or signing secret is shown once, when you ask for it.
- Agents have the rights of your account. To give them less, use an access token with few scopes.
- Two-factor authentication, sign-in providers and deleting your account are not available.

## Development

The server has no dependencies.

```bash
npm test
npm start
```

`src/operations.json` describes the operations and is shared with the CLI. `src/operations.mjs` runs them, and `src/server.mjs` holds the named tools and the protocol.

Documentation: [developers.weond.com/mcp](https://developers.weond.com/mcp)

## License

MIT
