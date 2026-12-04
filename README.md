# Local Web Search for Claude Code

Gives Claude Code public repository, package, documentation, and paper search through a local SearXNG container. Search needs no paid search API. Selected providers receive your queries, and Claude sends retrieved excerpts to your configured model. Use public information in search prompts.

The best-tested workflows are finding the official link to a known GitHub repository or arXiv paper. Give Claude the repository owner and name or the exact paper title.

**Broad search and recent-news discovery are experimental.** A provider can return a useful page with a weak title or snippet that the router filters out. If you know the publisher URL, give it to Claude directly. The verified-evidence command below can return a checked quotation or report that it could not verify the claim.

## First run

Install **Python 3.10+**, **Node.js 24 with npm**, **Podman**, **Claude Code**, and the standard `patch` utility. On macOS, start your Podman VM with `podman machine start`. For a new Podman installation, run `podman machine init` once first.

### 1. Set up the search app

From this folder, run setup once.

```sh
./web-search setup
```

Setup downloads the pinned image and packages if needed, builds the MCP server, and generates a local profile for this machine.

### 2. Choose how Claude Code connects

**Claude account.** If you're already signed in to Claude Code, go to step 3. Otherwise, run `claude`, complete the sign-in, then exit back to this terminal.

#### Using a model gateway

Use this path if your team gave you a gateway URL, model ID, and API key. The preview reads these settings from the terminal environment. If they're saved in `~/.claude/settings.json`, export them here before launching. Run the following in Bash or Zsh with the URL and model ID supplied by your provider.

```sh
export ANTHROPIC_BASE_URL='YOUR_GATEWAY_URL'
export ANTHROPIC_MODEL='YOUR_PROVIDER_MODEL_ID'
printf 'API key: '
IFS= read -rs ANTHROPIC_API_KEY
export ANTHROPIC_API_KEY
printf '\n'
```

The prompt reads your key without displaying it or saving it in shell history. If your provider supports reasoning effort, you can also set `CLAUDE_CODE_EFFORT_LEVEL` before launching. [Claude Code environment variables](https://code.claude.com/docs/en/env-vars)

### 3. Launch search

Run this from the checkout in the same terminal. If Claude Code asks whether to use the custom API key you just entered, confirm it.

```sh
./web-search
```

To check the connection, ask Claude “Use the instance information tool and tell me which search engines are configured.” This reads the local catalogue without querying a search provider. To try a live lookup, ask “Find the official GitHub repository for pallets/flask and give me the link.” Exit this dedicated session to return to your usual Claude Code workflow.

## Updating and rolling back

Keep `web-search`, `local-search/` and `evaluation/mcp_selection/` together. The last directory contains the pinned npm dependency, MCP build patches and Claude launcher support used at runtime. Each installation generates its own profile, build and local state.

When updating an existing checkout, close its dedicated Claude session, run `./web-search stop`, then run `./web-search setup --rebuild` and `./web-search`. Restarting the service applies the updated engine configuration. Setup reports the backup directory and keeps your pacing database. To roll back the source and service configuration as well, use a separate checkout of the previous revision. For a build-only rollback, close the dedicated session, move the current `local-search/build-budgeted` aside, then move the saved `build-budgeted` back into `local-search/`. If the backup includes `mcp.json` and `routing.json`, park the current copies and restore both saved files alongside the build. Run `./web-search status` to check the result.

## Using search

For one question from the terminal, run `./web-search start --prompt 'Your question'`. To have the app check quotations against the retrieved publisher text, use `./web-search start --verified-evidence --prompt 'Your question'`. Verified-evidence mode requires the HTTPS Messages gateway and API key exported in step 2, plus model support for structured output. A Claude account sign-in alone supports the ordinary launcher. A verified quotation establishes what the retrieved passage says. Check that the passage answers your question.

Ask, for example, “Find the official serde crate and link to its package page,” or “Search the web for the official PostgreSQL write-ahead log documentation.” For a known public URL, paste it directly. The agent tries a relevant specialist first and uses general web search if needed.

The reader fetches the public page at the supplied URL, including for GitHub Docs. It returns up to 4,000 characters by default, with a ceiling of 12,000. The separate download limit is 2,000,000 bytes. Asking for a heading or section still requires the page to fit within that download limit.

- **Repositories and packages:** GitHub public repositories, npm’s official registry, crates.io, and Docker Hub. Ask for a package by its exact name. Claude can verify the current npm `latest` tag directly from the registry.
- **Models and datasets:** Hugging Face search and a direct public account catalogue. Ask for the newest models from a named public account. Verify release dates in the model card or publisher announcement.
- **Developer help:** MDN and Stack Overflow.
- **Internet standards:** Search for a named standard or give its exact RFC number. Open the original RFC to verify the answer.
- **Research:** arXiv, Crossref by title or author, and PubMed. An exact DOI can be read directly from Crossref. Cite the original record and treat search snippets as leads.
- **General search:** The default tie-break is DuckDuckGo → Yahoo → FreeSerp. The adaptive router can adjust the order based on the query and observed usefulness. Each installation tracks its own 30-second intervals and saved provider pauses.

An installation behind a shared office or VPN address can still encounter upstream limits even when its own pacing permits a request. A configured engine can be paused or unavailable. See `./web-search status` for saved eligibility and verify important findings against the publisher.

For a single leading restriction such as `site:docs.python.org asyncio TaskGroup`, results must match that host or one of its subdomains. If the first source provides only outside results, the router can try the next eligible source within the same request limits.

FreeSerp uses the Global web index through SearXNG's JSON engine. Treat returned links as leads and check the original source for any important claim. [FreeSerp API documentation](https://freeserp.ai/docs.php#limits)

Use `./web-search status` for local status and `./web-search stop` to stop the service. Status checks the local service, MCP profile and saved pauses. To check live availability, use a real lookup. A single container listens on `127.0.0.1:8894` by default, with limits of one CPU and 256 MiB of memory. The router tries engines serially within a shared deadline. Keep the generated profile and SQLite state local.

If a prerequisite is missing, install it and rerun setup. If port 8894 is occupied, stop the unrelated service only if you own it, or edit the port in `local-search/service.json` before setup. If you move an installed folder, move its generated `local-search/mcp.json` aside and rerun setup to regenerate absolute paths.

## Offline tests

After setup, run the routing, reader and catalogue tests from the checkout. They use fixtures and do not call search providers or a model.

```sh
node --test local-search/test_*.mjs
```

## Third-party software

The build installs [mcp-searxng 2.11.0](https://www.npmjs.com/package/mcp-searxng/v/2.11.0) and applies the local patches included here. See [its MIT license](LICENSE-mcp-searxng). Setup pulls [SearXNG](https://github.com/searxng/searxng) under the [AGPL-3.0 license](LICENSE-AGPL-3.0). The image and npm packages are fetched during setup.
