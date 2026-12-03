# Using with AI Apps and Coding Tools

The proxy redacts what an application sends to a provider's API. An app can use it only if the app lets you change the address it sends model requests to. As of December 2026:

| App | Through the proxy |
|---|---|
| ChatGPT (web, desktop, and mobile, on every plan) | No. OpenAI documents no setting that sends its traffic to another endpoint. |
| Claude on the web and mobile | No. Anthropic documents no setting that sends its traffic to another endpoint. |
| Claude Desktop | Yes, in third-party mode with a gateway. See [Claude Desktop](#claude-desktop). |
| Claude Code | Yes. See [Claude Code](#claude-code). |
| Codex CLI | Yes, with an OpenAI API key. See [Codex](#codex). |

The ChatGPT app and Claude on the web talk to their vendor's own services, not to the public APIs the proxy supports, so a network-level redirect does not help either. To reduce what reaches those apps, an organization has to control what users paste into them, or give users a client that can use the proxy.

These settings belong to the vendors and can change. Check them against the vendor's current documentation, linked in each section.

## Before you start

- **Use a trusted certificate.** These clients verify the proxy's certificate. The self-signed certificate the image serves by default fails verification; serve one your machines trust (see [Certificates](installation.md#certificates)).
- **Create a proxy key for the client** with the `proxy` role, scoped to the provider it uses (see [Proxy keys](authentication.md#proxy-keys)). Every user of a managed configuration shares its key, so prefer one key per team or deployment and bind it to a policy.
- **Requests are billed to the API key**, not to a ChatGPT or Claude subscription.

## Claude Desktop

Claude Desktop sends model requests to a gateway when it runs in third-party mode, set with the `inferenceProvider` key. Chat, Cowork, and Code sessions all use the gateway. The settings are deployed through MDM (a macOS configuration profile for `com.anthropic.claudefordesktop`, the Windows registry under `HKLM\SOFTWARE\Policies\Claude`, or `/etc/claude-desktop/managed-settings.json` on Linux), or written in the app under **Developer → Configure Third-Party Inference** after **Help → Troubleshooting → Enable Developer Mode**.

| Key | Value |
|---|---|
| `inferenceProvider` | `gateway` |
| `inferenceGatewayBaseUrl` | The proxy's address without `/v1`, such as `https://philter-ai-proxy.example.internal:8080`. The app adds `/v1/messages`. |
| `inferenceGatewayApiKey` | An Anthropic API key |
| `inferenceGatewayAuthScheme` | `x-api-key`, so the key is sent in the `x-api-key` header, which the proxy forwards to Anthropic |
| `inferenceCustomHeaders` | `{"x-philter-proxy-key": "<proxy key>"}` |

Anthropic describes `inferenceCustomHeaders` as meant for routing headers, not credentials. Desktop sends only one credential of its own, the Anthropic API key, so the proxy key has to go there; scope it to Anthropic.

The app opens in third-party mode unless the user chooses to sign in to Claude.ai at the login screen; set `deploymentMode` to `3p` to remove that choice. Desktop trusts the operating system's certificate store, so install the proxy's CA there.

See Anthropic's [configuration](https://claude.com/docs/third-party/claude-desktop/configuration), [gateway](https://claude.com/docs/third-party/claude-desktop/gateway), and [MDM](https://claude.com/docs/third-party/claude-desktop/mdm) pages.

## Claude Code

Set these in the environment, or in the `env` block of `~/.claude/settings.json` (not in a project's committed `.claude/settings.json`, since they hold credentials):

```bash
export ANTHROPIC_BASE_URL=https://philter-ai-proxy.example.internal:8080
export ANTHROPIC_API_KEY=<Anthropic API key>
export ANTHROPIC_CUSTOM_HEADERS="x-philter-proxy-key: <proxy key>"
# If the proxy's CA is not in the operating system's trust store:
export NODE_EXTRA_CA_CERTS=/path/to/ca.pem
```

`ANTHROPIC_BASE_URL` has no `/v1`. `ANTHROPIC_API_KEY` is sent as `x-api-key` and forwarded to Anthropic. In a settings file, `ANTHROPIC_CUSTOM_HEADERS` takes one `Name: Value` pair per line, separated with `\n`.

The proxy redacts `/v1/messages` and `/v1/messages/count_tokens`, and streams responses as they arrive. The `HEAD /api/hello` probe Claude Code sends at startup falls under the proxy's Ollama paths (`/api/...`), so it is forwarded to Ollama or fails; Claude Code treats the probe as optional.

Claude Code inside Claude Desktop uses Desktop's third-party settings, not these variables.

See Anthropic's [LLM gateway](https://code.claude.com/docs/en/llm-gateway-connect) and [network configuration](https://code.claude.com/docs/en/network-config) pages.

## Codex

Add a provider to `~/.codex/config.toml`. Codex ignores provider settings in a project's `.codex/config.toml`.

```toml
model_provider = "philter"

[model_providers.philter]
name = "OpenAI through Philter AI Proxy"
base_url = "https://philter-ai-proxy.example.internal:8080/v1"
wire_api = "responses"
env_key = "OPENAI_API_KEY"
env_http_headers = { "x-philter-proxy-key" = "PHILTER_AI_PROXY_KEY" }
# The proxy serves HTTP, not the Responses API's WebSocket transport.
supports_websockets = false
```

Top-level keys such as `model_provider` go before the first table. `env_http_headers` maps a header to the name of an environment variable, so set `PHILTER_AI_PROXY_KEY` to the proxy key and `OPENAI_API_KEY` to an OpenAI API key. If the proxy's CA is not trusted, point `CODEX_CA_CERTIFICATE` at a PEM bundle.

Use an API key. Signing in with ChatGPT sends model requests to OpenAI's ChatGPT backend rather than the public API, which the proxy does not forward to.

See OpenAI's [configuration reference](https://learn.chatgpt.com/docs/config-file/config-reference) and [gateway](https://learn.chatgpt.com/codex/enterprise/connect-to-a-gateway) pages.

## What changes for coding tools

Coding tools send file contents, command output, and tool results as well as prompts, and the proxy redacts all of them. Consider how redaction affects their work:

- **Edits.** A tool that edits a file by quoting the text to replace fails when that text was redacted, since the model only saw the replacement. With [restoration](policies.md#restoring-values-in-responses) on and an encrypting strategy, the original values come back in the model's tool calls, so the edit can match.
- **Prompt caching.** `CRYPTO_REPLACE` encrypts each value with a new random nonce on every request, so earlier turns change from one request to the next and the provider cannot reuse its cache from the first such value onward. Expect higher cost and latency on long sessions. `REDACT` and other strategies whose replacements do not change between requests keep the cache usable.
- **False positives.** Source code holds values that look like identifiers, such as version strings, hashes, and test fixtures. Tune the policy for the code the tool will see.
- **Other endpoints.** A request to an endpoint the proxy does not redact is refused by default (see [Supported request types](api.md#supported-request-types)).
