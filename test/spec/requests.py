"""Sends typical requests through the proxy to Steady and checks the provider's spec accepted each one.

A request the spec does not allow is answered 400 by Steady, and the proxy returns a provider's errors unchanged,
so a 400 here means the proxy forwarded something the spec refuses. A 502 means the proxy could not read a
response Steady generated from the spec. Two requests that break the spec check that Steady is validating at all.
"""
import json
import os
import sys
import urllib.error
import urllib.request

PROXY = "http://127.0.0.1:" + os.environ["PROXY_PORT"]
BOOTSTRAP = "spec-check-bootstrap-key-0123456789abcdef0123"
PII = "My SSN is 123-45-6789 and my email is jane.doe@example.com."

PATTERNS = {"identifiers": {
    "ssn": {"ssnFilterStrategies": [{"strategy": "REDACT"}]},
    "emailAddress": {"emailAddressFilterStrategies": [{"strategy": "REDACT"}]}}}
ENCRYPT = {
    "crypto": {"key": "9EE7A356FDFE43F069500B0086758346E66D8583E0CE1CFCA04E50F67ECCE5D1",
               "iv": "B674D3B8F1C025AEFF8F6D5FA1AEAD3A"},
    "identifiers": {
        "ssn": {"ssnFilterStrategies": [{"strategy": "CRYPTO_REPLACE"}]},
        "emailAddress": {"emailAddressFilterStrategies": [{"strategy": "CRYPTO_REPLACE"}]}}}


def send(path, body, headers):
    request = urllib.request.Request(PROXY + path, data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json", **headers})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.status, response.headers, response.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode(errors="replace")


def admin(path, body):
    status, _, text = send("/admin/api" + path, body, {"Authorization": "Bearer " + BOOTSTRAP})
    if status not in (200, 201):
        sys.exit(f"Admin call {path} failed: {status} {text}")
    return json.loads(text) if text else None


admin("/policies?name=patterns", PATTERNS)
admin("/policies?name=encrypt", ENCRYPT)
KEY = admin("/keys", {"name": "spec-check", "roles": ["proxy"]})["key"]

OPENAI = {"x-philter-proxy-key": KEY, "Authorization": "Bearer sk-spec-check-not-a-real-key"}
ANTHROPIC = {"x-philter-proxy-key": KEY, "x-api-key": "spec-check-not-a-real-key", "anthropic-version": "2023-06-01"}
TOOLS = [{"type": "function", "function": {"name": "lookup", "description": "Look up a record",
                                           "parameters": {"type": "object", "properties": {"q": {"type": "string"}}}}}]

# (name, path, body, headers)
VALID = [
    ("OpenAI chat", "/v1/chat/completions",
     {"model": "gpt-4o", "messages": [{"role": "system", "content": "Be brief."}, {"role": "user", "content": PII}]}, OPENAI),
    ("OpenAI chat, stream requested", "/v1/chat/completions",
     {"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": PII}]}, OPENAI),
    ("OpenAI chat with parts, tools, and history", "/v1/chat/completions",
     {"model": "gpt-4o", "tools": TOOLS, "messages": [
         {"role": "user", "content": [{"type": "text", "text": PII}]},
         {"role": "assistant", "content": None, "tool_calls": [
             {"id": "call_1", "type": "function", "function": {"name": "lookup", "arguments": json.dumps({"q": PII})}}]},
         {"role": "tool", "tool_call_id": "call_1", "content": PII}]}, OPENAI),
    ("OpenAI Responses", "/v1/responses", {"model": "gpt-4o", "instructions": "Be brief.", "input": PII}, OPENAI),
    ("OpenAI Responses with items", "/v1/responses",
     {"model": "gpt-4o", "input": [{"role": "user", "content": [{"type": "input_text", "text": PII}]}]}, OPENAI),
    ("OpenAI completions", "/v1/completions", {"model": "gpt-3.5-turbo-instruct", "prompt": PII}, OPENAI),
    ("OpenAI embeddings", "/v1/embeddings", {"model": "text-embedding-3-small", "input": [PII, "other"]}, OPENAI),
    ("OpenAI moderations", "/v1/moderations", {"model": "omni-moderation-latest", "input": PII}, OPENAI),
    ("OpenAI chat, restored", "/v1/chat/completions",
     {"model": "gpt-4o", "messages": [{"role": "user", "content": PII}]}, {**OPENAI, "x-restore": "on"}),
    ("Anthropic messages", "/v1/messages",
     {"model": "claude-sonnet-4-5", "max_tokens": 50, "system": "Be brief.", "messages": [{"role": "user", "content": PII}]},
     ANTHROPIC),
    ("Anthropic messages, stream requested", "/v1/messages",
     {"model": "claude-sonnet-4-5", "max_tokens": 50, "stream": True, "messages": [{"role": "user", "content": PII}]},
     ANTHROPIC),
    ("Anthropic blocks, tools, and history", "/v1/messages",
     {"model": "claude-sonnet-4-5", "max_tokens": 50, "system": [{"type": "text", "text": PII}],
      "tools": [{"name": "lookup", "description": "Look up a record",
                 "input_schema": {"type": "object", "properties": {"q": {"type": "string"}}}}],
      "messages": [
          {"role": "user", "content": [{"type": "text", "text": PII}]},
          {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_1", "name": "lookup", "input": {"q": PII}}]},
          {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_1", "content": PII}]}]},
     ANTHROPIC),
    ("Anthropic count_tokens", "/v1/messages/count_tokens",
     {"model": "claude-sonnet-4-5", "messages": [{"role": "user", "content": PII}]}, ANTHROPIC),
    ("Anthropic messages, restored", "/v1/messages",
     {"model": "claude-sonnet-4-5", "max_tokens": 50, "messages": [{"role": "user", "content": PII}]},
     {**ANTHROPIC, "x-restore": "on"}),
]

# Requests the proxy forwards unchanged in shape but the spec refuses, so Steady must answer 400 with its own error.
INVALID = [
    ("Anthropic without max_tokens", "/v1/messages",
     {"model": "claude-sonnet-4-5", "messages": [{"role": "user", "content": "hi"}]}, ANTHROPIC),
    ("OpenAI with max_tokens as a string", "/v1/chat/completions",
     {"model": "gpt-4o", "max_tokens": "ten", "messages": [{"role": "user", "content": "hi"}]}, OPENAI),
]

failures = 0
for name, path, body, headers in VALID:
    status, response_headers, text = send(path, body, headers)
    matched = response_headers.get("x-steady-matched-path")
    if status == 200 and matched == path:
        print(f"ok    {name}")
    else:
        failures += 1
        print(f"FAIL  {name}: {status}, matched path {matched!r}\n      {text[:600]}")

for name, path, body, headers in INVALID:
    status, _, text = send(path, body, headers)
    if status == 400 and '"steady"' in text:
        print(f"ok    {name} is refused by the spec")
    else:
        failures += 1
        print(f"FAIL  {name}: expected Steady's 400, got {status}\n      {text[:600]}")

if failures:
    sys.exit(f"{failures} of {len(VALID) + len(INVALID)} checks failed")
print(f"All {len(VALID) + len(INVALID)} checks passed")
