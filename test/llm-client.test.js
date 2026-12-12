import test from 'node:test';
import assert from 'node:assert/strict';
import { LlmClient } from '../src/llm-client.js';

test('9router provider uses OpenAI-compatible chat endpoint and default model', async () => {
  const calls = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, options) => {
    calls.push({ url: String(url), body: JSON.parse(options.body), headers: options.headers });
    return { ok: true, async json() { return { choices: [{ message: { content: 'ok' } }] }; } };
  };
  try {
    const llm = new LlmClient({ llmProvider: '9router', llmApiKey: 'test-9router-key', telegramTimeoutMs: 5000 });
    const result = await llm.complete({ system: 'sys', user: 'user' });
    assert.equal(result.ok, true);
    assert.equal(result.provider, '9router');
    assert.equal(calls[0].url, 'https://api.9router.com/v1/chat/completions');
    assert.equal(calls[0].body.model, 'openai/gpt-4o-mini');
    assert.equal(calls[0].headers.authorization, 'Bearer test-9router-key');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('off provider does not call fetch', async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => { throw new Error('fetch should not be called'); };
  try {
    const result = await new LlmClient({ llmProvider: 'off' }).complete({ system: 'sys', user: 'user' });
    assert.equal(result.ok, false);
    assert.equal(result.provider, 'off');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('LLM provider errors are returned without throwing', async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => ({ ok: false, status: 401, statusText: 'Unauthorized', async json() { return {}; } });
  try {
    const result = await new LlmClient({ llmProvider: '9router', llmApiKey: 'bad', telegramTimeoutMs: 5000 }).complete({ system: 'sys', user: 'user' });
    assert.equal(result.ok, false);
    assert.match(result.error, /401/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('opencode-go uses the Zen Go endpoint with defaults and session headers', async () => {
  const calls = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, options) => {
    calls.push({ url: String(url), body: JSON.parse(options.body), headers: options.headers });
    return { ok: true, async json() { return { choices: [{ message: { content: 'zen ok' } }] }; } };
  };
  try {
    const llm = new LlmClient({
      llmProvider: 'opencode-go',
      llmApiKey: 'zen-key',
      llmSessionId: 'ses_test_session'
    });
    const result = await llm.complete({ system: 'sys', user: 'user' });
    assert.equal(result.ok, true);
    assert.equal(result.provider, 'opencode-go');
    assert.equal(result.endpoint, 'https://opencode.ai/zen/go/v1/chat/completions');
    assert.equal(calls[0].url, 'https://opencode.ai/zen/go/v1/chat/completions');
    assert.equal(calls[0].body.model, 'deepseek-v4.1-flash');
    assert.equal(calls[0].body.reasoning_effort, 'low');
    assert.equal(calls[0].body.max_tokens, 512);
    assert.equal(calls[0].headers['x-opencode-session'], 'ses_test_session');
    assert.equal(calls[0].headers['user-agent'], 'opencode/2.4.4');
    assert.equal(calls[0].headers.authorization, 'Bearer zen-key');
    assert.equal(llm.status().reasoningEffort, 'low');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('opencode-go generates a session id when none is configured', () => {
  const llm = new LlmClient({ llmProvider: 'opencode-go' });
  assert.match(llm.sessionId, /^ses_/);
});

test('array-form message content is joined into text', async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => ({
    ok: true,
    async json() {
      return {
        choices: [{
          message: {
            content: [
              { type: 'text', text: 'hello' },
              { type: 'text', text: ' world' }
            ]
          }
        }]
      };
    }
  });
  try {
    const result = await new LlmClient({ llmProvider: 'opencode-go' }).complete({ system: 'sys', user: 'user' });
    assert.equal(result.ok, true);
    assert.equal(result.text, 'hello world');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('opencode-go honors explicit model, reasoning effort, and max token overrides', async () => {
  const calls = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, options) => {
    calls.push({ url: String(url), body: JSON.parse(options.body), headers: options.headers });
    return { ok: true, async json() { return { choices: [{ message: { content: 'ok' } }] }; } };
  };
  try {
    const llm = new LlmClient({
      llmProvider: 'opencode-go',
      llmModel: 'custom-zen-model',
      llmReasoningEffort: 'medium',
      llmApiKey: 'test-zen-key',
      llmSessionId: 'ses_custom'
    });
    const result = await llm.complete({
      system: 'sys',
      user: 'user',
      reasoningEffort: 'HIGH',
      maxTokens: 128,
      temperature: 0.7
    });
    assert.equal(calls[0].body.model, 'custom-zen-model');
    assert.equal(calls[0].body.reasoning_effort, 'high');
    assert.equal(calls[0].body.max_tokens, 128);
    assert.equal(calls[0].body.temperature, 0.7);
    assert.equal(result.reasoningEffort, 'high');
    assert.equal(llm.status().reasoningEffort, 'medium');
    assert.equal(calls[0].headers['x-opencode-session'], 'ses_custom');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('completeHttp sends stream:false and parses trailing SSE data:[DONE] sentinel cleanly', async () => {
  const calls = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, options) => {
    calls.push({ url: String(url), body: JSON.parse(options.body), headers: options.headers });
    return {
      ok: true,
      async text() {
        return JSON.stringify({
          choices: [{ message: { content: '{"action":"manage_banned_words","parameters":{"operation":"add","phrases":["进群了解"],"scope":"chat"}}' } }]
        }) + 'data: [DONE]\n';
      }
    };
  };
  try {
    const llm = new LlmClient({
      llmProvider: 'openclaw-chat',
      llmBaseUrl: 'http://127.0.0.1:20128',
      llmModel: 'ocg/deepseek-v4.1-flash',
      llmReasoningEffort: 'low',
      llmApiKey: 'test-openclaw-key'
    });
    const result = await llm.complete({ system: 'sys', user: 'user', maxTokens: 500 });
    assert.equal(calls[0].body.stream, false);
    assert.equal(result.ok, true);
    assert.match(result.text, /manage_banned_words/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('public http base URL is rejected without calling fetch', async () => {
  const calls = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    calls.push(String(url));
    return { ok: true, async json() { return { choices: [{ message: { content: 'unexpected' } }] }; } };
  };
  try {
    const llm = new LlmClient({
      llmProvider: 'openai',
      llmBaseUrl: 'http://api.example.com',
      llmApiKey: 'test-openai-key'
    });
    const result = await llm.complete({ system: 'sys', user: 'user' });
    assert.equal(result.ok, false);
    assert.equal(calls.length, 0);
    assert.ok(result.error);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('LLM endpoint redirect responses are rejected', async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => ({ ok: false, status: 302, statusText: 'Found', body: null });
  try {
    const result = await new LlmClient({
      llmProvider: 'opencode-go',
      llmApiKey: 'test-zen-key'
    }).complete({ system: 'sys', user: 'user' });
    assert.equal(result.ok, false);
    assert.match(result.error, /redirects are not allowed/i);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('RFC1918 private LAN http endpoint is accepted', async () => {
  const calls = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, options) => {
    calls.push({ url: String(url), body: JSON.parse(options.body), redirect: options.redirect });
    return { ok: true, async json() { return { choices: [{ message: { content: 'lan ok' } }] }; } };
  };
  try {
    const llm = new LlmClient({
      llmProvider: 'local',
      llmBaseUrl: 'http://192.168.1.50:18789',
      llmModel: 'llama3.1',
      llmApiKey: 'test-local-key'
    });
    const result = await llm.complete({ system: 'sys', user: 'user' });
    assert.equal(result.ok, true);
    assert.equal(result.text, 'lan ok');
    assert.equal(calls[0].url, 'http://192.168.1.50:18789/v1/chat/completions');
    assert.equal(calls[0].redirect, 'manual');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('llm status authority is co-admin-planner-gated-no-direct-ban', () => {
  const llm = new LlmClient({ llmProvider: 'opencode-go' });
  assert.equal(llm.status().authority, 'co-admin-planner-gated-no-direct-ban');
});
