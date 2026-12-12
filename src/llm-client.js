import { randomUUID } from 'node:crypto';
import { discoverOpenClawLlm } from './openclaw-config.js';
import { validateServiceUrl } from './secure-transport.js';

const OPENCLAW_CHAT_PATHS = [
  '/api/chat/completions',
  '/v1/chat/completions',
  '/chat/completions',
  '/api/agent/chat'
];

const PROVIDER_BASE_URLS = {
  '9router': 'https://api.9router.com',
  ninerouter: 'https://api.9router.com',
  http: '',
  direct: '',
  openai: 'https://api.openai.com',
  openrouter: 'https://openrouter.ai/api',
  local: 'http://127.0.0.1:11434',
  'opencode-go': 'https://opencode.ai/zen/go/v1',
  opencode: 'https://opencode.ai/zen/go/v1'
};

const REASONING_EFFORTS = ['low', 'medium', 'high'];

function withTimeout(ms = 30000) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), ms);
  return { controller, done: () => clearTimeout(timeout) };
}

function parseChatJsonResponse(raw = '') {
  const cleaned = String(raw ?? '').trim().replace(/\s*data:\s*\[DONE\]\s*$/i, '').trim();
  try {
    return JSON.parse(cleaned);
  } catch (parseError) {
    const dataLines = cleaned
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.startsWith('data:'))
      .map((line) => line.slice(5).trim())
      .filter((item) => item && item !== '[DONE]');
    if (dataLines.length) {
      let mergedContent = '';
      let lastComplete = null;
      for (const line of dataLines) {
        try {
          const parsed = JSON.parse(line);
          if (parsed?.choices?.[0]?.message?.content !== undefined) lastComplete = parsed;
          const delta = parsed?.choices?.[0]?.delta?.content;
          if (typeof delta === 'string') mergedContent += delta;
        } catch {
          // ignore malformed SSE chunk
        }
      }
      if (lastComplete) return lastComplete;
      if (mergedContent) return { choices: [{ message: { content: mergedContent } }] };
    }
    throw parseError;
  }
}

async function postJson(url, body, token, timeoutMs, extraHeaders = {}) {
  const parsed = validateServiceUrl(url, 'TRACABOT_LLM_BASE_URL', { allowPrivateHttp: true });
  const { controller, done } = withTimeout(timeoutMs);
  try {
    const response = await fetch(parsed.href, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...(token ? { authorization: `Bearer ${token}` } : {}),
        ...extraHeaders
      },
      body: JSON.stringify(body),
      redirect: 'manual',
      signal: controller.signal
    });
    const status = Number(response?.status || 0);
    if (status >= 300 && status < 400) {
      await response.body?.cancel?.().catch(() => null);
      throw new Error('LLM endpoint redirects are not allowed');
    }
    if (!response.ok) {
      await response.body?.cancel?.().catch(() => null);
      throw new Error(`${response.status} ${response.statusText}`);
    }
    if (typeof response.text === 'function') {
      return parseChatJsonResponse(await response.text());
    }
    return await response.json();
  } finally {
    done();
  }
}

function contentToText(content) {
  if (Array.isArray(content)) {
    return content
      .map((part) => (typeof part === 'string' ? part : part?.text || ''))
      .filter(Boolean)
      .join('');
  }
  return typeof content === 'string' ? content : '';
}

function textFromChatResponse(response) {
  const primary = contentToText(response?.choices?.[0]?.message?.content);
  if (primary) return primary;
  return contentToText(response?.message?.content)
    || contentToText(response?.content)
    || response?.text
    || response?.reply
    || '';
}

function resolveChatEndpoint(rawBase) {
  if (/\/chat\/completions$/i.test(rawBase)) return rawBase;
  if (/\/v\d+$/i.test(rawBase)) return `${rawBase}/chat/completions`;
  return `${rawBase}/v1/chat/completions`;
}

export class LlmClient {
  constructor(config = {}) {
    this.config = config;
    this.sessionId = String(config.llmSessionId || '').trim() || `ses_${randomUUID()}`;
  }

  provider() {
    return String(this.config.llmProvider || 'auto').trim().toLowerCase();
  }

  httpBaseUrl() {
    const configured = String(this.config.llmBaseUrl || '').trim();
    if (configured) return configured;
    return PROVIDER_BASE_URLS[this.provider()] || '';
  }

  modelForProvider() {
    const provider = this.provider();
    if (this.config.llmModel) return this.config.llmModel;
    if (provider === 'opencode-go' || provider === 'opencode') return 'deepseek-v4.1-flash';
    if (provider === '9router' || provider === 'ninerouter') return 'openai/gpt-4o-mini';
    if (provider === 'openai') return 'gpt-4o-mini';
    if (provider === 'local') return 'llama3.1';
    return 'default';
  }

  reasoningEffort(override = '') {
    const effort = String(
      override
      || this.config.llmReasoningEffort
      || (['opencode-go', 'opencode'].includes(this.provider()) ? 'low' : '')
    ).trim().toLowerCase();
    return REASONING_EFFORTS.includes(effort) ? effort : '';
  }

  async complete({ system, user, maxTokens, reasoningEffort, temperature } = {}) {
    const provider = this.provider();
    if (provider === 'off') return { ok: false, provider: 'off', text: '', error: 'disabled' };
    if (this.httpBaseUrl()) return this.completeHttp({ system, user, maxTokens, reasoningEffort, temperature });
    if (['auto', 'openclaw', 'openclaw-auto'].includes(provider)) {
      return this.completeOpenClaw({ system, user, maxTokens, reasoningEffort, temperature });
    }
    return { ok: false, provider, text: '', error: 'not_configured' };
  }

  status() {
    const provider = this.provider();
    const baseUrl = this.httpBaseUrl();
    const discovered = ['auto', 'openclaw', 'openclaw-auto'].includes(provider) ? discoverOpenClawLlm(this.config) : null;
    return {
      provider,
      enabled: provider !== 'off' && Boolean(baseUrl || discovered),
      transport: baseUrl ? 'openai-compatible-http' : discovered ? 'openclaw-discovery' : 'none',
      model: this.config.llmModel || discovered?.model || (baseUrl ? this.modelForProvider() : ''),
      reasoningEffort: this.reasoningEffort(),
      apiKeyConfigured: Boolean(this.config.llmApiKey || discovered?.token),
      timeoutMs: Number(this.config.llmTimeoutMs) || 30000,
      maxTokens: Number(this.config.llmMaxTokens) || 220,
      authority: 'co-admin-planner-gated-no-direct-ban'
    };
  }

  async completeHttp({ system, user, maxTokens, reasoningEffort, temperature } = {}) {
    const provider = this.provider();
    const rawBase = this.httpBaseUrl().replace(/\/+$/, '');
    const endpoint = resolveChatEndpoint(rawBase);
    const model = this.modelForProvider();
    const effort = this.reasoningEffort(reasoningEffort);
    let rawHost = '';
    try {
      rawHost = new URL(rawBase).hostname.toLowerCase();
    } catch {
      rawHost = '';
    }
    const isOpenCodeGo = provider === 'opencode-go'
      || provider === 'opencode'
      || rawHost === 'opencode.ai'
      || rawHost.endsWith('.opencode.ai');
    const explicitMaxTokens = Number(maxTokens) > 0;
    let resolvedMaxTokens = Number(maxTokens) || Number(this.config.llmMaxTokens) || 220;
    if (isOpenCodeGo && !explicitMaxTokens && resolvedMaxTokens < 512) resolvedMaxTokens = 512;
    const requestedTemperature = Number(temperature);
    const resolvedTemperature = temperature === undefined || temperature === null || temperature === '' || !Number.isFinite(requestedTemperature)
      ? 0.2
      : requestedTemperature;
    const body = {
      model,
      messages: [{ role: 'system', content: system }, { role: 'user', content: user }],
      temperature: resolvedTemperature,
      max_tokens: resolvedMaxTokens,
      stream: false
    };
    if (effort) body.reasoning_effort = effort;
    const extraHeaders = isOpenCodeGo
      ? { 'user-agent': 'opencode/2.4.4', 'x-opencode-session': this.sessionId }
      : {};
    try {
      const response = await postJson(
        endpoint,
        body,
        this.config.llmApiKey,
        Number(this.config.llmTimeoutMs) || 30000,
        extraHeaders
      );
      return {
        ok: true,
        provider: provider === 'auto' ? 'http-chat' : provider,
        endpoint,
        model,
        reasoningEffort: effort || undefined,
        text: textFromChatResponse(response),
        raw: response
      };
    } catch (error) {
      return {
        ok: false,
        provider: provider === 'auto' ? 'http-chat' : provider,
        error: error instanceof Error ? error.message : String(error),
        text: ''
      };
    }
  }

  async completeOpenClaw({ system, user, maxTokens: maxTokensArg, reasoningEffort, temperature } = {}) {
    const discovered = discoverOpenClawLlm(this.config);
    if (!discovered) return { ok: false, provider: 'openclaw-auto', text: '', error: 'not_configured' };
    const base = discovered.baseUrl.replace(/\/$/, '');
    const maxTokens = Number(maxTokensArg) || Number(this.config.llmMaxTokens) || 220;
    const requestedTemperature = Number(temperature);
    const resolvedTemperature = temperature === undefined || temperature === null || temperature === '' || !Number.isFinite(requestedTemperature)
      ? 0.2
      : requestedTemperature;
    const effort = this.reasoningEffort(reasoningEffort);
    const timeoutMs = Number(this.config.llmTimeoutMs) || 30000;
    const deadline = Date.now() + timeoutMs;
    if (discovered.provider === 'openclaw-model-provider') {
      try {
        const model = String(discovered.model || 'default').replace(/^[^/]+\//, '');
        const payload = {
          model,
          messages: [{ role: 'system', content: system }, { role: 'user', content: user }],
          temperature: resolvedTemperature,
          max_tokens: maxTokens,
          stream: false
        };
        if (effort) payload.reasoning_effort = effort;
        const response = await postJson(`${base}/chat/completions`, payload, discovered.token, timeoutMs);
        return { ok: true, provider: discovered.provider, endpoint: '/chat/completions', text: textFromChatResponse(response), raw: response };
      } catch (error) {
        return { ok: false, provider: discovered.provider, error: error instanceof Error ? error.message : String(error), text: '' };
      }
    }
    const body = {
      model: discovered.model || 'default',
      messages: [{ role: 'system', content: system }, { role: 'user', content: user }],
      temperature: resolvedTemperature,
      max_tokens: maxTokens,
      stream: false
    };
    if (effort) body.reasoning_effort = effort;
    for (const path of OPENCLAW_CHAT_PATHS) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) break;
      try {
        const response = await postJson(`${base}${path}`, body, discovered.token, remaining);
        const text = textFromChatResponse(response);
        if (text) return { ok: true, provider: 'openclaw-auto', endpoint: path, text, raw: response };
      } catch {
        // OpenClaw gateway route names vary; try the next known chat shape.
      }
    }
    return { ok: false, provider: 'openclaw-auto', text: '' };
  }
}
