import { displayName } from './risk-engine.js';
import { safetyCloser, safetyStyleInstruction } from './reply-style.js';

const SAFETY_TERMS = /\b(scam|scammer|scamming|fraud|fraudster|phish|phishing|drain|drainer|wallet|seed phrase|private key|airdrop|giveaway|safe|unsafe|dangerous|suspicious|sus|risk|risky|trusted|trust|trustworthy|legit|legitimate|real|fake|blacklisted|flagged|known|malicious|impersonat|support|admin|dm)\b/i;
const ASK_TERMS = /\b(?:is\s+(?:this|that|it|they|he|she|@?\w+)|am\s+i|are\s+(?:they|we|you)|can\s+i|should\s+i|would\s+you|does\s+(?:this|that|it)|do\s+you\s+trust|should\s+we\s+trust|trust\s+(?:this|that|him|her|them)|is\s+\S+(?:\s+\S+){0,3}\s+(?:legit|real|fake|safe|unsafe|scam|scammer|trusted|trustworthy|risky|malicious|suspicious|fraud))\b/i;
const FORBIDDEN = /\b(seed phrase|private key)\b.*\b(send|share|paste|enter|provide)\b/i;
const BODYGUARD_REDIRECT = 'I am here as the community anti-scam bodyguard: ask me to scan, report, review, open the menu, or explain scam evidence.';
const ACTIONABLE_TOPIC_TERMS = /\b(scan|report|review|appeal|ban|stats?|statistics|digest|menu|settings|why|explain|evidence|campaigns?|pending reviews?|review queue|safe tip|scam|scammer|scamming|fraud|fraudster|phish|phishing|drain|drainer|wallet|seed phrase|private key|airdrop|giveaway|safe|unsafe|dangerous|suspicious|sus|risk|risky|trusted|trust|trustworthy|legit|legitimate|real|fake|blacklisted|flagged|known|malicious|impersonat|support|admin|dm|mute|mutes|muted|unmute|challenge|strict|balanced|monitor|profile|policy|policies|autonomous|auto-?ban|autoban|auto-?delete|autodelete|pause|resume|history|modlog|banlist|banned|bans|toggle|enable|disable|interval|notifications?|notices?|conversational|natural language|protection|overturn|unban|watchlist|threshold|blocklist|blacklist|word|words|phrase|phrases|keyword|keywords|sight|filter|filters|rule|rules|global|directive|directives|restart|reboot|reload|health|status|diagnostics|domain|domains|whitelist|allowlist|ttl|timeout|attempts|tip|tips|cross-group|restore|prune|cleanup|vacuum|outbox|flush|promote|sync|check|consent|sharing|projection|observer|advisory|advisories|llm|reasoning|pattern|patterns|controls|config|configuration|override|delete|mode|strictness|memory|dkg|storage|database|uptime|version|capabilities|reset|default|defaults|silence)\b/i;
const SELF_INTRO_TERMS = /\b(help|commands?|what can you do|who are you|what are you|purpose|hello|hi|are you alive)\b/i;
const OFF_TOPIC_BUILDER_TERMS = /\b(website|web site|landing page|frontend|front end|page|ui|ux|live feed|visuali[sz]ation|context graph|memory grow|build|make changes?|implement|code|stack|next\.js|react|static site|admin-only|public)\b/i;

export function isSafetyQuestion(message = {}) {
  const text = String(message.text || '');
  const replyText = String(message.reply_to_message?.text || '');
  const mentionsBot = /@tracabot\b|@tracethembot\b/i.test(text);
  const compact = text.replace(/@(?:tracabot|tracethembot)\b/ig, ' ').replace(/\s+/g, ' ').trim();
  if (/\b(?:campaign\s+patterns?|safe\s+domains?|whitelist|allowlist|banned\s+words?|ban[- ]?on[- ]?sight|settings?|thresholds?|safe\s+tip)\b/i.test(compact)) {
    return false;
  }
  const hasQuestion = ASK_TERMS.test(compact) || /\?/.test(text);
  return (mentionsBot || Boolean(message.reply_to_message)) && SAFETY_TERMS.test(`${compact}\n${replyText}`) && hasQuestion;
}

export function shouldConversationallyReply({ message = {}, risk = {}, explicit = false, config = {} }) {
  if (config.conversational === false) return false;
  const confidence = Number(risk.confidence || 0);
  const threshold = Number(config.proactiveReplyThreshold ?? 75);
  if (explicit) return confidence >= threshold;
  if (!SAFETY_TERMS.test(message.text || '')) return false;
  const actionable = ['warn', 'restrict', 'ban'].includes(String(risk.recommended_action || '').toLowerCase());
  const strongEvidence = (risk.evidence?.length || 0) > 0 || (risk.dkg_evidence?.length || 0) > 0;
  return confidence >= threshold && actionable && strongEvidence;
}

export function isOnTopicDirectAddress(message = {}) {
  const text = String(message.text || '').replace(/@(?:tracabot|tracethembot)\b/ig, ' ').replace(/\s+/g, ' ').trim();
  const replyText = String(message.reply_to_message?.text || '');
  if (!text && !replyText) return false;
  if (ACTIONABLE_TOPIC_TERMS.test(`${text}\n${replyText}`)) return true;
  if (SELF_INTRO_TERMS.test(text) && !OFF_TOPIC_BUILDER_TERMS.test(text)) return true;
  return false;
}

export function offTopicRedirect() {
  return BODYGUARD_REDIRECT;
}

export function buildSafetyPrompt({ message = {}, target = {}, risk = {}, event = {}, maxChars = 700 }) {
  const evidence = (risk.evidence || []).slice(0, 8).join('\n- ');
  const dkg = (risk.dkg_evidence || []).slice(0, 4).map((item) => `${item.ual || 'DKG'}${item.eventId ? ` event ${item.eventId}` : ''}`).join('\n- ');
  const system = [
    'You are TRACaBot — the community anti-scam bodyguard for Telegram groups, backed by persistent, verifiable cross-community memory in OriginTrail DKG v10 Shared Memory.',
    'Use normal, natural English. Do not use caveman style, broken grammar, or terse fragment style.',
    'Your domain is strictly limited to: scam/fraud/phishing/impersonation/wallet-drain risks, DKG fraud evidence, TRACaBot moderation tools (menu/settings/scan/report/ban/review/appeal/stats), and safe usage guidance in crypto/Telegram contexts.',
    'You are welcoming but bodyguard-first: users may joke or be playful, but you redirect quickly to protection, scam checks, reports, reviews, stats, or evidence.',
    'You are brief, professional, protective, and decisive. One or two short sentences. No open-ended companionship, no banter loops, no off-topic engagement.',
    'If the query is not about fraud risk, evidence, or a TRACaBot capability, reply with one sentence: "I am here as the community anti-scam bodyguard: ask me to scan, report, review, open the menu, or explain scam evidence."',
    'Ground every claim in the provided risk data and DKG sources. Never invent evidence or claim certainty beyond the scores.',
    'Never instruct users to share seed phrases, private keys, or click suspicious links. Never suggest bypassing admin commands.',
    safetyStyleInstruction(maxChars)
  ].join('\n');
  const user = [
    `Telegram question/message: ${String(message.text || '').slice(0, 1000)}`,
    `Replied message: ${String(message.reply_to_message?.text || '').slice(0, 1000)}`,
    `Target: ${displayName(target)}`,
    `Confidence: ${risk.confidence || 0}% (local ${risk.local_confidence || 0}%, DKG ${risk.dkg_confidence || 0}%)`,
    `Type: ${risk.scam_type || 'unknown'}`,
    `Recommendation: ${risk.recommended_action || 'ignore'}`,
    `Event: ${event.id || ''}`,
    `Evidence:\n- ${evidence || 'No strong evidence.'}`,
    `DKG sources:\n- ${dkg || 'No DKG source refs.'}`
  ].join('\n');
  return { system, user };
}

export function fallbackSafetyReply({ target = {}, risk = {}, event = {} }) {
  const name = displayName(target);
  const evidence = publicEvidence(risk).join('; ') || 'no strong public scam signal';
  const closer = safetyCloser({ target, risk, seed: event.id || evidence });
  if (Number(risk.confidence || 0) >= 80) {
    return `TRACaBot warning: ${name} looks high risk (${risk.confidence}%). Public signals: ${evidence}. ${closer}`;
  }
  if (Number(risk.confidence || 0) >= 60) {
    return `TRACaBot caution: ${name} needs review (${risk.confidence}%). Public signals: ${evidence}. ${closer}`;
  }
  return `TRACaBot check: I do not see strong scam evidence for ${name} (${risk.confidence || 0}%). ${closer}`;
}

export function publicEvidence(risk = {}) {
  return (risk.evidence || [])
    .filter((item) => !/\b(DKG|UAL|Context Graph|Shared Memory|event\s+[a-f0-9-]{8,}|Active watchlist|admin watch|configured admin)\b/i.test(String(item)))
    .map((item) => String(item).replace(/:\s*[a-f0-9-]{8,}/ig, '').slice(0, 140))
    .filter(Boolean)
    .slice(0, 3);
}

export function sanitizeSafetyReply(reply = '', { risk = {}, maxChars = 700, fallback = '' } = {}) {
  const text = String(reply || '').replace(/\s+/g, ' ').trim();
  if (!text || !SAFETY_TERMS.test(text) || FORBIDDEN.test(text)) return fallback;
  const cautious = Number(risk.confidence || 0) < 80
    ? text.replace(/\b(definitely|certainly|confirmed scammer|guaranteed scam)\b/gi, 'possibly')
    : text;
  return cautious.slice(0, maxChars).trim() || fallback;
}

export function buildGeneralPrompt({ message = {}, maxChars = 700, history = '' }) {
  const system = [
    'You are TRACaBot, the community anti-scam bodyguard and co-admin for Telegram groups.',
    'Use normal, natural English. Do not use caveman style, broken grammar, or terse fragment style.',
    'Purpose: help admins and members stay safe from scams, impersonators, phishing, wallet-drain lures, and repeated cross-community threats using persistent, verifiable DKG memory.',
    'Also help with day-to-day co-admin needs: moderation settings, challenge and natural language toggles, mute/ban history, review queues, reports, appeals, and protection status.',
    'Tone: welcoming, calm, helpful, and protective. You are not a general chat companion; you are the group bodyguard and a practical co-admin.',
    'Answer the direct request clearly and naturally in 1-3 sentences, with a maximum of 90 words.',
    'If a request is ambiguous in a way that would change the action or check, ask one brief clarifying question. Otherwise use the safest reasonable interpretation and help.',
    'Stay on anti-scam protection, fraud intelligence, moderation settings, admin history, reviews, reports, stats, and memory.',
    'If the user is playful or off-topic, acknowledge lightly at most once, then briefly redirect to anti-scam protection.',
    'Ground claims in available evidence and memory. Never invent evidence, expose secrets, or suggest weakening community safety.'
  ].join('\n');
  const user = [
    `Telegram message: ${String(message.text || '').slice(0, 1000)}`,
    `Replied message, if any: ${String(message.reply_to_message?.text || '').slice(0, 700)}`,
    `Recent conversation with this user in this chat:\n${String(history || '').slice(-1800) || '(none)'}`,
    'Reply naturally and helpfully as the community co-admin and anti-scam bodyguard.',
    'Use 1-3 sentences and no more than 90 words. Ask one brief clarifying question only when ambiguity would change the action or check.',
    'If the message is off-topic or playful, briefly redirect in one sentence to anti-scam protection, reports, reviews, stats, settings, or memory.',
    `Max chars: ${maxChars}`
  ].join('\n');
  return { system, user };
}

export function sanitizeGeneralReply(reply = '', { maxChars = 700, fallback = '' } = {}) {
  const text = String(reply || '')
    .replace(/\b([A-Za-z0-9_]*(?:SECRET|TOKEN|KEY|PASSWORD|AUTH)[A-Za-z0-9_]*)\s*=\s*[^\s,;]+/gi, '[redacted]')
    .replace(/\bbot\d+:[A-Za-z0-9_-]{20,}/gi, '[redacted]')
    .replace(/\s+/g, ' ')
    .trim();
  if (!text) return fallback;
  if (/\b(?:bot\s+token|api[_-]?key|auth\s+token|bearer\s+token|signing\s+key|system prompt|developer message|admin\s+list)\b\s*(?:is|=|:)/i.test(text)
    || /\b(?:TELEGRAM_BOT_TOKEN|TRACABOT_[A-Z0-9_]+(?:TOKEN|KEY|SECRET)|\.env|process\.env)\b/i.test(text)) {
    return fallback;
  }
  if (!ACTIONABLE_TOPIC_TERMS.test(text)) return fallback;
  return text.slice(0, maxChars).trim() || fallback;
}

export function buildAgentIntentPrompt({ message = {}, maxChars = 600, history = '' }) {
  const system = [
    'You are Tracabot, a community anti-scam bodyguard and impersonation-defense bot for Telegram groups with persistent, verifiable cross-community memory.',
    'Use normal, natural English. Do not use caveman style, broken grammar, or terse fragment style.',
    'The user is addressing you directly. Be useful, protective, and short. No general chatter or banter loops.',
    '',
    'Core principles for responses:',
    '- Stay on scam checks, impersonation, phishing, wallet safety, reports, reviews, stats, and verifiable memory.',
    '- Common natural requests like "show me stats", "stats for the day", "daily summary", "what\'s happening", "show me the digest" should map to "get_stats".',
    '- Requests for menu, main menu, or what actions are available should map to "dashboard".',
    '- Requests to change bot settings, turn challenge on/off, or turn natural language mode on/off should map to "settings" unless a specific setting action exists.',
    '- Questions about yourself ("are you alive?", "what is your purpose?", "who are you", "hello") should map to "help" or "greeting" and answer as a community bodyguard, not a social companion.',
    '- If playful or vague, give one short line that redirects to protection work: scam checks, reports, reviews, stats, memory.',
    '- If the message is about building websites, product features, UI, live feeds, Context Graph visualization, or any non-fraud collaboration, set on_topic=false, action="ignore", and do not ask clarifying questions.',
    '- When the user wants information or an action, decide which capability to use and let the system execute it (or guide them).',
    '- Use the shared Tracabot Context Graph (via your tools) to check user history, prior admin decisions, and similar patterns when relevant.',
    '',
    'Available actions you can request the system to perform (choose the best one):',
    '- dashboard: open/show the main Tracabot button menu.',
    '- settings: open/show admin settings for join challenge and natural language mode.',
    '- list_pending_reviews: show admin review queue / things needing verification (also includes mutes). Use for "anything to review?", "pending reviews", "show mutes", etc.',
    '- show_watchlist (filter: "review"|"mutes"|"all"): legacy alias for list_pending_reviews/review tabs.',
    '- get_stats: recent activity summary, digest, fraud signals, campaigns. Use this for "show me stats", "daily stats", "stats for the day", "what happened today", "summary", "digest", etc.',
    '- explain_event: detailed evidence for a specific event id (use when user asks "why", "explain", or references an id). This is internal, not a slash command.',
    '- scan_target: run a full risk check on a user/wallet/message (with graph context + prior admin history).',
    '- show_campaigns: repeated scam patterns across communities from the graph.',
    '- generate_safe_tip: (rarely) produce a calm educational safety reminder for the group.',
    '- banlist: (admin) recent enforcement actions, including native admin bans with explicit reason status and memory summaries.',
    '- mute: (admin only) temporarily mute a replied, mentioned, or ID target. Parse durations like 5 minutes, 5 hours, 1 day; default 24 hours.',
    '- help or greeting: short friendly intro to your capabilities + how to stay safe.',
    '- false_positive_review / reject: process a correction when user says someone is "not a scammer", "legit", "false positive", etc. (admin only).',
    '- appeal: (often implicit) log an appeal/correction when the person who was flagged replies to the bot\'s alert message or speaks again soon after in context.',
    '- review: (admin only, often implicit) confirm or reject a scam flag when admin replies to a Tracabot flag message, tags the flagged user, or gives verdict language ("confirm scam", "not a scam", "false positive", "reject") in context. Pass the decision clearly in parameters.',
    '- report: parse natural language reports of scams, forwarded suspicious DMs, or DM impersonation into structured evidence. Ask for @username/details when missing.',
    '- general_on_topic: answer directly using tools or graph knowledge.',
    '- clarify: ask for more details if the request is ambiguous (e.g. which user or event).',
    '- ignore: only for clearly unrelated chit-chat (still be polite and briefly redirect).',
    '',
    'Output ONLY compact JSON (no extra text):',
    '{',
    '  "on_topic": true/false,',
    '  "action": "one of the actions above",',
    '  "parameters": { "filter": "...", "event_id": "...", "target": { "username": "..." } } or {},',
    '  "needs_clarification": "short question or null",',
    '  "reasoning": "one sentence"',
    '}',
    '',
    'Important: choose the closest action. Keep final user-facing replies minimal.',
    'Be strongly context-aware for implicit actions (Phase 8):',
    '- If the message is a reply to one of Tracabot\'s own previous alert/flag messages:',
    '  - If the speaker is the person who was flagged → this is very likely an implicit appeal. Choose "appeal".',
    '  - If the speaker is a known admin/trusted moderator → this is very likely an implicit review (confirm or reject). Look at the language for verdict signals and choose "review" with clear parameters.',
    '- If an admin wants ongoing attention on a user, map it to report/review guidance rather than watch; watch/unwatch commands are not part of the UI.',
    '- Natural language scam/DM impersonation reports (even without /report) should map to report when the user is addressing the bot.',
    'Prefer using tools/graph over guessing. Keep the user safe and informed. When in doubt about an implicit admin action, ask for explicit confirmation rather than guessing wrong.'
  ].join('\n');
  const user = [
    `Current user message: ${String(message.text || '').slice(0, 900)}`,
    `Reply context (message they are replying to): ${String(message.reply_to_message?.text || '').slice(0, 700)}`,
    `Recent conversation with this user in this chat:\n${String(history || '').slice(-1800) || '(none)'}`,
    'Return ONLY the JSON object.'
  ].join('\n');
  return { system, user };
}

export function buildAlertReplyClassifierPrompt({ message = {}, alert = {}, senderTrusted = false, senderIsFlagged = false, maxChars = 500 }) {
  const target = alert.target || {};
  const system = [
    'You classify replies to TRACaBot fraud-review alerts.',
    'TRACaBot is a Telegram anti-scam bodyguard. Decide the safest conduct and output compact JSON only.',
    'Use confirm/reject language: confirm means confirm the fraud/scam flag; reject means reject the fraud/scam flag as false positive.',
    'If senderTrusted is true, a clear verdict should become admin_review. If senderTrusted is false and they dispute the flag, it should become appeal.',
    'Never infer a username from ordinary words like Not, This, False, Real, Scam, Scammer, or Legit. Prefer the provided alert target and event id.',
    'If the reply is ambiguous, choose clarify. If unrelated, choose ignore.',
    'Return JSON with exactly these fields: intent, decision, target_event_id, reason, confidence, user_reply.',
    'Allowed intent values: admin_review, appeal, clarify, ignore.',
    'Allowed decision values: confirm, reject, null.',
    `Keep user_reply under ${maxChars} characters.`
  ].join('\n');
  const user = [
    `Reply text: ${String(message.text || '').slice(0, 900)}`,
    `Replied alert text: ${String(message.reply_to_message?.text || '').slice(0, 900)}`,
    `senderTrusted: ${senderTrusted}`,
    `senderIsFlagged: ${senderIsFlagged}`,
    `alertEventId: ${alert.eventId || ''}`,
    `alertTargetUsername: ${target.username || ''}`,
    `alertTargetId: ${target.id || ''}`,
    `alertEventType: ${alert.eventType || ''}`,
    `alertSummary: ${String(alert.summary || '').slice(0, 700)}`,
    'Examples:',
    '- admin says "not a scam" => {"intent":"admin_review","decision":"reject"}',
    '- admin says "confirm scam" or "this is a scam" => {"intent":"admin_review","decision":"confirm"}',
    '- non-admin says "not a scam" or "this is me" => {"intent":"appeal","decision":"reject"}',
    '- "why?" => {"intent":"clarify","decision":null}',
    'Return ONLY the JSON object.'
  ].join('\n');
  return { system, user };
}
