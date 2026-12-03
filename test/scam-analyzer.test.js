import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeMessage } from '../src/scam-analyzer.js';

test('detects high-confidence crypto giveaway impersonation scams', () => {
  const result = analyzeMessage({
    text: 'URGENT free 1000 USDT airdrop, claim now at t.me/fakeclaim and DM support admin',
    user: { username: 'support_admin_bonus' },
    globalIntel: { reportsAcrossCommunities: 3, evidence: [] }
  });
  assert.equal(result.is_scam, true);
  assert.equal(result.recommended_action, 'ban');
  assert.ok(result.confidence >= 90);
  assert.equal(result.scam_type, 'impersonation');
});

test('does not flag normal community messages', () => {
  const result = analyzeMessage({
    text: 'Can someone share the meeting notes from today?',
    user: { username: 'regular_member' }
  });
  assert.equal(result.is_scam, false);
  assert.equal(result.recommended_action, 'ignore');
});

test('does not flag ordinary scam-prevention discussion', () => {
  const result = analyzeMessage({
    text: 'We should discuss scam prevention in the next community call.',
    user: { username: 'supportive_member', first_name: 'Supportive' }
  });
  assert.equal(result.is_scam, false);
  assert.equal(result.confidence, 0);
  assert.deepEqual(result.evidence, []);
});

test('scores DM help requests as report-worthy impersonation evidence', () => {
  const result = analyzeMessage({
    text: 'DM me for help with your wallet issue',
    user: { username: 'regular_member' }
  });
  assert.equal(result.scam_type, 'impersonation');
  assert.ok(result.confidence >= 40);
  assert.match(result.evidence.join('\n'), /DMs/);
});

test('detects usernames that copy configured admin handles', () => {
  const result = analyzeMessage({
    text: 'I can help, message me',
    user: { username: 'brx86_support', adminUsernames: ['brx86'] }
  });
  assert.equal(result.scam_type, 'impersonation');
  assert.ok(result.confidence >= 80);
  assert.match(result.evidence.join('\n'), /configured admin/);
});

test('detects display names that copy configured admin handles', () => {
  const result = analyzeMessage({
    text: 'message me for support',
    user: { first_name: 'BRX 86', adminUsernames: ['brx86'] }
  });
  assert.equal(result.scam_type, 'impersonation');
  assert.ok(result.confidence >= 60);
});

test('detects fullwidth display names that copy configured admin handles', () => {
  const result = analyzeMessage({
    text: 'message me for support',
    user: { first_name: 'ＢＲＸ８６', adminUsernames: ['brx86'] }
  });
  assert.equal(result.scam_type, 'impersonation');
  assert.ok(result.confidence >= 60);
});

test('urgency terms do not match inside ordinary words such as know', () => {
  const result = analyzeMessage({
    text: 'I know you may have received messages from other sellers.',
    user: { username: 'regular_member' }
  });
  assert.equal(result.confidence, 0);
  assert.deepEqual(result.evidence, []);
});

test('detects investment profit testimonial Telegram scams', () => {
  const result = analyzeMessage({
    text: 'From Zero to $685K profit I joined Alpha Trading (https://t.me/alpha_trading_cricle) 16 months ago and within the past 3 months I earned $685,000 thanks to the coaching and education Mr Theo provides. The strategy and community support made all the difference.',
    user: { username: 'new_member' }
  });
  assert.equal(result.is_scam, true);
  assert.equal(result.recommended_action, 'ban');
  assert.equal(result.scam_type, 'investment_scam');
  assert.ok(result.confidence >= 90);
  assert.match(result.evidence.join('\n'), /Investment-profit testimonial/);
});

test('detects admin-targeted institutional partnership outreach lures', () => {
  const result = analyzeMessage({
    text: 'Gmgm Admin. Who can I discuss Institutional Investment Partnership with? I have serious VC partners interested in exploring investment partnership in your project.',
    user: { username: 'new_partner_outreach' }
  });
  assert.equal(result.is_scam, true);
  assert.equal(result.scam_type, 'investment_scam');
  assert.ok(result.confidence >= 70);
  assert.match(result.evidence.join('\n'), /partnership outreach/);
});

test('detects emoji-obfuscated gambling bonus promotions', () => {
  const result = analyzeMessage({
    text: '🔤🔤 GAME is dropping 💲1️⃣0️⃣0️⃣ for all new players! 💰 Claim the bonus and bet on the Spain vs. Argentina final. Funds hit your wallet instantly. Get in now❗️',
    user: { username: 'promo_account' }
  });
  assert.equal(result.is_scam, true);
  assert.equal(result.recommended_action, 'ban');
  assert.equal(result.scam_type, 'gambling_promotion');
  assert.ok(result.confidence >= 90);
  assert.match(result.evidence.join('\n'), /gambling bonus promotion/);
});

test('does not flag ordinary gambling discussion', () => {
  const result = analyzeMessage({
    text: 'Do you think Spain will win the final? I do not gamble, but the betting odds surprised me.',
    user: { username: 'sports_fan' }
  });
  assert.equal(result.is_scam, false);
  assert.ok(result.confidence < 70);
  assert.doesNotMatch(result.evidence.join('\n'), /gambling bonus promotion/);
});

test('does not flag warnings about gambling promotions', () => {
  const result = analyzeMessage({
    text: 'Admins urgently warned new players that casino signup bonus offers expire now. Never trust them.',
    user: { username: 'community_moderator' }
  });
  assert.equal(result.is_scam, false);
  assert.ok(result.confidence < 70);
  assert.doesNotMatch(result.evidence.join('\n'), /gambling bonus promotion/);
});

test('does not flag warnings that quote gambling promotion copy', () => {
  const result = analyzeMessage({
    text: 'Admins: do not claim the bonus. Casino scammers say funds hit your wallet instantly. Report these BC GAME messages.',
    user: { username: 'community_moderator' }
  });
  assert.notEqual(result.scam_type, 'gambling_promotion');
  assert.doesNotMatch(result.evidence.join('\n'), /gambling bonus promotion/);
});

test('detects mixed-script homoglyph and zero-width obfuscated phishing links', () => {
  const result = analyzeMessage({
    text: 'Сlаim yоur 500 US\u200BDT аirdrop bоnus nоw at https://claim-bonus.example submit your seed phrase to verify wallet',
    user: { username: 'airdrop_dropper' }
  });
  assert.equal(result.is_scam, true);
  assert.equal(result.warning_context, false);
  assert.ok(result.confidence >= 80);
  assert.ok(result.concrete_signal_count >= 2);
  assert.ok(result.template_fingerprint);
});

test('detects forex/EA trading solicitations and crypto recovery scams with concrete patterns', async () => {
  const { extractScamPatterns } = await import('../src/message-patterns.js');
  const tradingText = 'Guaranteed profit trading bot! My forex EA makes 300% ROI daily with VIP signals DM me for account management @fx_VIP_bot https://fx-profit.example';
  const trading = analyzeMessage({
    text: tradingText,
    user: { username: 'fx_promoter' }
  });
  assert.equal(trading.is_scam, true);
  assert.equal(trading.scam_type, 'trading_solicitation');
  assert.ok(extractScamPatterns(tradingText).includes('trading-bot-solicitation'));

  const recoveryText = 'Lost crypto to scammers? I can recover stolen USDT funds immediately—DM our crypto recovery specialist now at https://usdt-recovery.example';
  const recovery = analyzeMessage({
    text: recoveryText,
    user: { username: 'recovery_agent' }
  });
  assert.equal(recovery.is_scam, true);
  assert.equal(recovery.scam_type, 'crypto_recovery');
  assert.ok(extractScamPatterns(recoveryText).includes('crypto-recovery-scam'));
});

test('suppresses scam classification in warning or quoted context while preserving template safety', () => {
  const result = analyzeMessage({
    text: 'Security alert: beware of impostors saying "recover stolen USDT funds" at https://fake-recover.example — do not send anything.',
    user: { username: 'community_helper' }
  });
  assert.equal(result.warning_context, true);
  assert.equal(result.is_scam, false);
  assert.ok(result.confidence < 60);
});
