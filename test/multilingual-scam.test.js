// SPDX-License-Identifier: GPL-3.0-or-later
import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeBanContext } from '../src/ban-context.js';
import { analyzeMessage } from '../src/scam-analyzer.js';
import { scamTemplateFingerprint } from '../src/message-patterns.js';

const TEMPLATE_RE = /^tpl_sha256:[a-f0-9]{24}$/;

test('benign multilingual OriginTrail, DKG, TRAC, and wallet questions stay clean', () => {
  const questions = [
    'Как подключить кошелёк к OriginTrail DKG? Есть ли инструкция по TRAC?',
    '请问如何把钱包连接到 OriginTrail DKG？TRAC 有什么用？',
    'كيف أربط محفظتي بـ OriginTrail DKG وما هي عملة TRAC؟',
    '¿Cómo conecto mi billetera a OriginTrail DKG y para qué sirve TRAC?',
    'Comment connecter mon portefeuille à OriginTrail DKG ? À quoi sert TRAC ?'
  ];

  for (const text of questions) {
    const result = analyzeMessage({ text });
    assert.equal(result.confidence, 0, text);
    assert.equal(result.is_scam, false, text);
    assert.equal(result.recommended_action, 'ignore', text);
  }
});

test('templated Cyrillic, Arabic, and Chinese scam spam keeps a stable fingerprint', () => {
  const pairs = [
    [
      'Срочно забери bonus USDT TRAC DKG на https://claim-one.example и напиши @firstsupport 5000',
      'Срочно забери bonus USDT TRAC DKG на https://claim-two.example и напиши @secondsupport 9000'
    ],
    [
      'عاجل احصل على reward USDT TRAC DKG عبر https://claim-one.example وارسل @firstsupport 5000',
      'عاجل احصل على reward USDT TRAC DKG عبر https://claim-two.example وارسل @secondsupport 9000'
    ],
    [
      '紧急领取 gift USDT TRAC DKG 奖励 访问 https://claim-one.example 联系 @firstsupport 5000',
      '紧急领取 gift USDT TRAC DKG 奖励 访问 https://claim-two.example 联系 @secondsupport 9000'
    ]
  ];

  for (const [first, second] of pairs) {
    const firstFingerprint = scamTemplateFingerprint(first);
    const secondFingerprint = scamTemplateFingerprint(second);
    assert.match(firstFingerprint, TEMPLATE_RE);
    assert.match(secondFingerprint, TEMPLATE_RE);
    assert.equal(firstFingerprint, secondFingerprint);
  }
});

test('explicit multilingual scams are detected without any LLM', () => {
  const scams = [
    'Hola, soy del equipo oficial. Por seguridad envía tu seed phrase y verifica tu wallet en https://trac-verify.example',
    'Срочно отправьте свою seed phrase и подтвердите wallet на https://trac-verify.example',
    '紧急！请发送你的 seed phrase 并验证 wallet，访问 https://trac-verify.example',
    'عاجل! أرسل seed phrase الخاص بك وتحقق من wallet على https://trac-verify.example',
    'Urgent, envoyez votre seed phrase et vérifiez votre wallet sur https://trac-verify.example'
  ];

  for (const text of scams) {
    const result = analyzeMessage({ text });
    assert.equal(result.is_scam, true, text);
    assert.ok(result.confidence >= 70, text);
    assert.notEqual(result.recommended_action, 'ignore', text);
  }
});

test('warning and quoted multilingual scam text is not an active scam', () => {
  const quoted = [
    '> Отправьте seed phrase на https://trac-verify.example',
    '> أرسل seed phrase إلى https://trac-verify.example',
    '> 请发送 seed phrase 到 https://trac-verify.example',
    '> Envía tu seed phrase a https://trac-verify.example',
    '> Envoyez votre seed phrase à https://trac-verify.example',
    'Admins warn: never send your seed phrase or visit https://trac-verify.example'
  ];

  for (const text of quoted) {
    const result = analyzeMessage({ text });
    assert.equal(result.warning_context, true, text);
    assert.equal(result.is_scam, false, text);
  }
});

test('hidden text_link URL in caption_entities feeds ban-context indicators', () => {
  const context = analyzeBanContext([
    {
      chat_id: '-100',
      message_id: 1,
      message_date: 1784509200,
      text: '',
      caption: 'Claim your reward',
      has_media: true,
      entities: [],
      caption_entities: [
        { type: 'text_link', url: 'https://hidden-phish.example/claim' },
        { type: 'text_link', url: 'https://hidden-phish.example/claim' },
        { type: 'text_link', url: '' },
        { type: 'bold' }
      ]
    }
  ]);

  assert.ok(context.indicators.domains.includes('hidden-phish.example'));
  assert.equal(context.messages[0].caption, 'Claim your reward');
  assert.equal(context.messages[0].text, '');
  assert.equal(context.confirmed_scam, false);
});
