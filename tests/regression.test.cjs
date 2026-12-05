const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { gunzipSync } = require('node:zlib');
const { test } = require('node:test');
const root = path.resolve(__dirname, '..');

function popup() {
  const elements = new Map();
  function element(id) {
    if (!elements.has(id)) elements.set(id, {
      value: '', checked: false, style: {}, dataset: {}, textContent: '', innerHTML: '',
      classList: { contains: () => true, add() {}, remove() {} },
      children: [], tagName: '',
      listeners: {},
      addEventListener(event, listener) { this.listeners[event] = listener; },
      querySelector(selector) { return selector === '.seller-actions' ? element(`actions-${id}`) : null; }, querySelectorAll() { return []; },
      getAttribute() { return '42'; }, setAttribute() {}, appendChild(child) { this.children.push(child); },
    });
    return elements.get(id);
  }
  const context = vm.createContext({
    URL, AbortSignal, console, Date, setInterval, clearInterval, setTimeout, clearTimeout,
    requestAnimationFrame: fn => fn(),
    document: { body: { dataset: {} }, listeners: {}, getElementById: element, querySelector: () => null,
      addEventListener(event, listener) { this.listeners[event] = listener; }, createElement(tagName) {
      return Object.assign(element(Math.random()), { tagName });
    } },
    localStorage: { getItem: () => null, setItem() {} },
    chrome: { runtime: { sendMessage: async () => ({}) } },
  });
  vm.runInContext(fs.readFileSync(path.join(root, 'contentScript.js'), 'utf8'), context);
  vm.runInContext(fs.readFileSync(path.join(root, 'popup/popup.js'), 'utf8'), context);
  return { context, element };
}

function sellerRows(element) {
  return element('seller-insights-list').children.flatMap(row =>
    row.tagName === 'details' ? row.children.slice(1) : [row]);
}

test('seller email actions compose to each displayed address, never its evidence page', () => {
  const { context, element } = popup();
  vm.runInContext(`renderSellerInsights({analysis: {contact_signals: {
    emails: ['hello@urbanmonkey.com', ' HELLO@urbanmonkey.com ', 'customer.care@urbanmonkey.com'],
    email_records: [{sources: [{url: 'https://www.urbanmonkey.com/policies/refund-policy'}]}]
  }}})`, context);
  const details = element('seller-insights-list').children.find(row => row.tagName === 'details');
  assert.match(details.children[0].innerHTML, /Show 1 more email/);
  assert.equal(details.children.length, 2);
  const buttons = sellerRows(element).flatMap(row => row.querySelector('.seller-actions').children);
  const links = buttons.filter(button => button.dataset.kind === 'external');
  assert.equal(links.length, 2);
  assert.deepEqual(links.map(button => new URL(button.dataset.payload).searchParams.get('to')), ['hello@urbanmonkey.com', 'customer.care@urbanmonkey.com']);
  assert.ok(links.every(button => new URL(button.dataset.payload).hostname === 'mail.google.com'));
  const opened = [];
  context.chrome.tabs = { create: args => opened.push(args.url) };
  for (const button of links) context.handleSellerListAction({target: {closest: () => button}});
  assert.deepEqual(opened, links.map(button => button.dataset.payload));
});

test('seller actions reject unsafe URLs and open validated phone URIs', () => {
  const { context } = popup();
  const opened = [];
  context.chrome.tabs = { create: args => opened.push(args.url) };
  for (const payload of ['javascript:alert(1)', 'data:text/html,bad', 'https://user:pass@example.com', 'tel:bad', 'tel:+919111553117']) {
    context.handleSellerListAction({target: {closest: () => ({dataset: {kind: 'external', payload}})}});
  }
  assert.deepEqual(opened, ['tel:+919111553117']);
});

test('alternative policy sources remain clickable and privacy emails are labelled', () => {
  const { context, element } = popup();
  vm.runInContext(`renderSellerInsights({analysis: {contact_signals: {
    emails:['privacy@example.com'], email_records:[{value:'privacy@example.com', purpose:'privacy'}]
  }, policies: {return: {status:'extracted', source_url:'https://store.example/returns',
    alternative_sources:[{source_url:'https://store.example/refunds'}]}},
    policy_summaries:{return_policy:'Returns within 7 days.'}}})`, context);
  const rows = element('seller-insights-list').children;
  assert.match(rows[1].innerHTML, /Privacy contact/);
  assert.doesNotMatch(rows[2].innerHTML, /terms may differ/);
  const links = rows[2].querySelector('.seller-actions').children;
  assert.deepEqual(links.map(button => button.dataset.payload), ['https://store.example/returns', 'https://store.example/refunds']);
  assert.match(links[1].title, /other Return Policy source/);
});

test('oversized browser policy blocks explicitly mark evidence incomplete', () => {
  const longBlock = {tagName:'P', innerText:'Returns are accepted. '.repeat(100),
    closest: () => null, getClientRects: () => [1]};
  const context = vm.createContext({URL, console, location: {href:'https://store.example/refund-policy'},
    window: {addEventListener() {}}, Node: {ELEMENT_NODE:1}, MutationObserver: class {observe() {}},
    document: {title:'Refund policy', readyState:'loading', body:{},
      querySelectorAll: () => [], querySelector: () => ({querySelectorAll: () => [longBlock]})}});
  vm.runInContext(fs.readFileSync(path.join(root, 'contentScript.js'), 'utf8'), context);
  assert.equal(context.collectSellerSignals('https://store.example').evidenceTruncated, true);
});

test('limited public evidence shows neither a safety score nor a safe label', () => {
  const { context, element } = popup();
  vm.runInContext(`applyAnalysis({verdict:'Limited Evidence', threat_score:0.18,
    contact_signals:{scraped:false, uses_ecommerce:false}}, 'https://shop.example')`, context);
  assert.equal(element('score-value').textContent, '--');
  assert.equal(element('risk-text').textContent, 'LIMITED EVIDENCE');
});

const liveCaptures = process.env.THREATLENS_LIVE_CAPTURES;
test('captured live Seller Insights render the verdict, contact actions and policy links', { skip: !liveCaptures }, () => {
  const captures = fs.readdirSync(liveCaptures).filter(file => file.endsWith('.json.gz'));
  assert.ok(captures.length > 0);
  for (const file of captures) {
    const record = JSON.parse(gunzipSync(fs.readFileSync(path.join(liveCaptures, file))));
    const seller = record['/seller-insights'].response;
    const { context, element } = popup();
    context.applyAnalysis(seller.analysis, record.url);
    context.renderSellerInsights(seller);
    const { verdict, contact_signals: contact, policy_cards: cards } = seller.analysis;
    assert.equal(element('risk-text').textContent, verdict.toUpperCase(), record.url);
    if (verdict === 'Limited Evidence') assert.equal(element('score-value').textContent, '--', record.url);
    const actions = sellerRows(element).flatMap(row => row.querySelector('.seller-actions').children)
      .filter(button => button.dataset.kind === 'external').map(button => button.dataset.payload);
    for (const email of contact.emails) assert.ok(actions.some(url =>
      url.startsWith('https://mail.google.com/') && new URL(url).searchParams.get('to') === email), email);
    for (const card of cards) for (const source of card.source_urls) assert.ok(actions.includes(source), source);
  }
});

test('page collection checks the origin and full URL before reading the DOM', () => {
  const location = { href: 'https://shop.example.com/item?sku=1#details' };
  let pageReads = 0;
  const context = vm.createContext({
    URL, location,
    document: { title: 'Product', querySelectorAll() { pageReads++; return []; } },
  });
  vm.runInContext(fs.readFileSync(path.join(root, 'contentScript.js'), 'utf8'), context);

  for (const url of ['https://other.example.com', 'https://shop.example.com/other', 'https://shop.example.com/item?sku=2', 'https://shop.example.com/']) {
    assert.deepEqual(Object.keys(context.collectSellerSignals(url)), []);
  }
  assert.equal(pageReads, 0);
  assert.equal(context.collectSellerSignals('https://shop.example.com').sourceUrl, 'https://shop.example.com/item');
  assert.equal(context.collectSellerSignals('https://shop.example.com/item?sku=1').sourceUrl, 'https://shop.example.com/item');
});

test('the popup waits for the scan button and Seller Insights waits for its own click', async () => {
  const { context, element } = popup();
  const activity = [];
  context.chrome.runtime.getManifest = () => ({ version: '1.3.8' });
  context.chrome.tabs = { query: async () => [{ id: 7, url: 'https://shop.example.com/item' }] };
  context.chrome.scripting = { async executeScript({ target, func, args }) {
    assert.equal(target.tabId, 7);
    assert.equal(func, context.collectSellerSignals);
    assert.equal(args[0], 'https://shop.example.com');
    activity.push('collect');
    return [{ result: { sourceUrl: 'https://shop.example.com/item' } }];
  } };
  context.fetch = async (url, { body }) => {
    const endpoint = new URL(url).pathname;
    activity.push(endpoint);
    assert.equal(JSON.parse(body).signals.sourceUrl, 'https://shop.example.com/item');
    const analysis = { threat_score: 0.2, contact_signals: { uses_ecommerce: true }, extraction_version: 'seller-v2' };
    return { ok: true, json: async () => endpoint === '/predict' ? analysis : { analysis } };
  };
  await context.document.listeners.DOMContentLoaded();
  assert.deepEqual(activity, []);
  assert.equal(element('url-display').listeners.keydown, undefined);
  await element('scan-btn').listeners.click();
  assert.deepEqual(activity, ['collect', '/predict']);
  await element('seller-insights-btn').listeners.click();
  assert.deepEqual(activity, ['collect', '/predict', 'collect', '/seller-insights']);
});

test('seller and AI network errors render without secondary ReferenceErrors', async () => {
  const { context, element } = popup();
  vm.runInContext(`state.lastScannedUrl = 'https://example.com'; state.lastAnalysis = { threat_score: 0.8 }; postJsonCached = async () => { throw new Error('Offline'); };`, context);
  await vm.runInContext('toggleSellerInsights()', context);
  assert.match(element('seller-insights-list').innerHTML, /Offline/);
  await vm.runInContext('toggleAiSummary()', context);
  assert.equal(element('threat-analysis-text').textContent, 'Failed to generate AI summary.');
});

test('AI summary sends fresh page signals and displays only same-site evidence links', async () => {
  const { context, element } = popup();
  vm.runInContext(`
    state.lastScannedUrl = 'https://example.com';
    state.lastAnalysis = {threat_score: 0.2, rule_summary: 'No contact details.'};
    getTrustSignals = async () => ({sourceUrl: 'https://example.com'});
    postJsonCached = async (path, payload) => {
      globalThis.summaryRequest = {path, payload};
      return {data: {explanation: 'The site publishes phone and email contact details.', sources: [
        {url: 'https://www.example.com/contact', label: 'Contact page'},
        {url: 'https://othersite.com/contact', label: 'Wrong site'},
        {url: 'javascript:alert(1)', label: 'Unsafe URL'},
      ]}};
    };
  `, context);
  await vm.runInContext('toggleAiSummary()', context);
  assert.deepEqual(JSON.parse(JSON.stringify(context.summaryRequest)), {
    path: '/explain', payload: {url: 'https://example.com', signals: {sourceUrl: 'https://example.com'}},
  });
  const markup = element('threat-analysis-text').innerHTML;
  assert.match(markup, /phone and email contact details/);
  assert.match(markup, /href="https:\/\/www\.example\.com\/contact"/);
  assert.doesNotMatch(markup, /Wrong site|Unsafe URL|No contact details/);
});

test('seller analysis updates the same score used by AI summaries', async () => {
  const { context, element } = popup();
  vm.runInContext(`state.lastScannedUrl = 'https://example.com'; state.lastAnalysis = { threat_score: 0.8 };
    postJsonCached = async () => ({ data: { analysis: { threat_score: 0.4, verdict: 'Medium Risk', contact_signals: { uses_ecommerce: true }, domain_metadata: {}, fired_rules: [] } } });`, context);
  await vm.runInContext('toggleSellerInsights()', context);
  assert.equal(element('score-value').textContent, 60);
  assert.equal(vm.runInContext('state.lastAnalysis.threat_score', context), 0.4);
});

test('internal browser URLs are rejected and explanation cache includes analysis', () => {
  const { context } = popup();
  for (const url of ['chrome://settings', 'edge://settings', 'file:///tmp/file', 'javascript:alert(1)']) {
    assert.equal(vm.runInContext(`normaliseUrl(${JSON.stringify(url)})`, context), '');
  }
  assert.notEqual(vm.runInContext(`buildCacheKey('/explain', {url:'https://example.com',threat_score:0.2})`, context), vm.runInContext(`buildCacheKey('/explain', {url:'https://example.com',threat_score:0.8})`, context));
});

test('seller cards preserve contact roles, source actions, policy categories and escaped evidence', () => {
  const { context, element } = popup();
  vm.runInContext(`renderSellerInsights({ analysis: {
    contact_signals: { contacts: [
      { value: '+919150043065', display: '+91 91500 43065', channel: 'whatsapp', purpose: 'support', whatsapp_only: true, sources: [{url:'https://store.example/contact'}] },
      { value: '+919270036788', channel: 'phone', purpose: 'exchange', sources: [{url:'https://store.example/contact'}] }
    ] }, policies: {
      exchange: { status:'extracted', source_url:'https://store.example/refund', facts:[{ text:'Within 48 hours <img onerror=alert(1)>', context:'Exchange Policy' }] },
      shipping: { status:'discovered', source_url:'https://store.example/shipping', facts:[] }
    }, policy_summaries: { exchange_policy: 'Within 48 hours <img onerror=alert(1)>' }, scan_status: {status:'partial'}
  }});`, context);
  const rows = sellerRows(element);
  const markup = rows.map(r => r.innerHTML).join('\n');
  assert.match(markup, /Support - WhatsApp only/);
  assert.match(markup, /Exchange - Phone/);
  assert.match(markup, /Shipping Policy/);
  assert.match(markup, /Exchange Policy/);
  assert.match(markup, /48 hours<\/span> &lt;img/);
  assert.doesNotMatch(markup, /<img onerror/);
  assert.doesNotMatch(markup, /policy content could not be verified|Scan coverage/);
  const actions = rows[0].querySelector('.seller-actions').children;
  assert.equal(actions[0].dataset.payload, '+919150043065');
  assert.equal(actions[1].dataset.payload, 'https://wa.me/919150043065');
});

test('only return, exchange and refund show summaries; other policies show links', () => {
  const { context, element } = popup();
  const kinds = ['return', 'exchange', 'refund', 'shipping', 'cancellation', 'privacy', 'terms'];
  const policies = Object.fromEntries(kinds.map(kind => [kind, {
    status: 'extracted', source_url: `https://store.example/${kind}`,
    facts: Array.from({length: 5}, () => ({text: 'Raw source text must stay out of the panel'})),
  }]));
  const policy_summaries = Object.fromEntries(kinds.map(kind => [`${kind}_policy`, `Summary for ${kind}`]));
  context.sellerResponse = { analysis: { policies, policy_summaries } };
  vm.runInContext('renderSellerInsights(sellerResponse)', context);
  const rows = sellerRows(element).slice(2, 9);
  rows.forEach((row, i) => {
    if (i < 3) assert.match(row.innerHTML, new RegExp(`Summary for ${kinds[i]}`));
    if (i >= 3) assert.doesNotMatch(row.innerHTML, /Summary for/);
    assert.doesNotMatch(row.innerHTML, /Raw source text|Published source excerpts|extracted terms|<details>/);
    assert.equal(row.querySelector('.seller-actions').children[0].dataset.payload, `https://store.example/${kinds[i]}`);
  });
});

test('summary policies keep a link when a summary is unavailable', () => {
  const { context, element } = popup();
  vm.runInContext(`renderSellerInsights({analysis: {contact_signals: {
    return_policy_url: 'https://store.example/returns',
    privacy_policy_url: 'https://store.example/privacy'
  }}})`, context);
  const rows = element('seller-insights-list').children;
  assert.match(rows[2].innerHTML, /Return Policy/);
  assert.equal(rows[2].querySelector('.seller-actions').children[0].dataset.payload, 'https://store.example/returns');
  assert.match(rows[3].innerHTML, /Privacy Policy/);
});

test('partial evidence cannot earn a strong transparency badge', () => {
  const { context } = popup();
  const level = vm.runInContext(`showSellerTransparencyBadge({
    contacts:[{validated:true, channel:'phone'}], emails:['support@example.com'],
    has_return_policy:true, has_refund_policy:true, has_privacy_policy:true
  }, {status:'partial'})`, context);
  assert.equal(level, 'incomplete');
});

test('changed browser evidence invalidates seller cache entries', () => {
  const { context } = popup();
  const different = vm.runInContext(`buildCacheKey('/seller-insights', {url:'https://example.com',signals:{contactBlocks:[{text:'Old number'}]}})
    !== buildCacheKey('/seller-insights', {url:'https://example.com',signals:{contactBlocks:[{text:'New number'}]}})`, context);
  assert.equal(different, true);
});

test('seller requests reject an incompatible backend instead of showing old scraped data', async () => {
  const { context } = popup();
  context.fetch = async () => ({ ok: true, json: async () => ({ analysis: { contact_signals: {} } }) });
  await assert.rejects(vm.runInContext(`postJson('/seller-insights', {url:'https://example.com'})`, context), /waiting for a service update/);
  context.fetch = async () => ({ ok: true, json: async () => ({ analysis: { extraction_version: 'seller-v2' } }) });
  const response = await vm.runInContext(`postJson('/seller-insights', {url:'https://example.com'})`, context);
  assert.equal(response.analysis.extraction_version, 'seller-v2');
});

test('manifest limits page access to the active tab and packages the on-demand collector', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(root, 'manifest.json'), 'utf8'));
  const html = fs.readFileSync(path.join(root, 'popup/popup.html'), 'utf8');
  assert.ok(html.includes(`ThreatLens v${manifest.version}`));
  assert.ok(html.includes('src="../contentScript.js"'));
  assert.deepEqual(manifest.permissions, ['activeTab', 'scripting']);
  assert.equal(manifest.content_scripts, undefined);
  assert.equal(manifest.background, undefined);
  const script = fs.readFileSync(path.join(root, 'popup/popup.js'), 'utf8');
  const apiBase = script.match(/const API_BASE = "([^"]+)"/)[1];
  assert.deepEqual(manifest.host_permissions, [`${apiBase}/*`]);
});

test('same number merges roles and channels while retaining both actions and distinct numbers', () => {
  const { context, element } = popup();
  context.records = [
    {value:'+919111553117',channel:'phone',purpose:'support',hours:'11am - 7pm'},
    {value:'+91 91115 53117',channel:'phone',purpose:'support',hours:'11am - 7pm'},
    {value:'+919111553117',channel:'whatsapp',purpose:'exchange'},
    {value:'+919270036788',channel:'phone',purpose:'exchange'},
  ];
  vm.runInContext('renderSellerInsights({analysis:{contact_signals:{contacts:records}}})', context);
  const rows = sellerRows(element).filter(row => /Support|Exchange - Phone/.test(row.innerHTML));
  assert.equal(rows.length, 2);
  assert.match(rows[0].innerHTML, /Support \/ Exchange - Phone \/ WhatsApp/);
  assert.equal((rows[0].innerHTML.match(/11am - 7pm/g) || []).length, 1);
  assert.deepEqual(rows[0].querySelector('.seller-actions').children.map(b => b.dataset.payload),
    ['+919111553117', 'tel:+919111553117', 'https://wa.me/919111553117']);
  const [first, extra, mail] = element('seller-insights-list').children;
  assert.match(first.innerHTML, /Support \/ Exchange - Phone \/ WhatsApp/);
  assert.equal(extra.tagName, 'details');
  assert.match(extra.children[0].innerHTML, /Show 1 more number/);
  assert.match(mail.innerHTML, /Mail/);
});

test('WhatsApp-only suppresses stale call actions and extensions remain separate', () => {
  const { context } = popup();
  const groups = vm.runInContext(`groupSellerContacts([
    {value:'+12125550198',channel:'phone'},
    {value:'+12125550198',channel:'whatsapp',whatsapp_only:true},
    {value:'+12125550198;ext=123',channel:'phone'}])`, context);
  assert.equal(groups.length, 2);
  assert.equal(groups[0].records.length, 1);
  assert.equal(groups[0].records[0].channel, 'whatsapp');
});

test('legacy international formats and mobile labels share one contact row', () => {
  const { context } = popup();
  const groups = vm.runInContext(`groupSellerContacts([
    {value:'0091 91115 53117',channel:'mobile'},
    {value:'919111553117',channel:'telephone'},
    {value:'+919111553117',channel:'whatsapp'},
    {value:'+449111553117',channel:'phone'}])`, context);
  assert.equal(groups.length, 2);
  assert.equal(groups[0].records.length, 3);
  assert.equal(groups[0].records[0].channel, 'phone');
  assert.equal(groups[0].records[0].value, '+919111553117');
});

test('only numeric policy terms are emphasized and the list is capped at four points', () => {
  const { context } = popup();
  const terms = ['Pickup fee ₹250.', 'Request within 48–72 hours.', 'Store credit only.',
    '100 rupees non-refundable.', 'Keep the original tags.', 'This sixth point is omitted.'];
  const html = vm.runInContext(`renderSummaryPoints(${JSON.stringify(terms.join('\n'))}, true)`, context);
  assert.equal((html.match(/<li>/g) || []).length, 4);
  assert.match(html, /policy-emphasis">₹250<\/span>/);
  assert.match(html, /within <span class="policy-emphasis">48–72 hours<\/span>/);
  assert.match(html, /policy-emphasis">100 rupees<\/span> non-refundable/);
  assert.match(html, /<li>Store credit only\.<\/li>/);
  assert.doesNotMatch(html, /original tags|sixth point/);
});

test('one shared policy card follows both contact groups and links to each source once', () => {
  const { context, element } = popup();
  context.result = { analysis: {
    contact_signals: { phone_numbers: ['+919111553117'], emails: ['support@example.com'] },
    policies: Object.fromEntries(['return', 'exchange', 'refund'].map(kind => [kind, {
      status: 'extracted', source_url: 'https://store.example/policy',
      alternative_sources: [{ source_url: 'https://store.example/terms' }],
    }])),
    scan_status: { status: 'partial' },
    policy_cards: [{ kinds: ['return', 'exchange', 'refund'], source_urls: ['https://store.example/policy'],
      points: ['₹100 for returns.', 'Request within 72 hours.', 'Store credit for approved returns.', 'Keep the tags.'] }],
  } };
  vm.runInContext('renderSellerInsights(result)', context);
  let [phone, mail, card, domain] = sellerRows(element);
  assert.match(phone.innerHTML, /919111553117|91115/);
  assert.match(mail.innerHTML, /support@example.com/);
  assert.match(card.innerHTML, /Returns, Exchanges &amp; Refunds/);
  assert.equal((card.innerHTML.match(/<li>/g) || []).length, 4);
  assert.deepEqual(card.querySelector('.seller-actions').children.map(button => button.dataset.payload),
    ['https://store.example/policy', 'https://store.example/terms']);
  assert.match(domain.innerHTML, /WHOIS Registrant/);
});
