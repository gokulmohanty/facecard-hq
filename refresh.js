// FaceCard HQ refresher. GitHub Actions runs this every 30 minutes.
// It pulls Supabase + RevenueCat and the athletes' objections, encrypts everything
// with HQ_PASSWORD and saves it to Supabase (table hq_public). facecard.tech/hq decrypts it in the browser.
// The dashboard code, config and history live in bundle.enc, encrypted with the same password.
// Secrets: HQ_PASSWORD, SUPABASE_URL, SUPABASE_SERVICE_KEY, REVENUECAT_API_KEY, ANTHROPIC_API_KEY, APIFY_TOKEN (content tab)
// Also read from Supabase each run: the roster (table reps), config overrides (hq_store key 'config',
// e.g. {"appleTakeHome": 0.85}) and the facecard.tech/go link taps (views link_click_counts, link_click_daily).
// Creators (reps rows with kind 'creator') stay off the roster; their results (view report_creator_results) go to the Creators tab.
const fs = require('fs'), zlib = require('zlib'), { webcrypto: crypto } = require('crypto');
const env = process.env;
for (const k of Object.keys(env)) if (typeof env[k] === 'string') env[k] = env[k].trim();
const RC_PROJECT = env.REVENUECAT_PROJECT_ID || 'beb5b746';
const ITER = 150000;

// ---------- crypto (same format the page decrypts) ----------
const b64 = (u) => Buffer.from(u).toString('base64');
const unb64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));
async function keyFor(pw, salt) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: ITER, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function seal(obj, pw) {
  const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await keyFor(pw, salt), zlib.gzipSync(JSON.stringify(obj), { level: 9 }));
  return JSON.stringify({ v: 1, s: b64(salt), i: b64(iv), c: b64(new Uint8Array(ct)) });
}
async function open(text, pw) {
  const o = JSON.parse(text);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(o.i) }, await keyFor(pw, unb64(o.s)), unb64(o.c));
  return JSON.parse(zlib.gunzipSync(Buffer.from(pt)).toString('utf8'));
}

// ---------- Supabase ----------
const sbBase = () => env.SUPABASE_URL.replace(/\/$/, '') + '/rest/v1/';
const sbHeaders = (extra) => Object.assign({ apikey: env.SUPABASE_SERVICE_KEY }, env.SUPABASE_SERVICE_KEY.startsWith('eyJ') ? { Authorization: 'Bearer ' + env.SUPABASE_SERVICE_KEY } : {}, extra || {});
async function sbGet(path) {
  const step = 1000; let out = [], from = 0;
  while (true) {
    const res = await fetch(sbBase() + path, { headers: sbHeaders({ Range: from + '-' + (from + step - 1), 'Range-Unit': 'items' }) });
    if (!res.ok) throw new Error(path.split('?')[0] + ' returned ' + res.status + ': ' + (await res.text()).slice(0, 200));
    const page = await res.json(); out = out.concat(page);
    if (page.length < step) break; from += step;
  }
  return out;
}
async function sbUpsert(table, row, conflict) {
  const res = await fetch(sbBase() + table + '?on_conflict=' + conflict, { method: 'POST', headers: sbHeaders({ 'content-type': 'application/json', Prefer: 'resolution=merge-duplicates,return=minimal' }), body: JSON.stringify(row) });
  if (!res.ok) throw new Error(table + ' write ' + res.status + ': ' + (await res.text()).slice(0, 200));
}
async function fetchSupabaseRows() {
  const [users, subs, events, excl] = await Promise.all([
    sbGet('user_data?select=id,name,rep_code,created_at,auth_provider,subscription_product_id'),
    sbGet('subscriptions?select=*'),
    sbGet('subscription_events?select=user_id,type,price,period_type,environment,created_at&order=created_at.asc'),
    sbGet('report_excluded_accounts?select=user_id,note').catch(() => [])
  ]);
  const group = (list) => { const m = {}; list.forEach((r) => { (m[r.user_id] = m[r.user_id] || []).push(r); }); return m; };
  const S = group(subs), E = group(events), X = group(excl);
  return users.map((u) => ({ user_id: u.id, signed_up_at: u.created_at, sign_up_method: u.auth_provider || '',
    app_data: JSON.stringify({ user_data: [u], subscriptions: S[u.id] || [], subscription_events: E[u.id] || [], report_excluded_accounts: X[u.id] || [] }) }));
}

// ---------- RevenueCat (API v2) ----------
async function rcGet(path) {
  const url = path.startsWith('http') ? path : 'https://api.revenuecat.com' + (path.startsWith('/v2') ? '' : '/v2') + path;
  for (let attempt = 0; ; attempt++) {
    const res = await fetch(url, { headers: { Authorization: 'Bearer ' + env.REVENUECAT_API_KEY } });
    if (res.status === 429 && attempt < 4) { await new Promise((r) => setTimeout(r, 1500 * (attempt + 1))); continue; }
    if (!res.ok) throw new Error(res.status + ': ' + (await res.text()).slice(0, 200));
    return res.json();
  }
}
const toMs = (v) => (v == null || v === '' ? null : typeof v === 'number' ? v : Date.parse(v));
async function fetchRevenueCat(FC) {
  const products = {};
  try { ((await rcGet('/projects/' + RC_PROJECT + '/products?limit=1000')).items || []).forEach((p) => { products[p.id] = p.store_identifier || p.id; }); } catch (e) {}
  let customers = [], next = '/projects/' + RC_PROJECT + '/customers?limit=1000';
  while (next && customers.length < 50000) { const page = await rcGet(next); customers = customers.concat(page.items || []); next = page.next_page || null; }
  const sinceMs = Date.parse(FC.CONFIG.since + 'T00:00:00Z');
  const out = {}, recent = [];
  customers.forEach((c) => {
    const fs = toMs(c.first_seen_at), ls = toMs(c.last_seen_at);
    out[c.id] = { id: c.id, anon: c.id.indexOf('$RCAnonymousID') === 0, firstSeen: fs && fs > Date.UTC(2020, 0, 1) ? new Date(fs) : null,
      trialStart: null, trialEnd: null, trialOptOut: null, firstPurchase: null, spent: 0, plan: null, status: null,
      ghost: ('last_seen_app_version' in c) && !c.last_seen_app_version && !c.last_seen_platform };
    if ((fs && fs >= sinceMs) || (ls && ls >= sinceMs)) recent.push(c.id);
  });
  for (let i = 0; i < recent.length; i += 5) {
    const batch = recent.slice(i, i + 5);
    const pages = await Promise.all(batch.map((id) => rcGet('/projects/' + RC_PROJECT + '/customers/' + encodeURIComponent(id) + '/subscriptions?limit=100').catch(() => null)));
    pages.forEach((page, j) => {
      if (!page) return;
      const c = out[batch[j]];
      (page.items || []).forEach((s) => {
        if (String(s.environment || '').toLowerCase() === 'sandbox') return;
        const gross = (s.total_revenue_in_usd && s.total_revenue_in_usd.gross) || 0;
        const starts = toMs(s.starts_at), ends = toMs(s.current_period_ends_at);
        c.spent += gross; c.ghost = false;
        c.plan = products[s.product_id] || s.product_id || c.plan;
        if (starts && (!c.firstPurchase || starts < c.firstPurchase.getTime())) c.firstPurchase = new Date(starts);
        if (s.status === 'trialing') {
          c.trialStart = starts ? new Date(starts) : c.trialStart;
          c.trialEnd = ends ? new Date(ends) : c.trialEnd;
          c.status = s.auto_renewal_status === 'will_not_renew' ? 'cancelled_trial' : 'free_trial';
          if (c.status === 'cancelled_trial') c.trialOptOut = new Date();
        } else if (s.status === 'active' || s.status === 'in_grace_period' || s.status === 'in_billing_retry') c.status = 'active';
        else if (!c.status) c.status = 'expired';
      });
      c.spent = Math.round(c.spent * 100) / 100;
    });
  }
  return out;
}
function mergeHistory(rc, history) {
  const d = (v) => (v ? new Date(v) : null);
  history.forEach((h) => {
    const c = rc[h[0]] || (rc[h[0]] = { id: h[0], anon: h[0].indexOf('$RCAnonymousID') === 0, firstSeen: null, spent: 0, ghost: false });
    if (h[1]) c.trialStart = d(h[1]); if (h[2]) c.trialEnd = d(h[2]); if (h[3]) c.trialOptOut = d(h[3]); if (h[4]) c.firstPurchase = d(h[4]);
    c.ghost = false; c.spent = Math.max(c.spent || 0, h[5] || 0); c.plan = c.plan || h[6] || null; c.status = c.status || h[7] || null;
  });
  return rc;
}

// ---------- Subscription events (Supabase) override RevenueCat's live snapshot ----------
// RevenueCat only reports a trial while it is running, so once a trial ends its start date was lost
// and every finished sprint trial dropped out of the counts. The webhook log in Supabase keeps every
// event forever, so trials, cancels, first payment, refunds, plan and status are rebuilt from it.
async function fetchEvents() {
  return sbGet('subscription_events?select=user_id,type,price,usd:raw->event->>price,usd2:raw->>price,period_type,product_id,created_at,' +
    'app_uid:raw->event->>app_user_id,exp:raw->event->>expiration_at_ms,exp2:raw->>expiration_at_ms,reason:raw->event->>cancel_reason' +
    '&environment=eq.PRODUCTION&order=created_at.asc');
}
function overlayEvents(rc, events) {
  const by = {};
  // Deleted accounts lose their user_id, so fall back to the store's app_user_id to keep their payments.
  events.forEach((e) => { const id = e.user_id || e.app_uid; if (id) (by[id] = by[id] || []).push(e); });
  const now = Date.now();
  Object.keys(by).forEach((uid) => {
    const evs = by[uid];
    const c = rc[uid] || (rc[uid] = { id: uid, anon: false, firstSeen: new Date(evs[0].created_at), spent: 0 });
    let trialStart = null, trialEnd = null, optOut = null, firstPurchase = null, spent = 0, plan = null, lastPrice = 0;
    let paidExp = 0, refunded = false, lastType = null;
    const payments = [];
    evs.forEach((e) => {
      const t = Date.parse(e.created_at), price = Number(e.usd != null ? e.usd : e.usd2 != null ? e.usd2 : e.price) || 0; // USD, not the local currency
      const exp = Number(e.exp || e.exp2) || null;
      lastType = e.type;
      if (e.type === 'INITIAL_PURCHASE' && e.period_type === 'TRIAL' && !trialStart) { trialStart = t; trialEnd = exp || t + 14 * 864e5; }
      if (e.type === 'CANCELLATION' && e.period_type === 'TRIAL' && trialStart && !optOut && e.reason !== 'BILLING_ERROR') optOut = t;
      if (e.type === 'UNCANCELLATION' && e.period_type === 'TRIAL') optOut = null;
      if (price !== 0) payments.push([t, Math.round(price * 100) / 100, e.product_id || null]);
      if (price > 0) { spent += price; lastPrice = price; plan = e.product_id || plan; if (!firstPurchase) firstPurchase = t; refunded = false; }
      if (price < 0) { spent += price; refunded = true; }
      if (e.period_type === 'NORMAL' && exp && exp > paidExp) paidExp = exp;
    });
    let status;
    if (refunded) status = 'refunded';
    else if (spent > 0 && paidExp > now && lastType !== 'EXPIRATION') status = 'active';
    else if (trialStart && trialEnd > now && lastType !== 'EXPIRATION') status = optOut ? 'cancelled_trial' : 'free_trial';
    else status = 'expired';
    Object.assign(c, { trialStart: trialStart ? new Date(trialStart) : null, trialEnd: trialEnd ? new Date(trialEnd) : null,
      trialOptOut: optOut ? new Date(optOut) : null, firstPurchase: firstPurchase ? new Date(firstPurchase) : null,
      spent: Math.max(0, Math.round(spent * 100) / 100), plan: plan || c.plan || null, lastPrice, status, payments, ghost: false, fromEvents: true });
  });
  // The event log starts Sep 24, 2026. A RevenueCat customer with a trial or purchase after that but no events of
  // its own is a second ID (usually an anonymous one) for someone already counted above, so it must not count twice.
  const logStart = events.length ? Date.parse(events[0].created_at) : Infinity;
  Object.keys(rc).forEach((id) => {
    const c = rc[id]; if (c.fromEvents) return;
    const ts = c.trialStart ? new Date(c.trialStart).getTime() : 0, fp = c.firstPurchase ? new Date(c.firstPurchase).getTime() : 0;
    if (ts >= logStart) { c.trialStart = null; c.trialEnd = null; c.trialOptOut = null; }
    if (fp >= logStart) { c.spent = 0; c.firstPurchase = null; c.status = null; }
  });
  return rc;
}

// ---------- objections + Claude summary ----------
async function insightFor(wk) {
  if (!wk.length) return null;
  const sig = wk.length + ':' + wk[wk.length - 1].at;
  let prev = null;
  try { const r = await sbGet('hq_store?select=value&key=eq.insight'); prev = r[0] && r[0].value; } catch (e) {}
  if (prev && prev.sig === sig) return prev.text;
  if (!env.ANTHROPIC_API_KEY) return prev ? prev.text : null;
  const prompt = 'FaceCard is an iPhone skincare app that athletes sell in person to college students: a face scan, then a 14-day free trial, then $69.99 a year. ' +
    'Below are objections the athletes could not handle this week, each with its category. Write one or two plain sentences for the team: the main pattern, ' +
    'and the one thing training should teach them to say. No names, no quotes, no lists, no preamble.\n\n' + wk.map((o) => '- [' + o.cat + '] ' + o.text).join('\n');
  const res = await fetch('https://api.anthropic.com/v1/messages', { method: 'POST',
    headers: { 'content-type': 'application/json', 'x-api-key': env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01' },
    body: JSON.stringify({ model: env.ANTHROPIC_MODEL || 'claude-haiku-4-5', max_tokens: 200, messages: [{ role: 'user', content: prompt }] }) });
  if (!res.ok) { console.log('Claude returned ' + res.status + ': ' + (await res.text()).slice(0, 200)); return prev ? prev.text : null; }
  const text = ((await res.json()).content || []).map((b) => b.text || '').join('').trim();
  if (!text) return prev ? prev.text : null;
  await sbUpsert('hq_store', { key: 'insight', value: { sig, text, at: new Date().toISOString() }, updated_at: new Date().toISOString() }, 'key');
  return text;
}

// ---------- content (videos pasted on the Content tab) ----------
// Links live in Supabase table hq_content_links (the page inserts them with the anon key).
// Numbers come from public pages via Apify (secret APIFY_TOKEN). No platform developer accounts.
// A full pull runs every 6 hours; a newly pasted link is looked up on the next 30-minute run.
// Results are kept in hq_store (key 'content') so each video builds a history of snapshots.
const CONTENT_EVERY_MS = 6 * 3600e3 - 10 * 60e3;
const OWN = { instagram: ['facecard.skin'], tiktok: ['facecard.skin'], youtube: ['facecard_skin'] };
async function apify(actor, input) {
  const url = 'https://api.apify.com/v2/acts/' + actor + '/run-sync-get-dataset-items?timeout=280&token=' + encodeURIComponent(env.APIFY_TOKEN);
  const res = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(input) });
  if (!res.ok) throw new Error(actor + ' ' + res.status + ': ' + (await res.text()).slice(0, 200));
  const items = await res.json();
  return Array.isArray(items) ? items : [];
}
const n0 = (v) => (typeof v === 'number' && isFinite(v) ? v : Number(v) || 0);
async function pullInstagram(links) {
  const out = {};
  if (!links.length) return out;
  const items = await apify('apify~instagram-scraper', { directUrls: links.map((l) => l.url), resultsType: 'posts', resultsLimit: 1, addParentData: false });
  items.forEach((it) => {
    const code = it.shortCode || ((it.url || '').match(/\/(?:p|reel|reels|tv)\/([\w-]+)/) || [])[1];
    if (!code || it.error) return;
    out[code] = { handle: it.ownerUsername || '', title: (it.caption || '').split('\n')[0].slice(0, 120), thumb: it.displayUrl || '',
      postedAt: it.timestamp || null,
      m: { views: n0(it.videoPlayCount || it.videoViewCount), likes: Math.max(0, n0(it.likesCount)), comments: n0(it.commentsCount), shares: n0(it.sharesCount || it.reshareCount), saves: 0 } };
  });
  return out;
}
async function pullTikTok(links) {
  const out = {};
  if (!links.length) return out;
  const items = await apify('clockworks~tiktok-scraper', { postURLs: links.map((l) => l.url), resultsPerPage: 1, shouldDownloadVideos: false, shouldDownloadCovers: false, shouldDownloadSubtitles: false, shouldDownloadSlideshowImages: false });
  items.forEach((it) => {
    const id = String(it.id || ((it.webVideoUrl || '').match(/\/(\d{8,})/) || [])[1] || '');
    if (!id) return;
    const a = it.authorMeta || {};
    out[id] = { handle: a.name || a.uniqueId || '', title: (it.text || '').split('\n')[0].slice(0, 120), thumb: (it.videoMeta && it.videoMeta.coverUrl) || '',
      postedAt: it.createTimeISO || (it.createTime ? new Date(it.createTime * 1000).toISOString() : null),
      m: { views: n0(it.playCount), likes: n0(it.diggCount), comments: n0(it.commentCount), shares: n0(it.shareCount), saves: n0(it.collectCount) } };
  });
  return out;
}
async function pullYouTube(links) {
  const out = {};
  if (!links.length) return out;
  const items = await apify('streamers~youtube-scraper', { startUrls: links.map((l) => ({ url: l.url })), maxResults: 1, maxResultsShorts: 1 });
  items.forEach((it) => {
    const id = it.id || ((it.url || '').match(/(?:shorts\/|v=|youtu\.be\/)([\w-]{6,})/) || [])[1];
    if (!id) return;
    out[id] = { handle: (it.channelUsername || it.channelName || '').replace(/^@/, ''), title: (it.title || '').slice(0, 120), thumb: it.thumbnailUrl || ('https://i.ytimg.com/vi/' + id + '/hqdefault.jpg'),
      postedAt: it.date || null,
      m: { views: n0(it.viewCount), likes: n0(it.likes), comments: n0(it.commentsCount), shares: 0, saves: 0 } };
  });
  return out;
}
async function pullFollowers(prev) {
  const f = Object.assign({ instagram: 0, tiktok: 0, youtube: 0 }, prev || {});
  try {
    if (OWN.instagram.length) {
      const items = await apify('apify~instagram-profile-scraper', { usernames: OWN.instagram });
      const t = items.reduce((s, it) => s + n0(it.followersCount), 0); if (t) f.instagram = t;
    }
  } catch (e) { console.log('IG followers: ' + e.message); }
  try {
    if (OWN.tiktok.length) {
      const items = await apify('clockworks~tiktok-scraper', { profiles: OWN.tiktok, resultsPerPage: 1, shouldDownloadVideos: false, shouldDownloadCovers: false });
      const seen = {}; let t = 0;
      items.forEach((it) => { const a = it.authorMeta || {}; const k = (a.name || '').toLowerCase(); if (k && !seen[k]) { seen[k] = 1; t += n0(a.fans); } });
      if (t) f.tiktok = t;
    }
  } catch (e) { console.log('TT followers: ' + e.message); }
  try {
    if (OWN.youtube.length) {
      let t = 0, got = false;
      for (const h of OWN.youtube) {
        const items = await apify('streamers~youtube-scraper', { startUrls: [{ url: 'https://www.youtube.com/@' + h }], maxResults: 1, maxResultsShorts: 1, maxResultStreams: 0 });
        const it = items.find((x) => x.numberOfSubscribers != null || x.channelSubscriberCount != null);
        if (it) { got = true; t += n0(it.numberOfSubscribers != null ? it.numberOfSubscribers : it.channelSubscriberCount); }
      }
      if (got) f.youtube = t;
    }
  } catch (e) { console.log('YT followers: ' + e.message); }
  return f;
}
function ownerCode(handle, FC) {
  const h = String(handle || '').toLowerCase().replace(/^@/, '');
  if (!h) return null;
  if (OWN.instagram.concat(OWN.tiktok, OWN.youtube).indexOf(h) >= 0) return 'FACECARD';
  const a = (FC.CONFIG.roster || []).filter((r) => [r.ig, r.tt, r.yt].some((x) => x && String(x).toLowerCase().replace(/^@/, '') === h))[0];
  return a ? a.code : '@' + h;
}
async function fetchContent(FC, warn) {
  let links = [];
  try { links = await sbGet('hq_content_links?select=url,platform,vid,added_at&order=added_at.asc'); }
  catch (e) { console.log('Content links: ' + e.message); }
  let prev = null;
  try { const r = await sbGet('hq_store?select=value&key=eq.content'); prev = r[0] && r[0].value; } catch (e) {}
  prev = prev || { updated: null, lastPull: null, followers: {}, videos: [] };
  const byKey = {}; (prev.videos || []).forEach((v) => { byKey[v.platform + ':' + v.vid] = v; });
  const videos = links.map((l) => byKey[l.platform + ':' + l.vid] || { id: l.platform + '-' + l.vid, url: l.url, platform: l.platform, vid: l.vid, handle: '', creator: null, title: '', thumb: '', posted: FC.day(new Date(l.added_at), FC.CONFIG.tz), snaps: [] });
  const due = !prev.lastPull || Date.now() - Date.parse(prev.lastPull) >= CONTENT_EVERY_MS;
  const fresh = videos.filter((v) => !v.snaps.length);
  const want = due ? videos : fresh;
  let pulled = false;
  if (!env.APIFY_TOKEN) { if (videos.length) console.log('Content: APIFY_TOKEN secret not set, video numbers not pulled.'); }
  else if (want.length || (due && !videos.length)) {
    const by = (p) => want.filter((v) => v.platform === p);
    const res = {};
    await Promise.all([['instagram', pullInstagram], ['tiktok', pullTikTok], ['youtube', pullYouTube]].map(async ([p, fn]) => {
      try { res[p] = await fn(by(p)); } catch (e) { res[p] = {}; console.log('Content ' + p + ': ' + e.message); }
    }));
    const at = new Date().toISOString();
    want.forEach((v) => {
      const r = (res[v.platform] || {})[v.vid];
      if (!r) return;
      if (r.handle) v.handle = r.handle;
      v.creator = ownerCode(v.handle, FC) || v.creator;
      if (r.title) v.title = r.title;
      if (r.thumb) v.thumb = r.thumb;
      if (r.postedAt) v.posted = FC.day(new Date(r.postedAt), FC.CONFIG.tz);
      v.snaps.push(Object.assign({ at }, r.m));
      if (v.snaps.length > 400) v.snaps = v.snaps.slice(-400);
    });
    // roster handles can be added after a video was first pulled; re-match every run
    videos.forEach((v) => { if (v.handle) v.creator = ownerCode(v.handle, FC) || v.creator; });
    if (due) { prev.followers = await pullFollowers(prev.followers); prev.lastPull = at; }
    pulled = true;
  }
  const content = { updated: pulled ? new Date().toISOString() : prev.updated, lastPull: prev.lastPull, followers: prev.followers || {}, videos };
  // The live page (facecard_site hq.html) reads `snapshots`, top-level totals and `owner`; keep `snaps`/`creator` for the bundled page.
  const shown = Object.assign({}, content, { videos: videos.filter((v) => v.snaps.length).map((v) => {
    const last = v.snaps[v.snaps.length - 1] || {};
    return Object.assign({}, v, { snapshots: v.snaps, views: last.views || 0, likes: last.likes || 0, comments: last.comments || 0, shares: last.shares || 0, saves: last.saves || 0,
      owner: !v.creator || v.creator === 'FACECARD' ? 'FaceCard' : v.creator });
  }) });
  if (pulled || videos.length !== (prev.videos || []).length) {
    try { await sbUpsert('hq_store', { key: 'content', value: content, updated_at: new Date().toISOString() }, 'key'); }
    catch (e) { console.log('Content save: ' + e.message); }
  }
  return shown;
}

// Page tweaks applied on top of the encrypted page (so small changes don't need a new bundle.enc).
function patchUI(html) {
  const swaps = [
    ["'<p class=\"insight\">' + esc(insight || fallbackInsight(wk, cats, counts)) + '</p>' +",
     "wk.slice().reverse().slice(0, 6).map(function (o) { return '<div class=\"quote\" style=\"font-size:15px;color:var(--ink)\">' + esc(o.text) + '<small>' + esc(o.name || 'Someone') + ' \u00b7 ' + esc(o.cat) + ' \u00b7 ' + new Date(o.at).toLocaleDateString('en-US', { month: 'short', day: 'numeric' }) + '</small></div>'; }).join('') +"],
    // Nov 26, 2026: FC TV matches the new HQ (no Sprint tab; season standings for the calendar month by paying users, ties by trial→paid;
    // top numbers = downloads, trials, paying, revenue, download→paid)
    ["function tvShow(c) {\n    return c.live ? esc(c.s.name) + '<small>Day ' + c.dayN + ' of ' + c.days + ' · ' + esc(c.s.city) + '</small>'\n      : c.toGo > 0 ? esc(c.s.name) + '<small>Starts in ' + c.toGo + ' day' + (c.toGo === 1 ? '' : 's') + ' · ' + fday(c.s.start) + '–' + fday(c.s.end) + '</small>'\n      : 'FaceCard HQ<small>' + esc(c.s.name) + ' wrapped ' + fday(c.s.end) + '</small>';\n  }",
     "function tvShow(c) {\n    return 'FaceCard HQ<small>Season · ' + new Date(tvToday() + 'T12:00:00Z').toLocaleDateString('en-US', { month: 'long', timeZone: 'UTC' }) + '</small>';\n  }"],
    ["function tvTotals(c) {\n    var a = c.all;\n    return [['DOWNLOADS', a.downloads], ['TRIALS', a.trials], ['PAYING', a.paid]].map(function (x) { return '<div><b>' + num(x[1]) + '</b><span>' + x[0] + '</span></div>'; }).join('') + '<small>ALL TIME</small>';\n  }",
     "function tvTotals(c) {\n    var a = c.all, rev = 0;\n    Object.keys(raw.rc || {}).forEach(function (k) { var r = raw.rc[k]; ((r && r.payments) || []).forEach(function (x) { rev += Number(x[1]) || 0; }); });\n    return [['DOWNLOADS', num(a.downloads)], ['TRIALS', num(a.trials)], ['PAYING', num(a.paid)], ['REVENUE', money(Math.round(rev * 100) / 100)], ['DOWNLOAD → PAID', pct(a.downloads ? a.paid / a.downloads : 0)]].map(function (x) { return '<div><b>' + x[1] + '</b><span>' + x[0] + '</span></div>'; }).join('') + '<small>ALL TIME</small>';\n  }"],
    [".tvtot b{font:900 36px/1 var(--display);",
     ".tvtot b{font:900 28px/1 var(--display);"],
    [".tvtot div{display:flex;align-items:baseline;gap:10px;background:#141413;border:1px solid #2B2B2A;border-radius:10px;padding:10px 18px}",
     ".tvtot div{display:flex;align-items:baseline;gap:8px;background:#141413;border:1px solid #2B2B2A;border-radius:10px;padding:10px 14px}"],
    [".tvtot span{font:800 14px/1 var(--display);letter-spacing:.16em;",
     ".tvtot span{font:800 12px/1 var(--display);letter-spacing:.12em;"],
    ["    var rows = (c.board.length ? c.board : c.S.board).slice(0, 6);",
     "    var rows = FC.athleteTotals(people, cfg, tvToday().slice(0, 8) + '01', null).filter(function (a) { return a.paid || a.trials; }).map(function (a) { a.conv = a.trials ? a.paid / a.trials : 0; return a; }).sort(function (x, y) { return (y.paid - x.paid) || (y.conv - x.conv); }).slice(0, 6);"],
    ["'<div class=\"tvsg\">STANDINGS<span>' + esc((c.live || c.toGo <= 0 ? c.s.name : 'Season').toUpperCase()) + '</span></div><h3>' + (c.live || c.toGo <= 0 ? esc(c.s.name) : 'The leaderboard') + '</h3>'",
     "'<div class=\"tvsg\">STANDINGS<span>' + new Date(tvToday() + 'T12:00:00Z').toLocaleDateString('en-US', { month: 'long', timeZone: 'UTC' }).toUpperCase() + '</span></div><h3>Season standings</h3>'"],
    ["    'Other': 'Log it under Stumped? on the Sprint tab. The most common ones become tomorrow’s role-play.'",
     "    'Other': 'Log it in the Stumped? form on the Scoreboard. The most common ones become tomorrow’s role-play.'"],
    ["    'Price': 'Free for 14 days, then $69.99 a year: about $1.35 a week. Show her where to cancel before she decides.',",
     "    'Price': 'Free for 14 days, then $69 a year: about $1.33 a week. Show her where to cancel before she decides.',"],
  ];
  swaps.forEach(([a, b]) => { if (html.includes(a)) html = html.replace(a, b); });
  return html;
}

// ---------- main ----------
(async () => {
  for (const k of ['HQ_PASSWORD', 'SUPABASE_URL', 'SUPABASE_SERVICE_KEY']) if (!env[k]) throw new Error('Missing secret ' + k);
  const bundle = await open(fs.readFileSync(__dirname + '/bundle.enc', 'utf8'), env.HQ_PASSWORD);
  const mod = { exports: {} };
  new Function('module', 'exports', bundle.core)(mod, mod.exports);
  const FC = mod.exports;

  const warn = [];
  // The roster lives in Supabase (table reps): a new creator is one row there, no new bundle.enc.
  // A row overrides the bundle's entry with the same code; blanks keep the bundle's value.
  try {
    // Creators have their own tab, so only street reps make the roster. Until the creators migration is applied
    // the reps table has no kind column and the first request fails: then everyone is a rep, as before.
    const repCols = 'reps?select=code,name,active,team,city,role,is_lead,instagram,tiktok,youtube&order=created_at.asc';
    const reps = await sbGet(repCols + '&kind=eq.rep').catch(() => sbGet(repCols));
    const byCode = {}; (FC.CONFIG.roster || []).forEach((r) => { byCode[r.code] = r; });
    const roster = [];
    reps.forEach((r) => {
      if (!r.code) return;
      const old = byCode[r.code] || {}; delete byCode[r.code];
      if (r.active === false || r.code === 'TEST') return;
      roster.push(Object.assign({}, old, { code: r.code, name: r.name || old.name || r.code, city: r.city || old.city || '', role: r.role || old.role || 'Athlete',
        lead: !!(r.is_lead || old.lead), team: r.team || old.team || null, ig: r.instagram || old.ig || '', tt: r.tiktok || old.tt || '', yt: r.youtube || old.yt || '' }));
    });
    Object.keys(byCode).forEach((k) => roster.push(byCode[k])); // codes only the bundle knows stay as they are
    if (roster.length) FC.CONFIG.roster = roster;
  } catch (e) { warn.push('Reps: ' + e.message); }
  // Config overrides without a new bundle.enc: upsert hq_store {key: 'config', value: {...}}.
  try {
    const r = await sbGet('hq_store?select=value&key=eq.config');
    if (r[0] && r[0].value && typeof r[0].value === 'object') Object.assign(FC.CONFIG, r[0].value);
  } catch (e) {}
  let sb = { users: {}, excluded: {}, rows: 0 };
  try { sb = FC.sanitize(FC.fromSupabase(await fetchSupabaseRows())); } catch (e) { warn.push('Supabase: ' + e.message); }
  let rc = {};
  if (env.REVENUECAT_API_KEY) { try { rc = await fetchRevenueCat(FC); } catch (e) { warn.push('RevenueCat: ' + e.message); } }
  else warn.push('RevenueCat key is not set yet.');
  rc = mergeHistory(rc, bundle.history);
  try { rc = overlayEvents(rc, await fetchEvents()); } catch (e) { warn.push('Events: ' + e.message); }
  // Rep memory: every account's rep code is saved in hq_store (key 'rep_memory') on each run. Deleting an account
  // wipes its Supabase profile, so without this its trials and payments lose their rep. Accounts in the memory that
  // no longer have a profile are added back as deleted accounts credited to the original rep.
  try {
    const mem = ((await sbGet('hq_store?select=value&key=eq.rep_memory'))[0] || {}).value || {};
    Object.keys(sb.users || {}).forEach((id) => { const u = sb.users[id]; if (u && u.rep) mem[id] = u.rep; });
    await sbUpsert('hq_store', { key: 'rep_memory', value: mem, updated_at: new Date().toISOString() }, 'key');
    sb.users = sb.users || {};
    Object.keys(mem).forEach((id) => {
      if (sb.users[id] || !rc[id]) return;
      sb.users[id] = { rep: mem[id], signup: rc[id].firstSeen || null, method: '', name: '', deleted: true };
    });
  } catch (e) { warn.push('Rep memory: ' + e.message); }

  const all = await sbGet('hq_objections?select=created_at,name,cat,text&order=created_at.asc');
  const cut30 = Date.now() - 30 * 864e5, cut7 = Date.now() - 7 * 864e5;
  const objections = all.map((o) => ({ at: o.created_at, name: o.name || '', cat: o.cat || 'Other', text: o.text })).filter((o) => Date.parse(o.at) >= cut30);
  let insight = null;
  try { insight = await insightFor(objections.filter((o) => Date.parse(o.at) >= cut7)); } catch (e) { console.log('Summary: ' + e.message); }

  let content = null;
  try { content = await fetchContent(FC, warn); } catch (e) { console.log('Content: ' + e.message); }

  // Taps on facecard.tech/go/<CODE> (the website logs them into link_clicks; link previews and crawlers are not counted).
  let links = null;
  try {
    const [counts, daily] = await Promise.all([sbGet('link_click_counts?select=*'), sbGet('link_click_daily?select=*&order=day.asc')]);
    links = { counts, daily };
  } catch (e) { console.log('Link clicks: ' + e.message); }
  // Per rep: sign-ups, trials and paying users split by how the code arrived
  // ('typed' in person, 'link' pasted from the creator's go link, 'prompt').
  let sources = null;
  try { sources = await sbGet('report_rep_sources?select=*'); } catch (e) { console.log('Rep sources: ' + e.message); }

  // Creators: per creator, the funnel from link tap to refund and what they have earned and been paid
  // (15% of our proceeds from a customer's first payment, final after the hold; see the app repo's creators migration).
  let creators = null;
  try {
    const [results, settings] = await Promise.all([sbGet('report_creator_results?select=*'), sbGet('creator_pay_settings?select=default_rate,hold_days')]);
    creators = { results, settings: settings[0] || null };
  } catch (e) { console.log('Creators: ' + e.message); }

  const label = 'Updated ' + new Intl.DateTimeFormat('en-US', { timeZone: 'America/New_York', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }).format(new Date()) + ' ET';
  const data = { sb, rc, meta: { label, warn: warn.join(' '), at: new Date().toISOString() }, objections, insight, cfg: FC.CONFIG, content, links, sources, creators };
  const blob = await seal({ html: patchUI(bundle.ui), data }, env.HQ_PASSWORD);
  await sbUpsert('hq_public', { id: 1, blob, updated_at: new Date().toISOString() }, 'id');
  const n = Object.keys(sb.users || {}).length;
  console.log(label + ' | supabase users ' + n + ' | revenuecat customers ' + Object.keys(rc).length + ' | objections ' + objections.length + ' | videos ' + (content ? content.videos.length : 0) + ' | roster ' + (FC.CONFIG.roster || []).length + ' | link codes ' + (links ? links.counts.length : 0) + ' | creators ' + (creators ? creators.results.length : 0) + (warn.length ? ' | WARN ' + warn.join(' ') : ''));
  if (warn.length && !n) process.exit(1);
})().catch((e) => { console.error(e.message); process.exit(1); });
