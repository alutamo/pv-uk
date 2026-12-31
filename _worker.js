export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const pathname = url.pathname.replace(/\/$/, '') || '/';
    const userAgent = (request.headers.get('user-agent') || '').toLowerCase();
    const cf = request.cf || {};

    if (pathname.match(/\.(png|jpe?g|webp|gif|svg|ico|css|js|woff2?|ttf|eot|json|txt)$/i)) {
      return env.ASSETS ? env.ASSETS.fetch(request) : fetch(request);
    }

    if (pathname === '/blog' || pathname === '/blog.html') {
      return serveFile('/blog.html', request, env);
    }

    const isOfferRoute = pathname === '/' || pathname === '/index.html';
    const isGoRoute = pathname === '/go';

    if (!isOfferRoute && !isGoRoute) {
      return serveFile('/blog.html', request, env);
    }

    const decision = await evaluateAccess(request, url, userAgent, cf, env, ctx);

    if (!decision.allow) {
      return serveFile('/blog.html', request, env, decision.setCookieHeader);
    }

    const isRealHit = request.method === 'GET' && !decision.isPreview;
    const metaTrack = isRealHit ? resolveMetaCookies(request, url) : { fbp: '', fbc: '', setCookies: [] };
    const cookiesToSet = [];
    if (decision.setCookieHeader) cookiesToSet.push(decision.setCookieHeader);
    for (const c of metaTrack.setCookies) cookiesToSet.push(c);

    if (isGoRoute) {
      if (isRealHit && env && env.META_PIXEL_ID && env.META_CAPI_TOKEN) {
        const icTask = sendMetaEvent('InitiateCheckout', request, url, env, metaTrack, cf, decision.visitorId || '');
        scheduleBg(ctx, icTask);
      }
      return handleCheckoutRotation(url, env, cookiesToSet, metaTrack, decision.visitorId || '');
    }

    if (isRealHit && env && env.META_PIXEL_ID && env.META_CAPI_TOKEN) {
      const pvTask = sendMetaEvent('PageView', request, url, env, metaTrack, cf, decision.visitorId || '');
      scheduleBg(ctx, pvTask);
    }

    return serveFile('/index.html', request, env, cookiesToSet);
  }
};

function isOfferActive(env) {
  const raw = String((env && env.OFFER_ACTIVE) || '').trim().toLowerCase();
  return raw === 'true' || raw === '1' || raw === 'on' || raw === 'yes';
}

function getClientIp(request) {
  return String(
    request.headers.get('cf-connecting-ip') ||
    request.headers.get('x-forwarded-for') ||
    ''
  ).split(',')[0].trim();
}

function getCookie(request, name) {
  const raw = request.headers.get('cookie') || '';
  if (!raw) return '';
  const parts = raw.split(';');
  for (let i = 0; i < parts.length; i++) {
    const item = parts[i].trim();
    if (item.startsWith(name + '=')) {
      return item.slice(name.length + 1);
    }
  }
  return '';
}

function bytesToHex(buffer) {
  const bytes = new Uint8Array(buffer);
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

function base64UrlEncode(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlDecode(str) {
  try {
    let b64 = str.replace(/-/g, '+').replace(/_/g, '/');
    while (b64.length % 4) b64 += '=';
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder().decode(bytes);
  } catch (e) {
    return null;
  }
}

async function sha256Hex(input) {
  const data = new TextEncoder().encode(String(input || ''));
  const digest = await crypto.subtle.digest('SHA-256', data);
  return bytesToHex(digest);
}

function getSessionSecret(env) {
  return String(
    (env && env.SESSION_SECRET) ||
    (env && env.SUPABASE_SERVICE_KEY) ||
    (env && env.PREVIEW_KEY) ||
    'pv-default-hmac-key-2026'
  );
}

async function hmacSignHex(secret, message) {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(message));
  return bytesToHex(sig).slice(0, 32);
}

function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function buildDeviceFingerprint(request, userAgent) {
  let osFamily = 'other';
  if (/iphone|ipad|ipod/i.test(userAgent)) osFamily = 'ios';
  else if (/android/i.test(userAgent)) osFamily = 'android';
  else if (/windows/i.test(userAgent)) osFamily = 'windows';
  else if (/mac os x|macintosh/i.test(userAgent)) osFamily = 'macos';

  let formFactor = 'mobile';
  if (/ipad|tablet/i.test(userAgent)) formFactor = 'tablet';
  else if (!/mobile|iphone|ipod|android|fban|fbav|instagram|fb_iab/i.test(userAgent)) formFactor = 'desktop';

  const acceptLang = (request.headers.get('accept-language') || '').toLowerCase();
  const primaryLang = (acceptLang.split(',')[0] || '').split(';')[0].split('-')[0].trim() || 'und';

  const fullHash = await sha256Hex(`${osFamily}|${formFactor}|${primaryLang}`);
  return fullHash.slice(0, 24);
}

function getTtlDays(env) {
  const n = parseInt(String((env && env.VERIFIED_TTL_DAYS) || '5'), 10);
  if (isNaN(n) || n < 1) return 5;
  return Math.min(n, 180);
}

async function createVisitorCookie(visitorId, deviceFp, expSec, env) {
  const cookiePersistSec = 90 * 86400;
  const payloadStr = base64UrlEncode(JSON.stringify({ v: visitorId, fp: deviceFp, exp: expSec }));
  const sig = await hmacSignHex(getSessionSecret(env), payloadStr);
  return `__v_ok=${payloadStr}.${sig}; Path=/; Max-Age=${cookiePersistSec}; HttpOnly; Secure; SameSite=Lax`;
}

async function inspectVisitorCookie(request, expectedFp, env) {
  const raw = getCookie(request, '__v_ok');
  if (!raw || !raw.includes('.')) return { state: 'none' };
  const dotIdx = raw.lastIndexOf('.');
  const payloadStr = raw.slice(0, dotIdx);
  const sig = raw.slice(dotIdx + 1);
  if (!payloadStr || !sig) return { state: 'invalid' };

  const expectedSig = await hmacSignHex(getSessionSecret(env), payloadStr);
  if (!timingSafeEqualStr(sig, expectedSig)) return { state: 'invalid' };

  const decoded = base64UrlDecode(payloadStr);
  if (!decoded) return { state: 'invalid' };
  try {
    const parsed = JSON.parse(decoded);
    if (!parsed || !parsed.v || !parsed.fp || !parsed.exp) return { state: 'invalid' };
    if (parsed.fp !== expectedFp) return { state: 'invalid' };
    const nowSec = Math.floor(Date.now() / 1000);
    if (parsed.exp <= nowSec) {
      return { state: 'expired', data: parsed };
    }
    return { state: 'valid', data: parsed };
  } catch (e) {
    return { state: 'invalid' };
  }
}

function getSupabaseConfig(env) {
  const url = String((env && env.SUPABASE_URL) || '').trim().replace(/\/+$/, '');
  const key = String((env && env.SUPABASE_SERVICE_KEY) || '').trim();
  if (!url || !key) return null;
  return { url, key };
}

async function fetchVisitorFromSupabase(lookupKey, env) {
  const sb = getSupabaseConfig(env);
  if (!sb || !lookupKey) return null;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 800);
  try {
    const endpoint = `${sb.url}/rest/v1/verified_visitors?lookup_key=eq.${encodeURIComponent(lookupKey)}&select=visitor_id,is_blocked,expires_at&limit=1`;
    const res = await fetch(endpoint, {
      method: 'GET',
      headers: {
        'apikey': sb.key,
        'Authorization': `Bearer ${sb.key}`,
        'Accept': 'application/json'
      },
      signal: controller.signal
    });
    if (!res.ok) return null;
    const rows = await res.json();
    if (Array.isArray(rows) && rows.length > 0 && rows[0] && rows[0].visitor_id) {
      return rows[0];
    }
    return null;
  } catch (e) {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function saveVerifiedVisitorToSupabase(record, env) {
  const sb = getSupabaseConfig(env);
  if (!sb) return;
  try {
    await fetch(`${sb.url}/rest/v1/rpc/upsert_verified_visitor`, {
      method: 'POST',
      headers: {
        'apikey': sb.key,
        'Authorization': `Bearer ${sb.key}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        p_lookup_key: record.lookupKey,
        p_visitor_id: record.visitorId,
        p_ip: record.ip,
        p_device_fp: record.deviceFp,
        p_country: record.country || null,
        p_asn: record.asn || null,
        p_as_org: record.asOrg || null,
        p_user_agent: record.userAgent || null,
        p_utm_source: record.utmSource || null,
        p_utm_campaign: record.utmCampaign || null,
        p_fbclid: record.fbclid || null,
        p_ttl_days: getTtlDays(env)
      })
    });
  } catch (e) {}
}

function scheduleBg(ctx, promise) {
  if (ctx && typeof ctx.waitUntil === 'function') {
    ctx.waitUntil(promise);
  }
}

async function evaluateAccess(request, url, userAgent, cf, env, ctx) {
  const previewKey = (env && env.PREVIEW_KEY) || 'raposo2026';
  if (url.searchParams.get('preview') === previewKey) {
    return { allow: true, isPreview: true, reason: 'preview' };
  }

  if (!isOfferActive(env)) {
    return { allow: false, isPreview: false, reason: 'offer_inactive' };
  }

  if (isHardBotOrDatacenter(request, userAgent, cf)) {
    return { allow: false, isPreview: false, reason: 'hard_bot' };
  }

  const clientIp = getClientIp(request);
  const deviceFp = await buildDeviceFingerprint(request, userAgent);
  const lookupKey = clientIp ? (await sha256Hex(`${clientIp}|${deviceFp}`)).slice(0, 40) : '';
  const rawUa = (request.headers.get('user-agent') || '').slice(0, 300);
  const utmSource = (url.searchParams.get('utm_source') || '').slice(0, 120);
  const utmCampaign = (url.searchParams.get('utm_campaign') || '').slice(0, 180);
  const fbclid = (url.searchParams.get('fbclid') || '').trim();
  const hasValidFbclid = Boolean(
    fbclid &&
    !fbclid.includes('{{') &&
    !fbclid.includes('}}') &&
    /^[A-Za-z0-9_-]{20,512}$/.test(fbclid) &&
    !/^(.)\1+$/.test(fbclid)
  );

  const cookieCheck = await inspectVisitorCookie(request, deviceFp, env);
  if (cookieCheck.state === 'expired') {
    return { allow: false, isPreview: false, reason: 'expired_cookie' };
  }

  if (cookieCheck.state === 'valid') {
    if (lookupKey) {
      scheduleBg(ctx, saveVerifiedVisitorToSupabase({
        lookupKey,
        visitorId: cookieCheck.data.v,
        ip: clientIp,
        deviceFp,
        country: cf.country || null,
        asn: typeof cf.asn === 'number' ? cf.asn : null,
        asOrg: cf.asOrganization || null,
        userAgent: rawUa,
        utmSource,
        utmCampaign,
        fbclid: hasValidFbclid ? fbclid : ''
      }, env));
    }
    return { allow: true, isPreview: false, reason: 'verified_cookie', visitorId: cookieCheck.data.v };
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (lookupKey) {
    const existingRow = await fetchVisitorFromSupabase(lookupKey, env);
    if (existingRow) {
      const dbExpSec = existingRow.expires_at ? Math.floor(new Date(existingRow.expires_at).getTime() / 1000) : 0;
      if (existingRow.is_blocked || dbExpSec <= nowSec) {
        const expiredCookie = await createVisitorCookie(existingRow.visitor_id, deviceFp, Math.min(dbExpSec || nowSec - 1, nowSec - 1), env);
        return { allow: false, isPreview: false, reason: 'expired_or_blocked_db', setCookieHeader: expiredCookie };
      }
      const setCookieHeader = await createVisitorCookie(existingRow.visitor_id, deviceFp, dbExpSec, env);
      scheduleBg(ctx, saveVerifiedVisitorToSupabase({
        lookupKey,
        visitorId: existingRow.visitor_id,
        ip: clientIp,
        deviceFp,
        country: cf.country || null,
        asn: typeof cf.asn === 'number' ? cf.asn : null,
        asOrg: cf.asOrganization || null,
        userAgent: rawUa,
        utmSource,
        utmCampaign,
        fbclid: hasValidFbclid ? fbclid : ''
      }, env));
      return { allow: true, isPreview: false, reason: 'verified_supabase', setCookieHeader, visitorId: existingRow.visitor_id };
    }
  }

  if (hasValidFbclid) {
    const visitorId = (typeof crypto !== 'undefined' && crypto.randomUUID)
      ? crypto.randomUUID()
      : `${Date.now()}_${Math.random().toString(36).slice(2, 10)}`;
    const firstExpSec = nowSec + (getTtlDays(env) * 86400);
    const setCookieHeader = await createVisitorCookie(visitorId, deviceFp, firstExpSec, env);
    if (lookupKey) {
      scheduleBg(ctx, saveVerifiedVisitorToSupabase({
        lookupKey,
        visitorId,
        ip: clientIp,
        deviceFp,
        country: cf.country || null,
        asn: typeof cf.asn === 'number' ? cf.asn : null,
        asOrg: cf.asOrganization || null,
        userAgent: rawUa,
        utmSource,
        utmCampaign,
        fbclid
      }, env));
    }
    return { allow: true, isPreview: false, reason: 'verified_new', setCookieHeader, visitorId };
  }

  return { allow: false, isPreview: false, reason: 'missing_fbclid' };
}

function isHardBotOrDatacenter(request, userAgent, cf) {
  if (!userAgent || userAgent.length < 20) {
    return true;
  }

  const BOT_PATTERNS = [
    'facebookexternalhit',
    'facebot',
    'facebookcatalog',
    'meta-externalagent',
    'meta-externalads',
    'bytespider',
    'tiktokbot',
    'googlebot',
    'google-inspectiontool',
    'google-safety',
    'adsbot-google',
    'mediapartners-google',
    'headlesschrome',
    'puppeteer',
    'playwright',
    'selenium',
    'phantomjs',
    'cypress',
    'webdriver',
    'python',
    'curl',
    'wget',
    'httpie',
    'postman',
    'node-fetch',
    'axios',
    'go-http-client',
    'ahrefsbot',
    'semrushbot',
    'petalbot',
    'bingbot',
    'yandex',
    'baiduspider',
    'duckduckbot',
    'stripe',
    'stripe-crawler',
    'lighthouse',
    'gtmetrix',
    'pingdom',
    'uptime',
    'slurp',
    'applebot',
    'twitterbot',
    'whatsapp',
    'telegrambot',
    'slackbot',
    'discordbot',
    'linkedinbot',
    'snapchat',
    'pinterest'
  ];

  if (BOT_PATTERNS.some(bot => userAgent.includes(bot))) {
    return true;
  }

  const ASN = cf.asn || 0;
  const BLOCKED_ASNS = [
    32934, 63293, 54115, 16509, 14618, 8987, 15169, 396982,
    19527, 36040, 8075, 8068, 12076, 138699, 396986, 14061,
    62567, 20473, 16276, 63949, 20940, 16625, 51167, 24940,
    31898, 60781, 28753, 45102, 37963, 132203, 45090, 13335,
    54113, 9009, 12876, 19994, 36351
  ];

  if (BLOCKED_ASNS.includes(ASN)) {
    return true;
  }

  const asOrg = String(cf.asOrganization || '').toLowerCase();
  if (asOrg && !asOrg.includes('google fiber')) {
    const CLOUD_ORG_PATTERNS = [
      'amazon',
      'aws',
      'google cloud',
      'google llc',
      'microsoft corporation',
      'microsoft azure',
      'digitalocean',
      'hetzner',
      'ovh',
      'linode',
      'vultr',
      'choopa',
      'oracle',
      'alibaba',
      'tencent',
      'meta platforms',
      'facebook',
      'bytedance',
      'contabo',
      'scaleway',
      'leaseweb',
      'm247',
      'datacamp',
      'cdn77',
      'cloudflare',
      'fastly',
      'akamai technologies',
      'softlayer',
      'rackspace',
      'zenlayer',
      'serverius',
      'worldstream',
      'hostinger',
      'godaddy',
      'ionos'
    ];
    if (CLOUD_ORG_PATTERNS.some(p => asOrg.includes(p))) {
      return true;
    }
  }

  const httpProto = String(cf.httpProtocol || '').toUpperCase();
  if (httpProto === 'HTTP/1.0') {
    return true;
  }

  const isMobileUa = /android|iphone|ipad|ipod|iemobile|opera mini|mobile|fban|fbav|instagram|fb_iab/i.test(userAgent);
  const isDesktopCh = request.headers.get('sec-ch-ua-mobile') === '?0';
  if (!isMobileUa || isDesktopCh) {
    return true;
  }

  const isIosUa = /\b(iphone|ipod)\b/i.test(userAgent);
  if (isIosUa && request.headers.get('sec-ch-ua')) {
    return true;
  }

  const acceptHeader = (request.headers.get('accept') || '').toLowerCase();
  if (acceptHeader && !acceptHeader.includes('text/html') && !acceptHeader.includes('*/*')) {
    return true;
  }

  const fetchDest = (request.headers.get('sec-fetch-dest') || '').toLowerCase();
  if (fetchDest && fetchDest !== 'document' && fetchDest !== 'iframe') {
    return true;
  }

  const acceptLang = request.headers.get('accept-language') || '';
  if (!acceptLang.trim()) {
    return true;
  }

  return false;
}

function parseCheckoutPool(rawPool) {
  if (!rawPool || typeof rawPool !== 'string') return [];
  const entries = [];
  rawPool.split(',').forEach((item) => {
    const trimmed = item.trim();
    if (!trimmed) return;
    const parts = trimmed.split('|');
    const baseUrl = (parts[0] || '').trim();
    const weight = parts.length > 1 ? parseFloat(parts[1]) : 1;
    if (!baseUrl || !/^https?:\/\//i.test(baseUrl)) return;
    if (isNaN(weight) || weight <= 0) return;
    entries.push({ baseUrl, weight });
  });
  return entries;
}

function pickWeightedCheckout(entries) {
  const totalWeight = entries.reduce((sum, item) => sum + item.weight, 0);
  if (totalWeight <= 0) return entries[0];
  let cursor = Math.random() * totalWeight;
  for (const entry of entries) {
    cursor -= entry.weight;
    if (cursor <= 0) return entry;
  }
  return entries[entries.length - 1];
}

function resolveMetaCookies(request, url) {
  const nowMs = Date.now();
  const setCookies = [];

  let fbp = (getCookie(request, '_fbp') || url.searchParams.get('fbp') || '').trim();
  if (!/^fb\.1\.\d{10,16}\.\d{5,20}$/.test(fbp)) {
    const rand = Math.floor(1000000000 + Math.random() * 9000000000);
    fbp = `fb.1.${nowMs}.${rand}`;
    setCookies.push(`_fbp=${fbp}; Path=/; Max-Age=7776000; Secure; SameSite=Lax`);
  }

  let fbc = (getCookie(request, '_fbc') || url.searchParams.get('fbc') || '').trim();
  const fbclid = (url.searchParams.get('fbclid') || '').trim();
  if (fbclid && !fbclid.includes('{{') && /^[A-Za-z0-9_-]{20,512}$/.test(fbclid)) {
    if (!fbc || !fbc.endsWith('.' + fbclid)) {
      fbc = `fb.1.${nowMs}.${fbclid}`;
      setCookies.push(`_fbc=${fbc}; Path=/; Max-Age=7776000; Secure; SameSite=Lax`);
    }
  }

  return { fbp, fbc, setCookies };
}

function normMetaAlpha(val) {
  return String(val || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().replace(/[^a-z]/g, '');
}

function normMetaZip(val) {
  return String(val || '').toLowerCase().replace(/[^a-z0-9]/g, '');
}

function normMetaCountry(val) {
  return String(val || '').trim().toLowerCase().replace(/[^a-z]/g, '').slice(0, 2);
}

function handleCheckoutRotation(url, env, cookiesToSet, metaTrack, visitorId) {
  const pool = parseCheckoutPool(env && env.CHECKOUT_POOL);
  if (pool.length === 0) {
    return new Response('Checkout pool unavailable', {
      status: 503,
      headers: {
        'Content-Type': 'text/plain; charset=UTF-8',
        'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
        'Referrer-Policy': 'no-referrer'
      }
    });
  }

  const previewKey = (env && env.PREVIEW_KEY) || 'raposo2026';
  const isPreview = url.searchParams.get('preview') === previewKey;
  const forcedIndex = parseInt(url.searchParams.get('pool') || '', 10);

  let selected;
  if (isPreview && !isNaN(forcedIndex) && forcedIndex >= 1 && forcedIndex <= pool.length) {
    selected = pool[forcedIndex - 1];
  } else {
    selected = pickWeightedCheckout(pool);
  }

  const destination = new URL(selected.baseUrl);
  const blockedForwardKeys = new Set([
    'pool', 'cwr', 'cname', 'domain', 'placement', 'adset', 'adname', 'site', 'ad_id', 'xid'
  ]);
  url.searchParams.forEach((value, key) => {
    if (blockedForwardKeys.has(key.toLowerCase())) return;
    if (value.includes('{{') || value.includes('}}')) return;
    destination.searchParams.set(key, value);
  });

  if (metaTrack && metaTrack.fbp && !destination.searchParams.has('fbp')) {
    destination.searchParams.set('fbp', metaTrack.fbp);
  }
  if (metaTrack && metaTrack.fbc && !destination.searchParams.has('fbc')) {
    destination.searchParams.set('fbc', metaTrack.fbc);
  }
  if (visitorId && !destination.searchParams.has('ext_id')) {
    destination.searchParams.set('ext_id', String(visitorId).slice(0, 128));
  }

  const headers = new Headers({
    'Location': destination.toString(),
    'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'no-store, no-cache, must-revalidate, proxy-revalidate, max-age=0',
    'Pragma': 'no-cache',
    'Expires': '0'
  });
  if (Array.isArray(cookiesToSet)) {
    for (const c of cookiesToSet) {
      if (c) headers.append('Set-Cookie', c);
    }
  } else if (cookiesToSet) {
    headers.append('Set-Cookie', cookiesToSet);
  }

  return new Response(null, { status: 302, headers });
}

async function sendMetaEvent(eventName, request, url, env, metaTrack, cf, visitorId) {
  try {
    const pixelId = String(env.META_PIXEL_ID || '').trim();
    const accessToken = String(env.META_CAPI_TOKEN || '').trim();
    if (!pixelId || !accessToken) {
      console.warn('[META_CAPI] skipped', eventName, { hasPixel: Boolean(pixelId), hasToken: Boolean(accessToken) });
      return;
    }

    const nowMs = Date.now();
    const eventTime = Math.floor(nowMs / 1000);
    const clientIp = getClientIp(request);
    const rawUa = request.headers.get('user-agent') || '';

    const userData = {};
    if (clientIp) userData.client_ip_address = clientIp;
    if (rawUa) userData.client_user_agent = rawUa;
    if (metaTrack && metaTrack.fbc) userData.fbc = metaTrack.fbc;
    if (metaTrack && metaTrack.fbp) userData.fbp = metaTrack.fbp;
    if (visitorId) userData.external_id = [await sha256Hex(visitorId)];

    const geo = cf || {};
    const cityNorm = normMetaAlpha(geo.city);
    if (cityNorm) userData.ct = [await sha256Hex(cityNorm)];
    const stateNorm = normMetaAlpha(geo.regionCode);
    if (stateNorm) userData.st = [await sha256Hex(stateNorm)];
    const zipNorm = normMetaZip(geo.postalCode);
    if (zipNorm) userData.zp = [await sha256Hex(zipNorm)];
    const countryNorm = normMetaCountry(geo.country);
    if (countryNorm) userData.country = [await sha256Hex(countryNorm)];

    const prefix = eventName === 'PageView' ? 'pv_' : 'ic_';
    const eventId = prefix + (typeof crypto !== 'undefined' && crypto.randomUUID ? crypto.randomUUID() : String(nowMs) + '_' + Math.random().toString(36).slice(2, 10));

    const eventObj = {
      event_name: eventName,
      event_time: eventTime,
      event_id: eventId,
      action_source: 'website',
      event_source_url: url.origin + '/',
      user_data: userData
    };

    if (eventName === 'InitiateCheckout') {
      const rawAmount = parseFloat(url.searchParams.get('amount') || '50');
      const amountVal = !isNaN(rawAmount) && rawAmount > 0 ? Number(rawAmount.toFixed(2)) : 50;
      eventObj.custom_data = {
        value: amountVal,
        currency: 'EUR'
      };
    }

    const payload = { data: [eventObj] };

    if (env.META_TEST_EVENT_CODE && String(env.META_TEST_EVENT_CODE).trim()) {
      payload.test_event_code = String(env.META_TEST_EVENT_CODE).trim();
    }

    const endpoint = `https://graph.facebook.com/v21.0/${encodeURIComponent(pixelId)}/events?access_token=${encodeURIComponent(accessToken)}`;
    const resp = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    const respText = (await resp.text()).slice(0, 300);
    if (!resp.ok) {
      console.error('[META_CAPI] error', eventName, resp.status, respText);
    } else {
      console.log('[META_CAPI] ok', eventName, resp.status, {
        hasFbc: Boolean(userData.fbc),
        hasFbp: Boolean(userData.fbp),
        hasExtId: Boolean(userData.external_id),
        testMode: Boolean(payload.test_event_code)
      }, respText);
    }
  } catch (err) {
    console.error('[META_CAPI] exception', eventName, String(err && err.message ? err.message : err));
  }
}

async function serveFile(targetPath, request, env, setCookieHeaders) {
  const targetUrl = new URL(targetPath, request.url);

  let response;
  if (env && env.ASSETS) {
    response = await env.ASSETS.fetch(new Request(targetUrl, request));
    if (response.status >= 300 && response.status < 400 && response.headers.has('Location')) {
      const redirectUrl = new URL(response.headers.get('Location'), request.url);
      response = await env.ASSETS.fetch(new Request(redirectUrl, request));
    }
  } else {
    response = await fetch(new Request(targetUrl, request));
    if (response.status >= 300 && response.status < 400 && response.headers.has('Location')) {
      const redirectUrl = new URL(response.headers.get('Location'), request.url);
      response = await fetch(new Request(redirectUrl, request));
    }
  }

  const newHeaders = new Headers(response.headers);
  newHeaders.delete('Location');
  newHeaders.set('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate, max-age=0');
  newHeaders.set('Pragma', 'no-cache');
  newHeaders.set('Expires', '0');
  newHeaders.set('Referrer-Policy', 'no-referrer');

  if (Array.isArray(setCookieHeaders)) {
    for (const c of setCookieHeaders) {
      if (c) newHeaders.append('Set-Cookie', c);
    }
  } else if (setCookieHeaders) {
    newHeaders.append('Set-Cookie', setCookieHeaders);
  }

  if (targetPath.endsWith('.html') || !targetPath.includes('.')) {
    newHeaders.set('Content-Type', 'text/html; charset=UTF-8');
  }

  return new Response(response.body, {
    status: 200,
    statusText: 'OK',
    headers: newHeaders
  });
}
