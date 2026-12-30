const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Content-Security-Policy': "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'"
};

const KNOWN_DIRECTIVES = {
  'max-age': { type: 'seconds', scope: 'both', desc: 'Maximum time in seconds a resource is considered fresh.' },
  's-maxage': { type: 'seconds', scope: 'shared', desc: 'Overrides max-age for shared caches (CDNs/proxies).' },
  'no-cache': { type: 'flag', scope: 'both', desc: 'May be stored, but must revalidate with origin before reuse.' },
  'no-store': { type: 'flag', scope: 'both', desc: 'Must not be stored in any cache.' },
  'public': { type: 'flag', scope: 'shared', desc: 'Response may be stored by any cache, even if normally non-cacheable.' },
  'private': { type: 'flag', scope: 'browser', desc: 'Response is intended for a single user; shared caches must not store it.' },
  'must-revalidate': { type: 'flag', scope: 'both', desc: 'Once stale, caches must revalidate before serving.' },
  'proxy-revalidate': { type: 'flag', scope: 'shared', desc: 'Same as must-revalidate, but only for shared caches.' },
  'immutable': { type: 'flag', scope: 'both', desc: 'Response body will not change over time; avoids conditional reloads.' },
  'stale-while-revalidate': { type: 'seconds', scope: 'both', desc: 'Allows serving stale response while asynchronously revalidating.' },
  'stale-if-error': { type: 'seconds', scope: 'both', desc: 'Allows serving stale response if origin returns 5xx error.' },
  'no-transform': { type: 'flag', scope: 'both', desc: 'Intermediaries must not modify the response payload.' },
  'must-understand': { type: 'flag', scope: 'both', desc: 'Cache should store response only if it understands the status code.' }
};

function parseCacheControl(header) {
  const raw = String(header || '').trim();
  if (!raw) return { directives: [], duplicates: [], invalid: [] };
  const parts = raw.split(',').map(p => p.trim()).filter(Boolean);
  const directives = [];
  const seen = new Set();
  const duplicates = [];
  const invalid = [];

  for (const part of parts) {
    const eqIdx = part.indexOf('=');
    let name, value = null;
    if (eqIdx === -1) {
      name = part.toLowerCase();
    } else {
      name = part.slice(0, eqIdx).trim().toLowerCase();
      value = part.slice(eqIdx + 1).trim().replace(/^"|"$/g, '');
    }
    if (seen.has(name)) duplicates.push(name);
    seen.add(name);

    const meta = KNOWN_DIRECTIVES[name];
    let numVal = null;
    if (meta && meta.type === 'seconds') {
      if (value === null || !/^\d+$/.test(value)) {
        invalid.push(`${name} expects a non-negative integer (got "${value ?? ''}")`);
      } else {
        numVal = Number(value);
      }
    }
    directives.push({
      name,
      value,
      numVal,
      known: Boolean(meta),
      scope: meta ? meta.scope : 'unknown',
      desc: meta ? meta.desc : 'Unknown or extension directive.'
    });
  }
  return { directives, duplicates, invalid };
}

function analyzeHeaders(input) {
  const cc = String(input.cacheControl || '').trim();
  const age = Math.max(0, Number.isFinite(Number(input.age)) ? Math.floor(Number(input.age)) : 0);
  const vary = String(input.vary || '').trim();
  const etag = String(input.etag || '').trim();
  const pragma = String(input.pragma || '').trim();

  const { directives, duplicates, invalid } = parseCacheControl(cc);
  const map = new Map();
  for (const d of directives) {
    if (!map.has(d.name)) map.set(d.name, d);
  }

  const warnings = [];
  for (const dup of duplicates) {
    warnings.push({ level: 'warn', msg: `Duplicate directive "${dup}" found; behavior varies across caches.` });
  }
  for (const inv of invalid) {
    warnings.push({ level: 'error', msg: `Invalid syntax: ${inv}` });
  }
  for (const d of directives) {
    if (!d.known) {
      warnings.push({ level: 'info', msg: `Unrecognized directive "${d.name}"; ignored by standard caches.` });
    }
  }

  const hasNoStore = map.has('no-store');
  const hasNoCache = map.has('no-cache');
  const hasPrivate = map.has('private');
  const hasPublic = map.has('public');
  const hasImmutable = map.has('immutable');
  const maxAge = map.get('max-age')?.numVal ?? null;
  const sMaxAge = map.get('s-maxage')?.numVal ?? null;
  const swr = map.get('stale-while-revalidate')?.numVal ?? 0;
  const sie = map.get('stale-if-error')?.numVal ?? 0;

  if (hasPublic && hasPrivate) {
    warnings.push({ level: 'error', msg: 'Conflicting directives: both "public" and "private" are set. Shared caches will treat as private.' });
  }
  if (hasNoStore && (maxAge !== null || sMaxAge !== null || hasImmutable || swr > 0)) {
    warnings.push({ level: 'warn', msg: '"no-store" overrides freshness directives (max-age, s-maxage, immutable, stale-while-revalidate).' });
  }
  if (hasNoCache && maxAge !== null && maxAge > 0) {
    warnings.push({ level: 'warn', msg: '"no-cache" forces revalidation on every request even though max-age > 0.' });
  }
  if (hasImmutable && (maxAge === null || maxAge === 0)) {
    warnings.push({ level: 'warn', msg: '"immutable" has no effect without a positive max-age.' });
  }
  if (hasPrivate && sMaxAge !== null) {
    warnings.push({ level: 'warn', msg: '"s-maxage" is ignored when "private" is set because shared caches cannot store the response.' });
  }
  if (vary === '*') {
    warnings.push({ level: 'error', msg: 'Vary: * effectively disables caching in all shared and browser caches.' });
  } else if (/\bcookie\b/i.test(vary) && !hasPrivate && !hasNoStore) {
    warnings.push({ level: 'warn', msg: 'Vary: Cookie on a shared-cacheable response fragments cache hit ratio severely.' });
  }
  if (hasNoCache && !etag) {
    warnings.push({ level: 'info', msg: '"no-cache" is set without an ETag; conditional 304 revalidation requires ETag or Last-Modified.' });
  }
  if (/no-cache/i.test(pragma) && !cc) {
    warnings.push({ level: 'info', msg: 'Pragma: no-cache is deprecated in HTTP/1.1+; prefer Cache-Control.' });
  }
  if (!cc) {
    warnings.push({ level: 'warn', msg: 'No Cache-Control header provided. Browsers may apply heuristic caching.' });
  }

  let browserStore = !hasNoStore && vary !== '*';
  let cdnStore = !hasNoStore && !hasPrivate && vary !== '*';

  const browserTtl = !browserStore ? 0 : (hasNoCache ? 0 : (maxAge ?? 0));
  const cdnTtl = !cdnStore ? 0 : (hasNoCache ? 0 : (sMaxAge ?? maxAge ?? 0));

  const browserRemaining = Math.max(0, browserTtl - age);
  const cdnRemaining = Math.max(0, cdnTtl - age);

  const timeline = [
    { label: 'Now (Age)', seconds: age, status: age === 0 ? 'Origin fetch' : `Served from cache (Age: ${age}s)` },
    { label: 'Browser Freshness Ends', seconds: browserTtl, status: browserStore ? (browserRemaining > 0 ? `Fresh for ${browserRemaining}s more` : 'Stale / must revalidate') : 'Not stored' },
    { label: 'CDN / Shared Freshness Ends', seconds: cdnTtl, status: cdnStore ? (cdnRemaining > 0 ? `Fresh for ${cdnRemaining}s more` : 'Stale / must revalidate') : 'Bypassed (private/no-store)' }
  ];
  if (swr > 0 && (browserStore || cdnStore)) {
    const base = Math.max(browserTtl, cdnTtl);
    timeline.push({ label: 'SWR Window Ends', seconds: base + swr, status: `Serves stale while revalidating (+${swr}s)` });
  }
  if (sie > 0 && (browserStore || cdnStore)) {
    const base = Math.max(browserTtl, cdnTtl);
    timeline.push({ label: 'Stale-If-Error Window Ends', seconds: base + sie, status: `Serves stale on 5xx (+${sie}s)` });
  }

  return {
    directives,
    cacheability: {
      browserStore,
      cdnStore,
      revalidatesEveryRequest: hasNoCache && !hasNoStore,
      hasValidator: Boolean(etag)
    },
    ttl: {
      age,
      browserTtl,
      cdnTtl,
      browserRemaining,
      cdnRemaining,
      swr,
      sie
    },
    warnings,
    timeline
  };
}

const HTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>HTTP Cache-Control Lab</title>
  <style>
    :root {
      --bg: #0b1020;
      --surface: #121933;
      --surface-2: #192244;
      --border: #293666;
      --text: #e8edf9;
      --muted: #98a6cc;
      --accent: #5eead4;
      --accent-2: #38bdf8;
      --warn: #fbbf24;
      --err: #fb7185;
      --ok: #34d399;
    }
    @media (prefers-color-scheme: light) {
      :root:not([data-theme="dark"]) {
        --bg: #f4f7fb;
        --surface: #ffffff;
        --surface-2: #eef2f9;
        --border: #d5deee;
        --text: #0f172a;
        --muted: #475569;
        --accent: #0f766e;
        --accent-2: #0284c7;
        --warn: #b45309;
        --err: #be123c;
        --ok: #047857;
      }
    }
    :root[data-theme="light"] {
      --bg: #f4f7fb;
      --surface: #ffffff;
      --surface-2: #eef2f9;
      --border: #d5deee;
      --text: #0f172a;
      --muted: #475569;
      --accent: #0f766e;
      --accent-2: #0284c7;
      --warn: #b45309;
      --err: #be123c;
      --ok: #047857;
    }
    * { box-sizing: border-box; }
    html, body { margin: 0; padding: 0; max-width: 100%; overflow-x: hidden; background: var(--bg); color: var(--text); font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; line-height: 1.5; }
    .wrap { width: 100%; max-width: 960px; margin: 0 auto; padding: 18px 14px 40px; }
    header { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; margin-bottom: 18px; flex-wrap: wrap; }
    h1 { margin: 0; font-size: 1.45rem; letter-spacing: -0.02em; }
    .sub { margin: 4px 0 0; color: var(--muted); font-size: 0.92rem; }
    .btn { cursor: pointer; border: 1px solid var(--border); background: var(--surface-2); color: var(--text); padding: 8px 12px; border-radius: 8px; font-size: 0.86rem; font-weight: 600; }
    .btn-primary { background: var(--accent-2); color: #fff; border-color: transparent; }
    .btn:hover { opacity: 0.92; }
    .presets { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
    .card { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 14px; margin-bottom: 14px; width: 100%; }
    .grid { display: grid; grid-template-columns: 1fr; gap: 12px; }
    @media (min-width: 640px) {
      .grid-2 { grid-template-columns: 1fr 1fr; }
      .grid-3 { grid-template-columns: 1fr 1fr 1fr; }
    }
    label { display: block; font-size: 0.8rem; font-weight: 600; color: var(--muted); margin-bottom: 4px; }
    input { width: 100%; max-width: 100%; padding: 9px 10px; border-radius: 8px; border: 1px solid var(--border); background: var(--surface-2); color: var(--text); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.88rem; }
    .stats { display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px; }
    @media (min-width: 640px) { .stats { grid-template-columns: repeat(4, 1fr); } }
    .stat { background: var(--surface-2); border: 1px solid var(--border); border-radius: 10px; padding: 10px; }
    .stat .k { font-size: 0.75rem; color: var(--muted); }
    .stat .v { font-size: 1.15rem; font-weight: 700; margin-top: 2px; word-break: break-word; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.74rem; font-weight: 700; text-transform: uppercase; }
    .b-ok { background: rgba(52,211,153,0.16); color: var(--ok); }
    .b-warn { background: rgba(251,191,36,0.16); color: var(--warn); }
    .b-err { background: rgba(251,113,133,0.16); color: var(--err); }
    .b-info { background: rgba(56,189,248,0.16); color: var(--accent-2); }
    .list { display: flex; flex-direction: column; gap: 8px; }
    .row { background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px; padding: 9px 10px; font-size: 0.88rem; word-break: break-word; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    h2 { margin: 0 0 10px; font-size: 1rem; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>HTTP Cache-Control Lab</h1>
        <p class="sub">Parse, lint, and simulate browser &amp; CDN caching headers at the edge.</p>
      </div>
      <button class="btn" id="themeBtn" type="button">Toggle Theme</button>
    </header>

    <div class="presets">
      <button class="btn" type="button" data-preset="swr">Edge SWR API</button>
      <button class="btn" type="button" data-preset="static">Immutable Asset</button>
      <button class="btn" type="button" data-preset="private">Private Auth</button>
      <button class="btn" type="button" data-preset="broken">Conflicting Headers</button>
    </div>

    <form class="card" id="form">
      <div class="grid">
        <div>
          <label for="cc">Cache-Control</label>
          <input id="cc" value="public, max-age=60, s-maxage=300, stale-while-revalidate=600" placeholder="e.g. public, max-age=60, s-maxage=300">
        </div>
        <div class="grid grid-3">
          <div>
            <label for="age">Age (seconds)</label>
            <input id="age" type="number" min="0" value="45">
          </div>
          <div>
            <label for="vary">Vary</label>
            <input id="vary" value="Accept-Encoding" placeholder="Accept-Encoding">
          </div>
          <div>
            <label for="etag">ETag</label>
            <input id="etag" value='W/"v1-9a2f"' placeholder='"abc123"'>
          </div>
        </div>
        <div>
          <button class="btn btn-primary" type="submit">Analyze Headers</button>
        </div>
      </div>
    </form>

    <div class="card">
      <h2>Effective Cacheability &amp; TTLs</h2>
      <div class="stats" id="stats"></div>
    </div>

    <div class="grid grid-2">
      <div class="card">
        <h2>Lint Diagnostics</h2>
        <div class="list" id="warnings"></div>
      </div>
      <div class="card">
        <h2>Freshness Timeline</h2>
        <div class="list" id="timeline"></div>
      </div>
    </div>

    <div class="card">
      <h2>Parsed Directives</h2>
      <div class="list" id="directives"></div>
    </div>
  </div>

  <script>
    const PRESETS = {
      swr: { cc: 'public, max-age=60, s-maxage=300, stale-while-revalidate=600', age: 45, vary: 'Accept-Encoding', etag: 'W/"v1-9a2f"' },
      static: { cc: 'public, max-age=31536000, immutable', age: 1200, vary: 'Accept-Encoding', etag: '"sha256-8f1a"' },
      private: { cc: 'private, no-cache, must-revalidate', age: 0, vary: 'Authorization', etag: '"usr-42"' },
      broken: { cc: 'public, private, max-age=300, no-store, immutable', age: 10, vary: '*', etag: '' }
    };

    const themeBtn = document.getElementById('themeBtn');
    themeBtn.addEventListener('click', () => {
      const cur = document.documentElement.getAttribute('data-theme');
      document.documentElement.setAttribute('data-theme', cur === 'light' ? 'dark' : 'light');
    });

    function esc(s) {
      return String(s).replace(/[&<>"']/g, c => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[c]));
    }

    async function run() {
      const payload = {
        cacheControl: document.getElementById('cc').value,
        age: Number(document.getElementById('age').value || 0),
        vary: document.getElementById('vary').value,
        etag: document.getElementById('etag').value
      };
      const res = await fetch('/api/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      render(data);
    }

    function render(d) {
      document.getElementById('stats').innerHTML = [
        ['Browser Store', d.cacheability.browserStore ? 'YES' : 'NO', d.cacheability.browserStore ? 'b-ok' : 'b-err'],
        ['CDN Store', d.cacheability.cdnStore ? 'YES' : 'NO', d.cacheability.cdnStore ? 'b-ok' : 'b-err'],
        ['Browser Remaining', d.ttl.browserRemaining + 's (of ' + d.ttl.browserTtl + 's)', ''],
        ['CDN Remaining', d.ttl.cdnRemaining + 's (of ' + d.ttl.cdnTtl + 's)', '']
      ].map(([k, v, cls]) => '<div class="stat"><div class="k">' + esc(k) + '</div><div class="v">' + (cls ? '<span class="badge ' + cls + '">' + esc(v) + '</span>' : esc(v)) + '</div></div>').join('');

      const wEl = document.getElementById('warnings');
      wEl.innerHTML = d.warnings.length
        ? d.warnings.map(w => '<div class="row"><span class="badge b-' + esc(w.level) + '">' + esc(w.level) + '</span> ' + esc(w.msg) + '</div>').join('')
        : '<div class="row"><span class="badge b-ok">clean</span> No conflicting or risky directives detected.</div>';

      document.getElementById('timeline').innerHTML = d.timeline.map(t =>
        '<div class="row"><strong>T=' + esc(t.seconds) + 's</strong> — ' + esc(t.label) + '<div style="color:var(--muted);font-size:0.82rem">' + esc(t.status) + '</div></div>'
      ).join('');

      const dirEl = document.getElementById('directives');
      dirEl.innerHTML = d.directives.length
        ? d.directives.map(x => '<div class="row"><span class="mono"><strong>' + esc(x.name) + (x.value !== null ? '=' + esc(x.value) : '') + '</strong></span> <span class="badge b-info">' + esc(x.scope) + '</span><div style="color:var(--muted);font-size:0.82rem">' + esc(x.desc) + '</div></div>').join('')
        : '<div class="row">No directives parsed.</div>';
    }

    document.querySelectorAll('[data-preset]').forEach(btn => {
      btn.addEventListener('click', () => {
        const p = PRESETS[btn.getAttribute('data-preset')];
        document.getElementById('cc').value = p.cc;
        document.getElementById('age').value = p.age;
        document.getElementById('vary').value = p.vary;
        document.getElementById('etag').value = p.etag;
        run();
      });
    });

    document.getElementById('form').addEventListener('submit', e => {
      e.preventDefault();
      run();
    });

    run();
  </script>
</body>
</html>`;

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...SECURITY_HEADERS }
  });
}

export default {
  async fetch(request) {
    const url = new URL(request.url);

    if (request.method === 'GET' && url.pathname === '/health') {
      return jsonResponse({ ok: true });
    }

    if (request.method === 'POST' && url.pathname === '/api/analyze') {
      try {
        const body = await request.json();
        return jsonResponse(analyzeHeaders(body || {}));
      } catch {
        return jsonResponse({ error: 'Invalid JSON payload' }, 400);
      }
    }

    if (request.method === 'GET' && url.pathname === '/') {
      return new Response(HTML, {
        headers: { 'Content-Type': 'text/html; charset=utf-8', ...SECURITY_HEADERS }
      });
    }

    return jsonResponse({ error: 'Not Found' }, 404);
  }
};