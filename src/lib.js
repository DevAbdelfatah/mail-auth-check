'use strict';
/* mail-auth-check core: pure logic plus a resolver-injected analyzer. No DOM access. */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.MailAuth = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  const DOMAIN_RE = /^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])$/i;

  function normalizeDomain(raw) {
    let v = String(raw || '').trim().toLowerCase();
    v = v.replace(/^[a-z][a-z0-9+.-]*:\/\//, '').replace(/^.*@/, '').split(/[/?#:]/)[0].replace(/\.$/, '');
    if (!DOMAIN_RE.test(v)) return null;
    return v;
  }

  /* Join the quoted chunks of a TXT answer: "abc" "def" -> abcdef */
  function txtValue(data) {
    const m = String(data).match(/"((?:[^"\\]|\\.)*)"/g);
    if (!m) return String(data);
    return m.map(s => s.slice(1, -1).replace(/\\(.)/g, '$1')).join('');
  }

  /* ---------- SPF ---------- */
  function pickSpf(txts) {
    return txts.filter(t => /^v=spf1(\s|$)/i.test(t.trim()));
  }

  function parseSpf(record) {
    const parts = record.trim().split(/\s+/).slice(1);
    const terms = [];
    let redirect = null, all = null, bad = false;
    for (const p of parts) {
      if (/^redirect=/i.test(p)) { redirect = p.slice(9); terms.push({ mech: 'redirect', value: redirect, q: '+' }); continue; }
      if (/^exp=/i.test(p)) { terms.push({ mech: 'exp', value: p.slice(4), q: '+' }); continue; }
      const m = p.match(/^([+\-~?])?(all|include|a|mx|ptr|exists|ip4|ip6)(?:[:=](.*))?$/i);
      if (!m) { bad = true; terms.push({ mech: 'invalid', value: p, q: '+' }); continue; }
      const t = { q: m[1] || '+', mech: m[2].toLowerCase(), value: m[3] || '' };
      if (t.mech === 'all') all = t.q;
      terms.push(t);
    }
    return { terms, redirect, all, bad };
  }

  /* Count DNS-querying terms recursively, as RFC 7208 section 4.6.4 limits them to 10. */
  async function analyzeSpf(domain, resolveTxt) {
    const out = { status: 'ok', record: null, records: [], lookups: 0, all: null, issues: [], tree: [] };
    const first = await resolveTxt(domain);
    const recs = pickSpf(first);
    out.records = recs;
    if (recs.length === 0) { out.status = 'missing'; out.issues.push({ id: 'spf_missing', level: 'danger', pts: 30 }); return out; }
    if (recs.length > 1) { out.issues.push({ id: 'spf_multiple', level: 'danger', pts: 25 }); }
    out.record = recs[0];
    const seen = new Set([domain]);
    let ptr = false, syntax = false;
    async function walk(dom, rec, depth) {
      const p = parseSpf(rec);
      if (p.bad) syntax = true;
      if (depth === 0) out.all = p.all;
      for (const t of p.terms) {
        if (t.mech === 'include' || t.mech === 'redirect') {
          out.lookups++;
          const target = t.value.toLowerCase();
          if (!target) { syntax = true; continue; }
          if (seen.has(target)) { out.tree.push({ from: dom, to: target, loop: true }); continue; }
          seen.add(target);
          if (out.lookups > 10) continue;
          let sub = [];
          try { sub = pickSpf(await resolveTxt(target)); } catch (e) { sub = []; }
          out.tree.push({ from: dom, to: target, found: sub.length > 0 });
          if (sub.length) await walk(target, sub[0], depth + 1);
        } else if (t.mech === 'a' || t.mech === 'mx' || t.mech === 'exists') {
          out.lookups++;
        } else if (t.mech === 'ptr') { out.lookups++; ptr = true; }
      }
      if (depth === 0 && p.redirect && p.all === null) { /* all comes from the redirect target */ }
    }
    await walk(domain, recs[0], 0);
    const top = parseSpf(recs[0]);
    if (syntax) out.issues.push({ id: 'spf_syntax', level: 'warning', pts: 10 });
    if (out.lookups > 10) out.issues.push({ id: 'spf_lookups_exceeded', level: 'danger', pts: 25 });
    else if (out.lookups >= 8) out.issues.push({ id: 'spf_lookups_near', level: 'warning', pts: 4 });
    if (ptr) out.issues.push({ id: 'spf_ptr', level: 'warning', pts: 5 });
    if (top.all === null && !top.redirect) out.issues.push({ id: 'spf_no_all', level: 'warning', pts: 15 });
    else if (top.all === '+') out.issues.push({ id: 'spf_plus_all', level: 'danger', pts: 30 });
    else if (top.all === '?') out.issues.push({ id: 'spf_neutral', level: 'warning', pts: 10 });
    else if (top.all === '~') out.issues.push({ id: 'spf_softfail', level: 'info', pts: 0 });
    else if (top.all === '-') out.issues.push({ id: 'spf_hardfail', level: 'ok', pts: 0 });
    if (out.issues.length === 0 || out.issues.every(i => i.level === 'ok' || i.level === 'info')) out.status = 'ok'; else out.status = 'issues';
    return out;
  }

  /* ---------- DMARC ---------- */
  function parseDmarc(record) {
    const tags = {};
    for (const part of record.split(';')) {
      const i = part.indexOf('=');
      if (i < 0) continue;
      tags[part.slice(0, i).trim().toLowerCase()] = part.slice(i + 1).trim();
    }
    return tags;
  }
  const RANK = { none: 0, quarantine: 1, reject: 2 };
  async function analyzeDmarc(domain, resolveTxt) {
    const out = { status: 'ok', record: null, tags: {}, issues: [] };
    let txts = [];
    txts = (await resolveTxt('_dmarc.' + domain)).filter(t => /^v=DMARC1\s*(;|$)/i.test(t.trim()));
    if (txts.length === 0) { out.status = 'missing'; out.issues.push({ id: 'dmarc_missing', level: 'danger', pts: 35 }); return out; }
    if (txts.length > 1) out.issues.push({ id: 'dmarc_multiple', level: 'danger', pts: 25 });
    out.record = txts[0];
    const t = parseDmarc(txts[0]);
    out.tags = t;
    const p = (t.p || '').toLowerCase();
    if (!(p in RANK)) out.issues.push({ id: 'dmarc_bad_p', level: 'danger', pts: 25 });
    else if (p === 'none') out.issues.push({ id: 'dmarc_p_none', level: 'warning', pts: 15 });
    else if (p === 'quarantine') out.issues.push({ id: 'dmarc_p_quarantine', level: 'info', pts: 3 });
    else out.issues.push({ id: 'dmarc_p_reject', level: 'ok', pts: 0 });
    if (t.pct !== undefined) {
      const n = parseInt(t.pct, 10);
      if (!isNaN(n) && n < 100 && p !== 'none') out.issues.push({ id: 'dmarc_pct', level: 'warning', pts: 8, args: [String(n)] });
    }
    if (!t.rua) out.issues.push({ id: 'dmarc_no_rua', level: 'warning', pts: 5 });
    const sp = (t.sp || '').toLowerCase();
    if (sp in RANK && p in RANK && RANK[sp] < RANK[p]) out.issues.push({ id: 'dmarc_sp_weaker', level: 'warning', pts: 5 });
    out.status = out.issues.some(i => i.level === 'danger' || i.level === 'warning') ? 'issues' : 'ok';
    return out;
  }

  /* ---------- DKIM ---------- */
  function b64len(s) {
    const clean = s.replace(/\s+/g, '');
    if (!clean) return 0;
    const pad = (clean.match(/=+$/) || [''])[0].length;
    return Math.floor(clean.length * 3 / 4) - pad;
  }
  async function analyzeDkim(domain, selector, resolveTxt) {
    const out = { status: 'ok', selector, record: null, issues: [] };
    const name = selector + '._domainkey.' + domain;
    const txts = (await resolveTxt(name)).filter(t => /v=DKIM1/i.test(t) || /(^|;)\s*p=/i.test(t));
    if (!txts.length) { out.status = 'missing'; out.issues.push({ id: 'dkim_missing', level: 'warning', pts: 0, args: [selector] }); return out; }
    out.record = txts[0];
    const tags = parseDmarc(txts[0]);
    if (!tags.p) { out.issues.push({ id: 'dkim_revoked', level: 'warning', pts: 0 }); out.status = 'issues'; return out; }
    if ((tags.k || 'rsa').toLowerCase() === 'rsa') {
      const bytes = b64len(tags.p);
      if (bytes < 250) { out.issues.push({ id: 'dkim_weak', level: 'warning', pts: 0 }); out.status = 'issues'; return out; }
    }
    if (/^y$/i.test(tags.t || '') || /(^|:)y(:|$)/i.test(tags.t || '')) out.issues.push({ id: 'dkim_testing', level: 'info', pts: 0 });
    out.issues.push({ id: 'dkim_ok', level: 'ok', pts: 0 });
    return out;
  }

  /* ---------- MX ---------- */
  async function analyzeMx(domain, resolveMx) {
    const out = { status: 'ok', hosts: [], issues: [] };
    const hosts = await resolveMx(domain);
    out.hosts = hosts;
    if (!hosts.length) { out.status = 'none'; out.issues.push({ id: 'mx_none', level: 'info', pts: 0 }); }
    else if (hosts.length === 1 && hosts[0].exchange === '.') { out.issues.push({ id: 'mx_null', level: 'info', pts: 0 }); }
    else out.issues.push({ id: 'mx_ok', level: 'ok', pts: 0, args: [String(hosts.length)] });
    return out;
  }

  function grade(score) { return score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F'; }

  async function analyze(rawDomain, opts, resolvers) {
    const domain = normalizeDomain(rawDomain);
    if (!domain) { const e = new Error('invalid_domain'); e.code = 'invalid_domain'; throw e; }
    const [spf, dmarc, mx] = await Promise.all([
      analyzeSpf(domain, resolvers.txt), analyzeDmarc(domain, resolvers.txt), analyzeMx(domain, resolvers.mx)]);
    let dkim = null;
    const sel = ((opts && opts.selector) || '').trim().toLowerCase();
    if (sel) {
      if (!/^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?$/.test(sel)) { const e = new Error('invalid_selector'); e.code = 'invalid_selector'; throw e; }
      dkim = await analyzeDkim(domain, sel, resolvers.txt);
    }
    let score = 100;
    for (const i of [...spf.issues, ...dmarc.issues]) score -= i.pts;
    score = Math.max(0, Math.min(100, score));
    return { domain, score, grade: grade(score), spf, dmarc, dkim, mx };
  }

  return { normalizeDomain, txtValue, pickSpf, parseSpf, analyzeSpf, parseDmarc, analyzeDmarc, analyzeDkim, analyzeMx, grade, analyze, b64len };
});
