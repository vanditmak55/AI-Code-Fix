// Runs inside the page-checking container: opens pages the way a visitor does, on a phone and on a computer, and notes what is broken.
import fs from 'node:fs';
import puppeteer from 'puppeteer-core';
import lighthouse from 'lighthouse';

const {base, paths, lh} = JSON.parse(fs.readFileSync('/tool/job.json', 'utf8'));
const axe = fs.readFileSync('/tool/node_modules/axe-core/axe.min.js', 'utf8');
const out = {pages: [], lighthouse: null, look: null, error: null};
const save = () => fs.writeFileSync('/out/result.json', JSON.stringify(out));
const cut = (s, n) => String(s || '').slice(0, n);
save();
const browser = await puppeteer.launch({executablePath: '/usr/bin/chromium', headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu', '--mute-audio']});
try {
  for (const [i, path] of paths.entries()) {
    const p = {path, status: 0, errors: [], failed: [], a11y: [], wide: false, small: 0, words: 0};
    const page = await browser.newPage();
    try {
      page.on('dialog', d => d.dismiss().catch(() => {}));
      page.on('pageerror', e => { if (p.errors.length < 8) p.errors.push(cut(e.message, 300)); });
      page.on('console', m => { if (m.type() === 'error' && p.errors.length < 8 && !/Failed to load resource/.test(m.text())) p.errors.push(cut(m.text(), 300)); });
      page.on('response', r => { if (r.status() >= 400 && p.failed.length < 10) p.failed.push({url: cut(r.url().replace(base, ''), 200), status: r.status()}); });
      page.on('requestfailed', r => { const t = (r.failure() || {}).errorText || ''; if (p.failed.length < 10 && !/ABORTED/.test(t)) p.failed.push({url: cut(r.url().replace(base, ''), 200), status: 0, why: cut(t, 60)}); });
      await page.setViewport({width: 1280, height: 850});
      const r = await page.goto(base + path, {waitUntil: 'networkidle2', timeout: 30000}).catch(async e => { if (/timeout/i.test(e.message)) return null; throw e; });
      p.status = r ? r.status() : 200;
      p.title = cut(await page.title(), 200);
      await page.screenshot({path: `/out/${i}-wide.jpg`, type: 'jpeg', quality: 62});
      await page.evaluate(axe);
      p.a11y = await page.evaluate(async () => (await axe.run(document, {resultTypes: ['violations'], runOnly: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']})).violations.map(v => ({id: v.id, impact: v.impact, help: v.help, n: v.nodes.length, at: String((v.nodes[0] || {}).target || '').slice(0, 160)})));
      if (!out.look) out.look = await page.evaluate(() => {
        const n = {color: {}, background: {}, font: {}, size: {}, radius: {}}, add = (k, v) => { if (v && !/^rgba\(0, 0, 0, 0\)$/.test(v)) n[k][v] = (n[k][v] || 0) + 1; };
        for (const e of [...document.querySelectorAll('body *')].slice(0, 1500)) { const s = getComputedStyle(e); if (e.innerText) { add('color', s.color); add('font', s.fontFamily); add('size', s.fontSize); } add('background', s.backgroundColor); if (s.borderRadius !== '0px') add('radius', s.borderRadius); }
        return Object.fromEntries(Object.entries(n).map(([k, v]) => [k, Object.entries(v).sort((a, b) => b[1] - a[1]).slice(0, 6).map(x => x[0].slice(0, 120))]));
      });
      await page.setViewport({width: 375, height: 760, isMobile: true, hasTouch: true});
      await new Promise(r => setTimeout(r, 500));
      Object.assign(p, await page.evaluate(() => ({
        wide: document.documentElement.scrollWidth > innerWidth + 4 || document.documentElement.scrollWidth > 379,
        small: [...document.querySelectorAll('a[href],button,input,select')].filter(e => { const r = e.getBoundingClientRect(); return r.width && r.height && (r.height < 24 || r.width < 24) && getComputedStyle(e).display !== 'inline'; }).length,
        words: (document.body.innerText || '').split(/\s+/).filter(Boolean).length})));
      await page.screenshot({path: `/out/${i}-phone.jpg`, type: 'jpeg', quality: 62});
    } catch (e) { p.problem = cut(e.message, 200); }
    await page.close().catch(() => {});
    out.pages.push(p); save();
  }
  if (lh) try {
    const {lhr} = await lighthouse(base + (paths[0] || '/'), {port: Number(new URL(browser.wsEndpoint()).port), output: 'json', logLevel: 'error', onlyCategories: ['performance', 'accessibility', 'best-practices', 'seo']});
    const refs = {}; for (const [k, c] of Object.entries(lhr.categories)) for (const a of c.auditRefs) if (a.group !== 'hidden') (refs[a.id] = refs[a.id] || []).push([k, a.weight]);
    out.lighthouse = {
      error: lhr.runtimeError ? cut(lhr.runtimeError.message, 200) : null,
      scores: Object.fromEntries(Object.entries(lhr.categories).map(([k, c]) => [k, c.score == null ? null : Math.round(c.score * 100)])),
      metrics: Object.fromEntries(['first-contentful-paint', 'largest-contentful-paint', 'total-blocking-time', 'cumulative-layout-shift', 'speed-index'].map(k => [k, (lhr.audits[k] || {}).displayValue || ''])),
      audits: Object.values(lhr.audits).filter(a => refs[a.id] && a.score != null && a.score < 0.9 && !['manual', 'notApplicable', 'informative', 'error'].includes(a.scoreDisplayMode)).map(a => ({
        id: a.id, title: cut(a.title, 160), about: cut(String(a.description || '').replace(/\[([^\]]+)\]\([^)]*\)/g, '$1'), 400), value: cut(a.displayValue, 120), score: a.score, in: refs[a.id].map(x => x[0]), weight: Math.max(...refs[a.id].map(x => x[1])),
        items: ((a.details || {}).items || []).slice(0, 4).map(x => cut(x.url || (x.node || {}).snippet || (x.source && x.source.url) || x.description || '', 200)).filter(Boolean)})).slice(0, 40)};
  } catch (e) { out.lighthouse = {error: cut(e.message, 200), scores: {}, metrics: {}, audits: []}; }
} catch (e) { out.error = cut(e.message, 300); }
save();
await browser.close().catch(() => {});
