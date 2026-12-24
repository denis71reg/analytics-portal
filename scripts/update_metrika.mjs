#!/usr/bin/env node
/**
 * Generic daily updater for GitHub Actions (zero plaintext secrets or domains in repo).
 * Reads DASHBOARD_AUTH, YANDEX_OAUTH_TOKEN, and METRIKA_CONFIG from env secrets,
 * decrypts dashboard.enc in memory, pulls fresh 30d Yandex Metrika stats via official API,
 * updates live KPI markers inside the HTML, and re-encrypts index.html + dashboard.enc.
 */
import fs from 'node:fs';
import { decryptPayload, encryptString, buildGateHtml } from './encrypt.mjs';

const auth = process.env.DASHBOARD_AUTH || '';
const token = process.env.YANDEX_OAUTH_TOKEN || '';
const configRaw = process.env.METRIKA_CONFIG || '';

if (!auth.includes(':')) {
  console.log('DASHBOARD_AUTH secret is not set. Skipping update.');
  process.exit(0);
}
if (!token || !configRaw) {
  console.log('YANDEX_OAUTH_TOKEN or METRIKA_CONFIG not configured yet — nothing to refresh automatically.');
  process.exit(0);
}

const sep = auth.indexOf(':');
const login = auth.slice(0, sep);
const password = auth.slice(sep + 1);
const cfg = JSON.parse(configRaw);

async function metrikaQuery(counterId, params) {
  const url = new URL('https://api-metrika.yandex.net/stat/v1/data');
  url.searchParams.set('id', String(counterId));
  url.searchParams.set('date1', '30daysAgo');
  url.searchParams.set('date2', 'today');
  url.searchParams.set('accuracy', 'full');
  for (const [k, v] of Object.entries(params)) {
    url.searchParams.set(k, String(v));
  }
  const res = await fetch(url, {
    headers: { Authorization: `OAuth ${token}` },
  });
  if (!res.ok) {
    throw new Error(`Metrika API error ${res.status} for counter ${counterId}`);
  }
  return res.json();
}

function fmtInt(n) {
  return Math.round(Number(n) || 0).toLocaleString('ru-RU').replace(/\u00a0/g, ' ');
}

function fmtPct(n) {
  return `${(Number(n) || 0).toFixed(1)}%`;
}

function replaceMarker(html, name, value) {
  const re = new RegExp(`(<!--\\s*LIVE:${name}\\s*-->)[\\s\\S]*?(<!--\\s*/LIVE:${name}\\s*-->)`, 'g');
  return html.replace(re, `$1${value}$2`);
}

async function run() {
  const encPayload = JSON.parse(fs.readFileSync('dashboard.enc', 'utf8'));
  let html = decryptPayload(encPayload, login, password);

  // Primary site (siteA)
  if (cfg.siteA && cfg.siteA.counterId) {
    const baseA = await metrikaQuery(cfg.siteA.counterId, {
      metrics: `ym:s:visits,ym:s:users,ym:s:bounceRate,ym:s:goal${cfg.siteA.goalForm}visits,ym:s:goal${cfg.siteA.goalForm}reaches`,
    });
    const t = baseA.totals || [0, 0, 0, 0, 0];
    html = replaceMarker(html, 'SITE_A_VISITS', fmtInt(t[0]));
    html = replaceMarker(html, 'SITE_A_USERS', fmtInt(t[1]));
    html = replaceMarker(html, 'SITE_A_FORMS_VISITS', fmtInt(t[3]));
    html = replaceMarker(html, 'SITE_A_FORMS_REACHES', fmtInt(t[4]));

    const searchA = await metrikaQuery(cfg.siteA.counterId, {
      metrics: 'ym:s:visits,ym:s:bounceRate',
      filters: "ym:s:lastsignTrafficSource=='organic'",
    });
    if (searchA.totals) {
      html = replaceMarker(html, 'SITE_A_SEARCH_BOUNCE', fmtPct(searchA.totals[1]));
    }
  }

  // Secondary product site (siteB)
  if (cfg.siteB && cfg.siteB.counterId) {
    const baseB = await metrikaQuery(cfg.siteB.counterId, {
      metrics: `ym:s:visits,ym:s:users,ym:s:bounceRate,ym:s:goal${cfg.siteB.goalRegister}visits,ym:s:goal${cfg.siteB.goalTrial}reaches`,
    });
    const t = baseB.totals || [0, 0, 0, 0, 0];
    html = replaceMarker(html, 'SITE_B_VISITS', fmtInt(t[0]));
    html = replaceMarker(html, 'SITE_B_USERS', fmtInt(t[1]));
    html = replaceMarker(html, 'SITE_B_REGISTER', fmtInt(t[3]));
    html = replaceMarker(html, 'SITE_B_TRIALS', fmtInt(t[4]));
  }

  // Update timestamp (MSK)
  const nowMsk = new Intl.DateTimeFormat('ru-RU', {
    timeZone: 'Europe/Moscow',
    day: '2-digit',
    month: 'long',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  }).format(new Date());
  html = replaceMarker(html, 'UPDATED_AT', `${nowMsk} МСК`);

  const nextPayload = encryptString(html, login, password);
  fs.writeFileSync('dashboard.enc', JSON.stringify(nextPayload, null, 2), 'utf8');
  fs.writeFileSync('index.html', buildGateHtml(nextPayload), 'utf8');
  console.log('Successfully refreshed and re-encrypted dashboard.');
}

run().catch((err) => {
  console.error(err.message);
  process.exit(1);
});
