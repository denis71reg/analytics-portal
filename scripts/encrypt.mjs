#!/usr/bin/env node
/**
 * Zero-dependency AES-256-GCM + PBKDF2-SHA256 dashboard encryptor/decryptor.
 * Works identically in Node.js (local & GitHub Actions) and browser Web Crypto API.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';

const ITERATIONS = 310000;

export function deriveKey(login, password, saltBuf) {
  const secret = `${login.trim().toLowerCase()}:${password}`;
  return crypto.pbkdf2Sync(secret, saltBuf, ITERATIONS, 32, 'sha256');
}

export function encryptString(plaintext, login, password) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = deriveKey(login, password, salt);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  // Web Crypto API expects ciphertext || authTag (16 bytes)
  const combined = Buffer.concat([encrypted, authTag]);
  return {
    v: 1,
    iter: ITERATIONS,
    salt: salt.toString('base64'),
    iv: iv.toString('base64'),
    ct: combined.toString('base64'),
  };
}

export function decryptPayload(payload, login, password) {
  const salt = Buffer.from(payload.salt, 'base64');
  const iv = Buffer.from(payload.iv, 'base64');
  const combined = Buffer.from(payload.ct, 'base64');
  const authTag = combined.subarray(combined.length - 16);
  const ciphertext = combined.subarray(0, combined.length - 16);
  const key = deriveKey(login, password, salt);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(authTag);
  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return decrypted.toString('utf8');
}

export function buildGateHtml(payload) {
  const payloadJson = JSON.stringify(payload);
  return `<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="robots" content="noindex, nofollow, noarchive" />
  <title>Analytics Portal — Вход</title>
  <style>
    :root {
      --bg: #f8fafc; --card: #ffffff; --border: #cbd5e1; --fg: #0f172a;
      --muted: #475569; --primary: #2563eb; --error: #dc2626; --input: #ffffff;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #0b1120; --card: #111827; --border: #334155; --fg: #f8fafc;
        --muted: #94a3b8; --primary: #3b82f6; --error: #ef4444; --input: #1e293b;
      }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
      padding: 1.5rem; background: var(--bg); color: var(--fg);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
    }
    .card {
      width: 100%; max-width: 390px; background: var(--card); border: 1px solid var(--border);
      border-radius: 1rem; padding: 1.75rem; box-shadow: 0 12px 32px rgba(15, 23, 42, 0.08);
    }
    .badge {
      display: inline-block; font-size: 11px; font-weight: 600; padding: 2px 10px;
      border-radius: 999px; background: color-mix(in srgb, var(--primary) 14%, transparent);
      color: var(--primary); margin-bottom: 0.75rem;
    }
    h1 { margin: 0 0 0.35rem; font-size: 1.25rem; font-weight: 700; }
    p { margin: 0 0 1.25rem; font-size: 0.85rem; color: var(--muted); line-height: 1.45; }
    label { display: block; font-size: 0.8rem; font-weight: 600; margin-bottom: 0.35rem; }
    input[type="text"], input[type="password"] {
      width: 100%; padding: 0.65rem 0.8rem; border-radius: 0.6rem;
      border: 1px solid var(--border); background: var(--input); color: var(--fg);
      font-size: 0.9rem; margin-bottom: 0.9rem; outline: none;
    }
    input:focus { border-color: var(--primary); }
    .remember {
      display: flex; align-items: center; gap: 0.5rem; font-size: 0.82rem;
      color: var(--muted); margin-bottom: 1.15rem; cursor: pointer; font-weight: 400;
    }
    button {
      width: 100%; padding: 0.7rem 1rem; border-radius: 0.65rem; border: none;
      background: var(--primary); color: #fff; font-size: 0.9rem; font-weight: 600;
      cursor: pointer; transition: opacity 0.15s ease;
    }
    button:hover { opacity: 0.92; }
    button:disabled { opacity: 0.6; cursor: wait; }
    .err {
      margin-top: 0.85rem; font-size: 0.82rem; color: var(--error); min-height: 1.2em;
    }
    .status {
      margin-top: 0.5rem; font-size: 0.75rem; color: var(--muted); text-align: center;
    }
  </style>
</head>
<body>
  <main class="card" id="loginCard">
    <span class="badge">Защищённый доступ · AES-256</span>
    <h1>Вход в аналитический портал</h1>
    <p>Введите логин и пароль для расшифровки актуального дашборда.</p>
    <form id="authForm" autocomplete="on">
      <label for="login">Логин</label>
      <input id="login" name="username" type="text" autocomplete="username" required autofocus />
      <label for="password">Пароль</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required />
      <label class="remember">
        <input id="remember" type="checkbox" checked />
        <span>Запомнить в этом браузере</span>
      </label>
      <button id="submitBtn" type="submit">Войти</button>
      <div class="err" id="errBox" role="alert"></div>
      <div class="status" id="statusBox"></div>
    </form>
  </main>

  <script id="enc-payload" type="application/json">${payloadJson}</script>
  <script>
    (function () {
      const STORAGE_KEY = 'analytics_portal_auth_v1';
      const payload = JSON.parse(document.getElementById('enc-payload').textContent);
      const form = document.getElementById('authForm');
      const errBox = document.getElementById('errBox');
      const statusBox = document.getElementById('statusBox');
      const submitBtn = document.getElementById('submitBtn');

      function b64ToBytes(b64) {
        const bin = atob(b64);
        const bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        return bytes;
      }

      async function decryptHtml(login, password) {
        const enc = new TextEncoder();
        const keyMaterial = await crypto.subtle.importKey(
          'raw',
          enc.encode(login.trim().toLowerCase() + ':' + password),
          'PBKDF2',
          false,
          ['deriveKey']
        );
        const aesKey = await crypto.subtle.deriveKey(
          {
            name: 'PBKDF2',
            salt: b64ToBytes(payload.salt),
            iterations: payload.iter,
            hash: 'SHA-256'
          },
          keyMaterial,
          { name: 'AES-GCM', length: 256 },
          false,
          ['decrypt']
        );
        const plainBuf = await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: b64ToBytes(payload.iv) },
          aesKey,
          b64ToBytes(payload.ct)
        );
        return new TextDecoder().decode(plainBuf);
      }

      function renderDecrypted(html) {
        const logoutPatch = \`
          <script>
            window.__portalLogout = function() {
              try { localStorage.removeItem('\${STORAGE_KEY}'); } catch (e) {}
              try { sessionStorage.removeItem('\${STORAGE_KEY}'); } catch (e) {}
              location.reload();
            };
            window.addEventListener('DOMContentLoaded', function() {
              var btn = document.getElementById('portalLogoutBtn');
              if (btn) btn.classList.remove('hidden');
            });
          <\\/script>\`;
        const patched = html.includes('</body>')
          ? html.replace('</body>', logoutPatch + '</body>')
          : html + logoutPatch;
        document.open();
        document.write(patched);
        document.close();
      }

      async function attempt(login, password, remember, isAuto) {
        errBox.textContent = '';
        submitBtn.disabled = true;
        statusBox.textContent = isAuto ? 'Автоматический вход...' : 'Проверка ключа...';
        try {
          const html = await decryptHtml(login, password);
          const cred = JSON.stringify({ l: login.trim(), p: password });
          if (remember) {
            try { localStorage.setItem(STORAGE_KEY, cred); } catch (e) {}
            try { sessionStorage.removeItem(STORAGE_KEY); } catch (e) {}
          } else {
            try { sessionStorage.setItem(STORAGE_KEY, cred); } catch (e) {}
            try { localStorage.removeItem(STORAGE_KEY); } catch (e) {}
          }
          renderDecrypted(html);
        } catch (e) {
          submitBtn.disabled = false;
          statusBox.textContent = '';
          if (isAuto) {
            try { localStorage.removeItem(STORAGE_KEY); } catch (_) {}
            try { sessionStorage.removeItem(STORAGE_KEY); } catch (_) {}
          } else {
            errBox.textContent = 'Неверный логин или пароль.';
          }
        }
      }

      form.addEventListener('submit', function (e) {
        e.preventDefault();
        attempt(
          document.getElementById('login').value,
          document.getElementById('password').value,
          document.getElementById('remember').checked,
          false
        );
      });

      // Auto-unlock on refresh (F5) if remembered
      try {
        const saved = localStorage.getItem(STORAGE_KEY) || sessionStorage.getItem(STORAGE_KEY);
        if (saved) {
          const parsed = JSON.parse(saved);
          if (parsed && parsed.l && parsed.p) {
            attempt(parsed.l, parsed.p, !!localStorage.getItem(STORAGE_KEY), true);
          }
        }
      } catch (e) {}
    })();
  </script>
</body>
</html>`;
}

// CLI mode: node encrypt.mjs <input.html> <out-dir>
if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/.*\//, ''))) {
  const [inputPath, outDir] = process.argv.slice(2);
  const auth = process.env.DASHBOARD_AUTH || '';
  if (!inputPath || !outDir || !auth.includes(':')) {
    console.error('Usage: DASHBOARD_AUTH="login:password" node encrypt.mjs <input.html> <out-dir>');
    process.exit(1);
  }
  const sep = auth.indexOf(':');
  const login = auth.slice(0, sep);
  const password = auth.slice(sep + 1);
  const html = fs.readFileSync(inputPath, 'utf8');
  const payload = encryptString(html, login, password);
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(`${outDir}/dashboard.enc`, JSON.stringify(payload, null, 2), 'utf8');
  fs.writeFileSync(`${outDir}/index.html`, buildGateHtml(payload), 'utf8');
  fs.writeFileSync(`${outDir}/robots.txt`, 'User-agent: *\nDisallow: /\n', 'utf8');
  console.log(`Encrypted ${html.length} bytes -> ${outDir}/index.html & dashboard.enc`);
}
