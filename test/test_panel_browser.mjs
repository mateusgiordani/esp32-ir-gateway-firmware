/**
 * End-to-end Playwright (Chromium headless) validation for the embedded ESP32 IR Gateway panel.
 *
 * Modes:
 *   Simulator (default): spawns `python test/panel_harness.py` on loopback and tests full Checklist A-H.
 *     node test/test_panel_browser.mjs
 *
 *   Real board on authorized LAN:
 *     node test/test_panel_browser.mjs --target-url http://<esp32-ip> [--initial-bearer <64-hex>]
 *
 * Requires `playwright` or `playwright-core` resolvable via Node's module path (or NODE_PATH).
 */

import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
let playwright;
for (const pkg of ['playwright', 'playwright-core']) {
  try {
    playwright = require(pkg);
    break;
  } catch (_) {
    // try next
  }
}
if (!playwright) {
  console.error('Playwright nao encontrado. Instale playwright/playwright-core ou defina NODE_PATH.');
  process.exit(2);
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');

let checks = 0;
function check(ok, label) {
  checks += 1;
  if (!ok) {
    console.error(`FAIL [${checks}]: ${label}`);
    process.exit(1);
  }
  console.log(`OK [${checks}]: ${label}`);
}

function parseArgs(argv) {
  const out = { targetUrl: '', initialBearer: '', port: 18765 };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--target-url' && argv[i + 1]) out.targetUrl = argv[++i].replace(/\/+$/, '');
    else if (argv[i] === '--initial-bearer' && argv[i + 1]) out.initialBearer = argv[++i];
    else if (argv[i] === '--port' && argv[i + 1]) out.port = Number(argv[++i]);
  }
  return out;
}

async function startHarness(port) {
  const proc = spawn('python', [path.join(repoRoot, 'test', 'panel_harness.py'), '--port', String(port), '--mode', 'ap'], {
    cwd: repoRoot,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Timeout iniciando panel_harness.py')), 10000);
    proc.stdout.on('data', chunk => {
      if (chunk.toString().includes('HARNESS READY')) {
        clearTimeout(timer);
        resolve();
      }
    });
    proc.stderr.on('data', chunk => process.stderr.write(chunk));
    proc.on('exit', code => {
      clearTimeout(timer);
      reject(new Error(`panel_harness.py encerrou cedo (${code})`));
    });
  });
  return proc;
}

async function postJson(url, body, headers = {}) {
  const resp = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify(body),
  });
  return { status: resp.status, headers: resp.headers, text: await resp.text() };
}

async function verifyMobileLayout(page, labelPrefix) {
  await page.setViewportSize({ width: 375, height: 812 });
  await page.waitForTimeout(150);
  const metrics = await page.evaluate(() => {
    const horizOverflow = document.documentElement.scrollWidth > document.documentElement.clientWidth + 1;
    const smallInputs = [];
    for (const el of document.querySelectorAll('input, select')) {
      const st = getComputedStyle(el);
      if (st.display === 'none' || st.visibility === 'hidden' || el.type === 'checkbox') continue;
      const rect = el.getBoundingClientRect();
      if (rect.width === 0 || rect.height === 0) continue;
      const fs = parseFloat(st.fontSize);
      if (fs < 16) smallInputs.push({ id: el.id, fs });
    }
    const smallButtons = [];
    for (const el of document.querySelectorAll('button')) {
      const st = getComputedStyle(el);
      if (st.display === 'none' || st.visibility === 'hidden') continue;
      const rect = el.getBoundingClientRect();
      if (rect.width === 0 || rect.height === 0) continue;
      if (rect.height < 44 || rect.width < 44) {
        smallButtons.push({ id: el.id || el.textContent.trim(), w: Math.round(rect.width), h: Math.round(rect.height) });
      }
    }
    return { horizOverflow, smallInputs, smallButtons };
  });
  check(!metrics.horizOverflow, `${labelPrefix}: sem rolagem horizontal em 375px`);
  check(metrics.smallInputs.length === 0, `${labelPrefix}: todos os inputs/selects >= 16px (${JSON.stringify(metrics.smallInputs)})`);
  check(metrics.smallButtons.length === 0, `${labelPrefix}: todos os botoes/abas >= 44px (${JSON.stringify(metrics.smallButtons)})`);
  await page.setViewportSize({ width: 1280, height: 800 });
}

async function runSimulatorSuite(baseUrl) {
  const browser = await playwright.chromium.launch({ headless: true });
  const context = await browser.newContext();
  const page = await context.newPage();
  const consoleErrors = [];
  page.on('pageerror', err => consoleErrors.push(err.message));
  page.on('console', msg => {
    if (msg.type() === 'error' &&
        !msg.text().startsWith('Failed to load resource: the server responded with a status of') &&
        !msg.text().includes('net::ERR_FAILED')) {
      consoleErrors.push(msg.text());
    }
  });

  try {
    // --- A. First access on AP without app ---
    const firstResp = await page.goto(`${baseUrl}/`, { waitUntil: 'networkidle' });
    check(firstResp.status() === 200, 'A1: GET / no AP retorna 200 sem exigir Bearer');
    check((firstResp.headers()['cache-control'] || '').includes('no-store'), 'A2: Cache-Control: no-store');
    check((firstResp.headers()['x-content-type-options'] || '').includes('nosniff'), 'A3: X-Content-Type-Options: nosniff');
    check((firstResp.headers()['content-security-policy'] || '').includes("default-src 'none'"), 'A4: CSP estrita sem CDN');

    const cookies = await context.cookies(baseUrl);
    const sidCookie = cookies.find(c => c.name === 'ir_sid');
    check(Boolean(sidCookie && sidCookie.httpOnly && sidCookie.sameSite === 'Strict'),
      'A5: cookie de sessao ir_sid tem HttpOnly e SameSite=Strict');

    // Legacy /saveCredentials removed -> 404 in AP
    const legacyApRes = await fetch(`${baseUrl}/saveCredentials`, { method: 'POST', body: 'ssid=x' });
    check(legacyApRes.status === 404, 'A6: rota legada POST /saveCredentials removida (404 no AP)');

    await page.waitForSelector('#banner-ap:not(.hidden)');
    const apText = await page.textContent('#banner-ap');
    check(apText.includes('ESP32 IR Gateway') && apText.includes('Wi-Fi'),
      'A7: AP inicial explica o aparelho e proxima acao');
    const nopassText = await page.textContent('#banner-nopass');
    check(
      nopassText.includes('qualquer aparelho na sua rede') &&
      nopassText.includes('trocar o Wi-Fi') &&
      nopassText.includes('rotacionar o token') &&
      nopassText.includes('senha de administrador'),
      'C1: aviso fixo de modo sem senha declara alcance completo (IR, Wi-Fi, token e senha admin)',
    );

    // Mobile responsive check on Wi-Fi tab
    await verifyMobileLayout(page, 'Mobile-AP-WiFi');

    // Validation error BEFORE restart (short Wi-Fi password)
    await page.fill('#wifi-ssid', 'MinhaRede2G');
    await page.fill('#wifi-pass', 'curta');
    await page.click('#btn-wifi-prepare');
    const badWifiMsg = await page.textContent('#wifi-msg');
    check(badWifiMsg.includes('curta'), 'A8: erro de validacao de senha Wi-Fi aparece antes de reiniciar');

    // Save valid Wi-Fi in AP mode -> countdown + mDNS + next steps
    await page.fill('#wifi-pass', 'SenhaValida123');
    await page.click('#btn-wifi-prepare');
    await page.waitForSelector('#wifi-countdown-box:not(.hidden)');
    const cdText = await page.textContent('#wifi-countdown-box');
    check(cdText.includes('Reiniciando') && cdText.includes('.local') && cdText.includes('volte ao AP esp32ir-'),
      'A9: pos-salvamento exibe contagem regressiva, mDNS, proximo passo e fallback AP');

    // Reload enters STA mode
    await page.reload({ waitUntil: 'networkidle' });
    await page.waitForSelector('#mode-badge');
    const badgeSta = await page.textContent('#mode-badge');
    const hdrSta = await page.textContent('#hdr-meta');
    check(badgeSta.includes('STA conectado') && hdrSta.includes('.local'),
      'A10: apos reiniciar sobe em STA exibindo IP e mDNS');

    const legacyStaRes = await fetch(`${baseUrl}/saveCredentials`, { method: 'POST', body: 'ssid=x' });
    check(legacyStaRes.status === 404, 'A11: POST /saveCredentials tambem retorna 404 em STA');

    // Check all 3 tabs visible & responsive in STA
    await verifyMobileLayout(page, 'Mobile-STA-IR');

    // --- B. Wi-Fi switch in STA with confirmation + fallback to AP without losing token/lan ---
    const infoBeforeWifi = await (await fetch(`${baseUrl}/__harness/info`)).json();
    await page.click('[data-tab="wifi"]');
    await page.fill('#wifi-ssid', 'RedeErrada2G');
    await page.fill('#wifi-pass', 'wrongpass-fail');
    await page.click('#btn-wifi-prepare');
    await page.waitForSelector('#wifi-confirm-box:not(.hidden)');
    check((await page.textContent('#wifi-confirm-box')).includes('volte ao AP esp32ir-'),
      'B1: troca de Wi-Fi em STA exige confirmacao com instrucao de retorno ao AP');
    await page.click('#btn-wifi-confirm');
    await page.waitForSelector('#wifi-countdown-box:not(.hidden)');
    const infoAfterFail = await (await fetch(`${baseUrl}/__harness/info`)).json();
    check(infoAfterFail.mode === 'ap' && infoAfterFail.api_token === infoBeforeWifi.api_token &&
          JSON.stringify(infoAfterFail.trusted_lan) === JSON.stringify(infoBeforeWifi.trusted_lan),
      'B2: credencial errada volta ao AP preservando token e lista lan');

    // Reload in AP shows fallback reason; save good Wi-Fi returns to STA
    await page.reload({ waitUntil: 'networkidle' });
    check((await page.textContent('#banner-ap')).includes('Falha de autenticacao'),
      'B3: retorno ao AP mostra motivo simples em PT-BR');
    await page.fill('#wifi-ssid', 'Bancada-2G');
    await page.fill('#wifi-pass', 'SenhaCerta123');
    await page.click('#btn-wifi-prepare');
    await page.waitForSelector('#wifi-countdown-box:not(.hidden)');
    await page.reload({ waitUntil: 'networkidle' });
    check((await page.textContent('#mode-badge')).includes('STA conectado'),
      'B4: credencial certa restaura STA normalmente');

    // --- E. Shared IR flows & Limits ---
    await page.click('[data-tab="ir"]');
    await page.fill('#cap-name', 'Vazio');
    await page.click('#btn-save-cap');
    await page.waitForFunction(() => document.getElementById('cap-save-msg').textContent.includes('Aponte o controle'));
    check(true, 'E1: salvar sem captura orienta "Aponte o controle e pressione uma tecla"');

    await page.click('#btn-learn-start');
    await page.waitForFunction(() => document.getElementById('cap-badge').textContent.includes('Capturando'));
    await postJson(`${baseUrl}/__harness/inject_ir`, { protocol: 'NEC', value: '20DF10EF', bits: 32 });
    await page.click('#btn-ir-refresh');
    await page.waitForSelector('#cap-preview:not(.hidden)');
    check((await page.textContent('#cap-preview')).includes('NEC') &&
          (await page.textContent('#cap-preview')).includes('20DF10EF'),
      'E2: painel exibe sinal IR capturado (protocolo, valor e bits)');

    await page.fill('#cap-name', 'TV Power');
    await page.click('#btn-save-cap');
    await page.waitForFunction(() => document.getElementById('sig-count').textContent.trim() === '1 de 16');
    check(true, 'E3: sinal salvo aparece na lista e contador "1 de 16"');

    await page.fill('#cap-name', 'tv power');
    await page.click('#btn-save-cap');
    await page.waitForFunction(() => document.getElementById('cap-save-msg').textContent.includes('Já existe'));
    check(true, 'E4: nome repetido rejeitado com mensagem clara');

    await page.check('#cap-overwrite');
    await page.click('#btn-save-cap');
    await page.waitForFunction(() => document.getElementById('cap-save-msg').textContent.includes('salvo na NVS'));
    check(true, 'E5: sobrescrita explicita atualiza sinal existente');

    await page.click('#sig-list button:has-text("Emitir")');
    await page.waitForFunction(() => document.getElementById('sig-action-msg').textContent.includes('bancada física'));
    check(true, 'E6: emissao de sinal salvo mostra resultado real do driver + nota da bancada fisica');

    await page.selectOption('#direct-proto', 'NEC');
    await page.fill('#direct-bits', '16');
    await page.fill('#direct-value', '20DF10EF');
    await page.click('#btn-direct-send');
    check((await page.textContent('#direct-msg')).includes('incompatíveis'),
      'E7: bits incompativeis bloqueados com mensagem clara');

    await page.selectOption('#direct-proto', 'SONY');
    await page.fill('#direct-bits', '12');
    await page.fill('#direct-value', '0xA90');
    await page.click('#btn-direct-send');
    await page.waitForFunction(() => document.getElementById('direct-msg').textContent.includes('driver IR'));
    check(true, 'E8: envio direto IR concluido pelo servico compartilhado');

    // H1: Network error resilience (try/catch/finally re-enables button and shows PT-BR error)
    await page.route('**/panel/ir/send', route => route.abort());
    await page.click('#btn-direct-send');
    await page.waitForFunction(() => document.getElementById('direct-msg').textContent.includes('Sem resposta do gateway'));
    const btnReenabled = await page.evaluate(() => !document.getElementById('btn-direct-send').disabled);
    await page.unroute('**/panel/ir/send');
    check(btnReenabled, 'H1: falha de rede em acao assincrona mostra erro PT-BR e destrava botao (try/catch/finally)');

    // Fill to 16 signals and verify limit enforcement
    for (let i = 2; i <= 16; i++) {
      await page.fill('#direct-name', `Botao_${i}`);
      await page.click('#btn-direct-save');
      await page.waitForFunction(expected => document.getElementById('sig-count').textContent.trim() === expected, `${i} de 16`);
    }
    await page.fill('#direct-name', 'Estouro17');
    await page.click('#btn-direct-save');
    await page.waitForFunction(() => document.getElementById('direct-msg').textContent.includes('Limite de 16'));
    check(true, 'E9: limite maximo de 16 comandos aplicado e informado claramente');

    await page.click('#sig-list button:has-text("Apagar")');
    await page.waitForFunction(() => document.getElementById('sig-count').textContent.trim() === '15 de 16');
    check(true, 'E10: exclusao de comando libera slot (15 de 16)');

    // --- E11-E16: Limited RAW capture (synthetic MIRAGE 243 pulses), pending-overwrite protection, API v1 preservation, and 4 explicit diagnostics ---
    await page.click('#btn-learn-start');
    await page.waitForFunction(() => document.getElementById('cap-badge').textContent.includes('Capturando'));
    await postJson(`${baseUrl}/__harness/inject_ir`, {
      kind: 'raw',
      raw_pulses: 243,
      freq_khz: 38,
      detected_protocol: 'MIRAGE',
      detected_bits: 120,
    });
    await page.click('#btn-ir-refresh');
    await page.waitForFunction(() => document.getElementById('cap-badge').textContent.includes('RAW capturado'));
    const rawPreview = await page.textContent('#cap-preview');
    check(rawPreview.includes('RAW (243 pulsos, 38 kHz)') && rawPreview.includes('MIRAGE (120 bits)'),
      'E11a: painel exibe captura RAW MIRAGE (243 pulsos, 38 kHz, 120 bits)');

    // Subsequent NEC frame + repeat MUST NOT overwrite pending MIRAGE RAW in Captured state
    await postJson(`${baseUrl}/__harness/inject_ir`, { protocol: 'NEC', value: '51A2C3D4', bits: 32 });
    await postJson(`${baseUrl}/__harness/inject_ir`, { repeat: true, protocol: 'NEC', raw_pulses: 3 });
    await page.click('#btn-ir-refresh');
    const rawPreviewAfterNec = await page.textContent('#cap-preview');
    check((await page.textContent('#cap-badge')).includes('RAW capturado') &&
          rawPreviewAfterNec.includes('RAW (243 pulsos, 38 kHz)') &&
          rawPreviewAfterNec.includes('MIRAGE (120 bits)'),
      'E11b: quadro NEC e repeat subsequentes NAO sobrescrevem captura RAW MIRAGE pendente na UI');

    // Verify API v1 stays backward-compatible and ignores RAW without consuming it
    const tokBeforeRaw = (await (await fetch(`${baseUrl}/__harness/info`)).json()).api_token;
    const statusDuringRaw = await (await fetch(`${baseUrl}/status`, { headers: { Authorization: `Bearer ${tokBeforeRaw}` } })).json();
    const learnDuringRaw = await fetch(`${baseUrl}/learn`, { headers: { Authorization: `Bearer ${tokBeforeRaw}` } });
    check(statusDuringRaw.last_captured.valid === false && learnDuringRaw.status === 204,
      'E12: API v1 (/status e /learn) preserva contrato ignorando RAW sem consumi-lo');

    // Diagnostic 4: storage_error & raw_too_large during save preserve captured RAW signal
    await postJson(`${baseUrl}/__harness/set_storage_fail`, { mode: 'storage_error' });
    await page.fill('#cap-name', 'AC Fixture');
    await page.click('#btn-save-cap');
    await page.waitForFunction(() => document.getElementById('cap-save-msg').textContent.includes('storage_error'));
    check(true, 'E13a: falha de armazenamento NVS exibe diagnostico explicito storage_error');

    await postJson(`${baseUrl}/__harness/set_storage_fail`, { mode: 'raw_too_large' });
    await page.click('#btn-save-cap');
    await page.waitForFunction(() => document.getElementById('cap-save-msg').textContent.includes('raw_too_large'));
    check(true, 'E13b: blob RAW acima da cota exibe diagnostico explicito raw_too_large');

    await postJson(`${baseUrl}/__harness/set_storage_fail`, { mode: '' });
    await page.click('#btn-save-cap');
    await page.waitForFunction(() => document.getElementById('sig-count').textContent.trim() === '16 de 16');
    const rawListRow = page.locator('.sig-item', { hasText: 'AC Fixture' });
    check((await rawListRow.textContent()).includes('RAW (243 pulsos, 38 kHz)'),
      'E14: sinal RAW MIRAGE salvo aparece na lista identificado como RAW (243 pulsos, 38 kHz)');
    await rawListRow.locator('button:has-text("Emitir")').click();
    await page.waitForFunction(() => document.getElementById('sig-action-msg').textContent.includes('AC Fixture'));
    check(true, 'E15a: emissao de sinal RAW MIRAGE salvo funciona pelo painel');

    // Next capture cleanly clears previous saved capture and accepts NEC
    await page.click('#btn-learn-start');
    await page.waitForFunction(() => document.getElementById('cap-badge').textContent.includes('Capturando'));
    await postJson(`${baseUrl}/__harness/inject_ir`, { protocol: 'NEC', value: '51A2C3D4', bits: 32 });
    await page.click('#btn-ir-refresh');
    await page.waitForFunction(() => document.getElementById('cap-preview').textContent.includes('51A2C3D4'));
    check(true, 'E15b: nova captura apos salvar RAW limpa o slot anterior e captura NEC normalmente');

    // Diagnostics 1, 2, 3: no_signal, unsupported_protocol, overflow
    await postJson(`${baseUrl}/__harness/inject_diag`, { state: 'timeout', code: 'no_signal' });
    await page.click('#btn-ir-refresh');
    await page.waitForFunction(() => document.getElementById('cap-msg').textContent.includes('no_signal'));
    check((await page.textContent('#cap-badge')).includes('Sem sinal'),
      'E16a: diagnostico explicito de ausencia de sinal (no_signal)');

    await postJson(`${baseUrl}/__harness/inject_diag`, {
      state: 'error',
      code: 'unsupported_protocol',
      protocol: 'NEC_LIKE',
      bits: 32,
      pulses: 3,
    });
    await page.click('#btn-ir-refresh');
    await page.waitForFunction(() => document.getElementById('cap-msg').textContent.includes('unsupported_protocol'));
    check((await page.textContent('#cap-badge')).includes('Quadro não suportado') &&
          (await page.textContent('#cap-msg')).includes('NEC_LIKE'),
      'E16b: diagnostico explicito de quadro nao suportado (unsupported_protocol)');

    await postJson(`${baseUrl}/__harness/inject_diag`, {
      state: 'error',
      code: 'overflow',
      protocol: 'DAIKIN',
      bits: 312,
      pulses: 620,
      hw_overflow: false,
    });
    await page.click('#btn-ir-refresh');
    await page.waitForFunction(() => document.getElementById('cap-msg').textContent.includes('overflow'));
    check((await page.textContent('#cap-badge')).includes('Estouro de buffer') &&
          (await page.textContent('#cap-msg')).includes('620 pulsos'),
      'E16c: diagnostico explicito de estouro de buffer (overflow)');

    // --- C. Login optional: confirmation in no-password mode, logout, rate-limit, sliding cookie, fail-closed ---
    await page.click('[data-tab="access"]');
    await verifyMobileLayout(page, 'Mobile-STA-Access');

    // Fidelity check: /login when auth disabled returns 200 authenticated:true
    const loginNoAuth = await page.evaluate(async () => {
      const st = await (await fetch('/panel/state')).json();
      const r = await fetch('/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': st.csrf_token },
        body: JSON.stringify({ password: 'anything' }),
      });
      return { status: r.status, body: await r.json() };
    });
    check(loginNoAuth.status === 200 && loginNoAuth.body.authenticated === true,
      'C2: POST /login com auth desligada alinha com firmware (200 authenticated:true)');

    // Confirmation mismatch rejected
    await page.fill('#auth-new-pass', 'AdminPass123');
    await page.fill('#auth-new-pass2', 'Different123');
    await page.click('#btn-auth-save');
    check((await page.textContent('#auth-msg')).includes('não coincide'),
      'C3: confirmacao de senha divergente rejeitada');

    // Enable login from no-password mode -> requires explicit inline confirmation
    await page.fill('#auth-new-pass', 'AdminPass123');
    await page.fill('#auth-new-pass2', 'AdminPass123');
    await page.click('#btn-auth-save');
    await page.waitForSelector('#auth-set-confirm-box:not(.hidden)');
    check((await page.textContent('#auth-set-confirm-box')).includes('só pela USB'),
      'C4: criacao inicial de senha no modo sem senha exige confirmacao explicita');
    await page.click('#btn-auth-set-confirm');
    await page.waitForSelector('#btn-logout:not(.hidden)');
    check(await page.isHidden('#banner-nopass'), 'C5: login ativado oculta faixa sem senha e exibe botao Sair');

    // Sliding TTL cookie refresh check + authenticated session survives anonymous GET flood
    const adminCookieBeforeFlood = (await context.cookies(baseUrl)).map(c => `${c.name}=${c.value}`).join('; ');
    for (let i = 0; i < 10; i++) {
      await fetch(`${baseUrl}/`);
    }
    const stateRefreshRes = await fetch(`${baseUrl}/panel/state`, { headers: { Cookie: adminCookieBeforeFlood } });
    const refreshCookieHdr = stateRefreshRes.headers.get('set-cookie') || '';
    const stateAfterFlood = await stateRefreshRes.json();
    check(stateAfterFlood.authenticated === true && refreshCookieHdr.includes('Max-Age=1800') &&
          refreshCookieHdr.includes('HttpOnly') && refreshCookieHdr.includes('SameSite=Strict'),
      'C6: sessao admin sobrevive a flood anonimo e reemite Set-Cookie deslizante (Max-Age=1800)');

    // Logout locks panel
    await page.click('#btn-logout');
    await page.waitForSelector('#login-view:not(.hidden)');
    check((await page.textContent('#login-view')).includes('só pela USB') &&
          (await page.textContent('#login-view')).includes('admin reset'),
      'C7: tela de login exibe instrucao de reset so pela USB');

    // Unauthenticated protected mutation returns 401
    const unauthCheck = await page.evaluate(async () => {
      const st = await (await fetch('/panel/state')).json();
      const r = await fetch('/panel/token/rotate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': st.csrf_token },
        body: JSON.stringify({ confirm: true }),
      });
      return r.status;
    });
    check(unauthCheck === 401, 'C8: rota mutavel do painel sem sessao autenticada retorna 401');

    // Wrong password + immediate second try triggers 429 rate-limit backoff
    await page.fill('#login-password', 'WrongPass123');
    await page.click('#btn-login');
    await page.waitForFunction(() => document.getElementById('login-status').textContent.includes('incorreta'));
    await page.fill('#login-password', 'WrongPass123');
    await page.click('#btn-login');
    await page.waitForFunction(() => document.getElementById('login-status').textContent.includes('Aguarde'));
    check(true, 'C9: erro de login aplica backoff/rate-limit (429)');

    await postJson(`${baseUrl}/__harness/reset_rate_limit`, {});
    await page.fill('#login-password', 'AdminPass123');
    await page.click('#btn-login');
    await page.waitForSelector('#app-view:not(.hidden)');
    check(true, 'C10: login valido desbloqueia o painel com sessao rotacionada');

    // --- D. App Bearer Token Rotation + G. Session x Bearer x CSRF Isolation ---
    await page.click('[data-tab="access"]');
    const oldToken = (await (await fetch(`${baseUrl}/__harness/info`)).json()).api_token;
    await page.click('#btn-token-prepare');
    await page.waitForSelector('#token-confirm-box:not(.hidden)');
    check((await page.textContent('#token-confirm-box')).includes('morre definitivamente no reinício'),
      'D1: rotacao de token exige confirmacao e avisa revogacao no reinicio');
    await page.click('#btn-token-confirm');
    await page.waitForSelector('#token-once-box:not(.hidden)');
    const newToken = (await page.textContent('#token-value')).trim();
    check(/^[0-9a-f]{64}$/.test(newToken) && newToken !== oldToken,
      'D2: novo token Bearer (64 hex) exibido uma vez');
    check(!page.url().includes(newToken), 'D3: token nunca aparece na URL');

    const oldApiRes = await fetch(`${baseUrl}/status`, { headers: { Authorization: `Bearer ${oldToken}` } });
    const newApiRes = await fetch(`${baseUrl}/status`, { headers: { Authorization: `Bearer ${newToken}` } });
    check(oldApiRes.status === 401 && newApiRes.status === 200,
      'D4: API Bearer recusa token antigo (401) e aceita novo token (200)');

    await page.click('[data-tab="ir"]');
    await page.click('[data-tab="access"]');
    check(await page.isHidden('#token-once-box') && (await page.textContent('#token-value')).trim() === '',
      'D5: token unico e ocultado/limpo ao trocar de aba');

    const cookieHeader = (await context.cookies(baseUrl)).map(c => `${c.name}=${c.value}`).join('; ');
    const apiWithCookie = await fetch(`${baseUrl}/status`, { headers: { Cookie: cookieHeader } });
    const learnWithCookie = await fetch(`${baseUrl}/learn`, { headers: { Cookie: cookieHeader } });
    const sendWithCookie = await postJson(`${baseUrl}/send`, { protocol: 'NEC', value: '1', bits: 32 }, { Cookie: cookieHeader });
    check(apiWithCookie.status === 401 && learnWithCookie.status === 401 && sendWithCookie.status === 401,
      'G1: cookie de sessao do painel NAO autentica /status, /learn ou /send (401)');

    const panelHomeBearer = await fetch(`${baseUrl}/`, { headers: { Authorization: `Bearer ${newToken}` } });
    const panelStateBearer = await fetch(`${baseUrl}/panel/state`, { headers: { Authorization: `Bearer ${newToken}` } });
    const panelMutBearer = await postJson(`${baseUrl}/panel/ir/send`, { protocol: 'NEC', value: '1', bits: 32 },
      { Authorization: `Bearer ${newToken}` });
    check(panelHomeBearer.status === 403 && !panelHomeBearer.headers.get('set-cookie') &&
          (await panelHomeBearer.text()).includes('Use o app na API'),
      'G2a: Bearer valido em GET / retorna 403 com aviso claro e sem Set-Cookie');
    check(panelStateBearer.status === 403 && panelMutBearer.status === 403,
      'G2b: Bearer valido nao abre nem muta rotas /panel/* (403)');

    const crossOriginRes = await postJson(`${baseUrl}/panel/ir/send`,
      { protocol: 'NEC', value: '1', bits: 32 },
      { Cookie: cookieHeader, Origin: 'http://evil.example', 'X-CSRF-Token': 'anything' });
    const missingCsrfRes = await postJson(`${baseUrl}/panel/ir/send`,
      { protocol: 'NEC', value: '1', bits: 32 },
      { Cookie: cookieHeader });
    check(crossOriginRes.status === 403 && missingCsrfRes.status === 403,
      'G3: POST cross-origin e POST sem CSRF recebem 403');

    // Change password and then disable password
    await page.fill('#auth-cur-pass', 'AdminPass123');
    await page.fill('#auth-new-pass', 'NewAdminPass9');
    await page.fill('#auth-new-pass2', 'NewAdminPass9');
    await page.click('#btn-auth-save');
    await page.waitForFunction(() => document.getElementById('auth-msg').textContent.includes('salva com hash'));
    check(true, 'C11: alteracao de senha do administrador funciona');

    // F1: Fail-closed corrupted NVS auth state recovered only via USB admin reset
    await postJson(`${baseUrl}/__harness/set_auth_corrupted`, { corrupted: true });
    await page.reload({ waitUntil: 'networkidle' });
    await page.waitForSelector('#corrupt-view:not(.hidden)');
    const corruptSend = await postJson(`${baseUrl}/panel/ir/send`, { protocol: 'NEC', value: '1', bits: 32 });
    check((await page.textContent('#corrupt-view')).includes('admin reset') && corruptSend.status === 503,
      'F1: NVS admin_auth corrompida falha fechado (503) e orienta admin reset pela USB');

    await postJson(`${baseUrl}/__harness/usb_admin_reset`, {});
    await page.reload({ waitUntil: 'networkidle' });
    await page.waitForSelector('#banner-nopass:not(.hidden)');
    check(true, 'F2: admin reset pela USB recupera o painel para modo sem senha explicito');

    check(consoleErrors.length === 0, `H2: zero erros JS/CSP ou unhandled rejections no console (${JSON.stringify(consoleErrors)})`);
  } finally {
    await browser.close();
  }
}

async function runRealBoardSuite(baseUrl, initialBearer) {
  const browser = await playwright.chromium.launch({ headless: true });
  const context = await browser.newContext();
  const page = await context.newPage();
  const consoleErrors = [];
  page.on('pageerror', err => consoleErrors.push(err.message));
  page.on('console', msg => {
    if (msg.type() === 'error' &&
        !msg.text().startsWith('Failed to load resource: the server responded with a status of') &&
        !msg.text().includes('net::ERR_FAILED')) {
      consoleErrors.push(msg.text());
    }
  });

  let finalToken = initialBearer;
  try {
    const resp = await page.goto(`${baseUrl}/`, { waitUntil: 'networkidle' });
    check(resp.status() === 200, 'REAL-1: GET / na placa real retorna 200 sem Bearer');
    check((resp.headers()['cache-control'] || '').includes('no-store'), 'REAL-2: Cache-Control: no-store na placa real');
    check((resp.headers()['x-content-type-options'] || '').includes('nosniff'), 'REAL-3: X-Content-Type-Options: nosniff');
    check((resp.headers()['content-security-policy'] || '').includes("default-src 'none'"), 'REAL-4: CSP estrita na placa real');

    const cookies = await context.cookies(baseUrl);
    const sidCookie = cookies.find(c => c.name === 'ir_sid');
    check(Boolean(sidCookie && sidCookie.httpOnly && sidCookie.sameSite === 'Strict'),
      'REAL-5: cookie ir_sid da placa real tem HttpOnly + SameSite=Strict');

    const legacyRes = await fetch(`${baseUrl}/saveCredentials`, { method: 'POST', body: 'ssid=x' });
    check(legacyRes.status === 404, 'REAL-6: rota legada POST /saveCredentials retorna 404 na placa real');

    await page.waitForSelector('#app-view:not(.hidden)');
    check((await page.textContent('#mode-badge')).includes('STA conectado'), 'REAL-7: placa real exibe STA conectado');
    const nopassBanner = await page.textContent('#banner-nopass');
    check(nopassBanner.includes('trocar o Wi-Fi') && nopassBanner.includes('rotacionar o token') &&
          nopassBanner.includes('senha de administrador'),
      'REAL-8: aviso explicito de modo sem senha declara alcance completo na placa real');

    await verifyMobileLayout(page, 'REAL-Mobile-IR');

    // IR flows on real ESP32
    await page.click('#btn-learn-start');
    await page.waitForFunction(() => document.getElementById('cap-badge').textContent.includes('Capturando'));
    await page.click('#btn-learn-cancel');
    await page.waitForFunction(() => document.getElementById('cap-badge').textContent.includes('Pronto'));
    check(true, 'REAL-9: iniciar e cancelar captura IR funcionam na placa real');

    await page.selectOption('#direct-proto', 'NEC');
    await page.fill('#direct-bits', '32');
    await page.fill('#direct-value', '0x01020304');
    await page.click('#btn-direct-send');
    await page.waitForFunction(() => document.getElementById('direct-msg').textContent.includes('driver IR'));
    check(true, 'REAL-10: envio direto IR (NEC 32b) pelo painel funciona na placa real');

    await page.fill('#direct-name', 'BenchBtn');
    await page.click('#btn-direct-save');
    await page.waitForFunction(() => document.getElementById('sig-list').textContent.includes('BenchBtn'));
    check(true, 'REAL-11: comando salvo em NVS aparece na lista da placa real');

    const benchRow = page.locator('.sig-item', { hasText: 'BenchBtn' });
    await benchRow.locator('button:has-text("Emitir")').click();
    await page.waitForFunction(() => document.getElementById('sig-action-msg').textContent.includes('bancada física'));
    check(true, 'REAL-12: emissao de comando salvo via servico IR compartilhado funciona na placa real');

    await benchRow.locator('button:has-text("Apagar")').click();
    await page.waitForFunction(() => !document.getElementById('sig-list').textContent.includes('BenchBtn'));
    check(true, 'REAL-13: remocao de comando salvo em NVS funciona na placa real');

    // Enable login (with confirmation box in no-password mode) -> sliding cookie + flood resilience -> logout -> 429 -> login
    await page.click('[data-tab="access"]');
    await page.fill('#auth-new-pass', 'BancadaPass1');
    await page.fill('#auth-new-pass2', 'BancadaPass1');
    await page.click('#btn-auth-save');
    await page.waitForSelector('#auth-set-confirm-box:not(.hidden)');
    await page.click('#btn-auth-set-confirm');
    await page.waitForSelector('#btn-logout:not(.hidden)');
    check(await page.isHidden('#banner-nopass'), 'REAL-14: login PBKDF2 ativado com confirmacao na NVS da placa real');

    const adminCookie = (await context.cookies(baseUrl)).map(c => `${c.name}=${c.value}`).join('; ');
    for (let i = 0; i < 6; i++) {
      await fetch(`${baseUrl}/`);
    }
    const refreshRes = await fetch(`${baseUrl}/panel/state`, { headers: { Cookie: adminCookie } });
    const refreshHdr = refreshRes.headers.get('set-cookie') || '';
    const refreshJson = await refreshRes.json();
    check(refreshJson.authenticated === true && refreshHdr.includes('Max-Age=1800'),
      'REAL-15: sessao admin sobrevive a GETs anonimos e reemite Set-Cookie deslizante na placa real');

    await page.click('#btn-logout');
    await page.waitForSelector('#login-view:not(.hidden)');
    check(true, 'REAL-16: logout bloqueia o painel na placa real');

    await page.fill('#login-password', 'Errada12345');
    await page.click('#btn-login');
    await page.waitForFunction(() => document.getElementById('login-status').textContent.includes('incorreta'));
    await page.fill('#login-password', 'Errada12345');
    await page.click('#btn-login');
    await page.waitForFunction(() => document.getElementById('login-status').textContent.includes('Aguarde'));
    check(true, 'REAL-17: backoff/rate-limit 429 comprovado na placa real');

    await page.waitForTimeout(2300);
    await page.fill('#login-password', 'BancadaPass1');
    await page.click('#btn-login');
    await page.waitForSelector('#app-view:not(.hidden)');
    check(true, 'REAL-18: login valido na placa real desbloqueia painel apos backoff');

    // Rotate Bearer via panel
    await page.click('[data-tab="access"]');
    await page.click('#btn-token-prepare');
    await page.waitForSelector('#token-confirm-box:not(.hidden)');
    await page.click('#btn-token-confirm');
    await page.waitForSelector('#token-once-box:not(.hidden)');
    finalToken = (await page.textContent('#token-value')).trim();
    check(/^[0-9a-f]{64}$/.test(finalToken), 'REAL-19: rotacao de Bearer pelo painel gerou novo token 64-hex na placa real');

    if (initialBearer) {
      const oldRes = await fetch(`${baseUrl}/status`, { headers: { Authorization: `Bearer ${initialBearer}` } });
      check(oldRes.status === 401, 'REAL-20: Bearer anterior recusado (401) na placa real apos rotacao no painel');
    }
    const newRes = await fetch(`${baseUrl}/status`, { headers: { Authorization: `Bearer ${finalToken}` } });
    check(newRes.status === 200, 'REAL-21: novo Bearer aceito (200) em GET /status na placa real');

    // Strict isolation & CSRF checks against real board
    const cookieHeader = (await context.cookies(baseUrl)).map(c => `${c.name}=${c.value}`).join('; ');
    const cookieApi = await fetch(`${baseUrl}/status`, { headers: { Cookie: cookieHeader } });
    const bearerPanel = await fetch(`${baseUrl}/panel/state`, { headers: { Authorization: `Bearer ${finalToken}` } });
    const bearerRoot = await fetch(`${baseUrl}/`, { headers: { Authorization: `Bearer ${finalToken}` } });
    const noCsrf = await postJson(`${baseUrl}/panel/ir/send`, { protocol: 'NEC', value: '1', bits: 32 }, { Cookie: cookieHeader });
    const badOrigin = await postJson(`${baseUrl}/panel/ir/send`, { protocol: 'NEC', value: '1', bits: 32 },
      { Cookie: cookieHeader, Origin: 'http://evil.example', 'X-CSRF-Token': 'bad' });
    check(cookieApi.status === 401 && bearerPanel.status === 403 && bearerRoot.status === 403 &&
          !bearerRoot.headers.get('set-cookie') && noCsrf.status === 403 && badOrigin.status === 403,
      'REAL-22: isolamento Sessao x Bearer e protecao CSRF/Origin comprovados na placa real');

    // Disable password cleanly so board returns to documented default state
    await page.fill('#auth-dis-pass', 'BancadaPass1');
    await page.click('#btn-auth-disable');
    await page.waitForSelector('#banner-nopass:not(.hidden)');
    check(true, 'REAL-23: desativacao do login na placa real restaura modo sem senha explicito');

    check(consoleErrors.length === 0, `REAL-24: zero erros JS/CSP no console (${JSON.stringify(consoleErrors)})`);
  } finally {
    await browser.close();
  }
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.targetUrl) {
    console.log('Executando suite Playwright contra placa real...');
    await runRealBoardSuite(args.targetUrl, args.initialBearer);
    console.log(`ALL REAL-BOARD BROWSER CHECKS PASSED (${checks} checks)`);
    return;
  }

  const harness = await startHarness(args.port);
  try {
    await runSimulatorSuite(`http://127.0.0.1:${args.port}`);
    console.log(`ALL SIMULATOR BROWSER CHECKS PASSED (${checks} checks)`);
  } finally {
    harness.kill();
  }
}

main().catch(err => {
  console.error('ERRO:', err.message);
  process.exit(1);
});
