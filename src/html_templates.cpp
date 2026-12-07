#include "html_templates.h"

const char HTML_PANEL[] = R"HTML(<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ESP32 IR Gateway — Painel Local</title>
<link rel="stylesheet" href="/app.css">
</head>
<body>
<div class="wrap">
  <header class="topbar">
    <div>
      <h1>ESP32 IR Gateway</h1>
      <p id="hdr-meta" class="muted">Carregando estado do gateway...</p>
    </div>
    <div class="topbar-actions">
      <span id="mode-badge" class="badge">Carregando</span>
      <button id="btn-logout" type="button" class="btn secondary hidden">Sair</button>
    </div>
  </header>

  <div id="banner-nopass" class="banner warn hidden" role="status">
    <strong>Modo sem senha ativo (somente LAN autorizada):</strong> qualquer aparelho na sua rede, ou no CIDR liberado por <code>lan</code>, controla o IR e também pode trocar o Wi-Fi, rotacionar o token do app e definir uma senha de administrador. Configure uma senha em <strong>Acesso / App</strong> se quiser restringir o painel.
  </div>

  <div id="banner-ap" class="banner info hidden" role="status">
    <strong>Modo de configuração inicial (AP):</strong> este é o ESP32 IR Gateway. Informe sua rede Wi-Fi 2,4 GHz na aba <strong>Wi-Fi</strong> para conectar à rede local. <span id="ap-reason"></span>
  </div>

  <div id="global-msg" class="banner hidden" role="alert"></div>

  <section id="corrupt-view" class="card hidden" aria-label="Painel bloqueado por erro na NVS">
    <h2>Painel bloqueado por segurança</h2>
    <p class="status-text err">A configuração de senha de administrador na NVS está corrompida ou indisponível. Por segurança, o painel não abre em modo sem senha.</p>
    <div class="note">
      <strong>Como recuperar (só pela USB):</strong> conecte a placa na serial USB a 115200 baud e envie <code>admin reset</code> (ou <code>admin set &lt;nova_senha&gt;</code>) para restaurar o acesso com segurança.
    </div>
  </section>

  <section id="login-view" class="card hidden" aria-label="Entrar no painel">
    <h2>Entrar no painel</h2>
    <p class="muted">Este gateway está protegido por senha de administrador. Use o app na API ou entre no painel pela sessão web.</p>
    <form id="form-login" class="stack">
      <label>Senha do administrador
        <input id="login-password" type="password" autocomplete="current-password" required maxlength="64">
      </label>
      <button id="btn-login" type="submit" class="btn primary">Entrar</button>
    </form>
    <p id="login-status" class="status-text" role="status"></p>
    <div class="note">
      <strong>Esqueceu a senha?</strong> O reset de senha é feito <strong>só pela USB</strong>: abra a serial a 115200 baud e envie <code>admin reset</code> (ou <code>admin off</code>).
    </div>
  </section>

  <main id="app-view" class="hidden">
    <nav class="tabs" role="tablist" aria-label="Seções do painel">
      <button type="button" class="tab active" data-tab="ir" role="tab" aria-selected="true">Controle IR</button>
      <button type="button" class="tab" data-tab="wifi" role="tab" aria-selected="false">Wi-Fi</button>
      <button type="button" class="tab" data-tab="access" role="tab" aria-selected="false">Acesso / App</button>
    </nav>

    <section id="tab-ir" class="tab-panel" role="tabpanel">
      <div class="card">
        <div class="row-between">
          <h2>Captura / Aprendizado IR</h2>
          <span id="cap-badge" class="badge">Aguardando ação</span>
        </div>
        <p class="muted small">Aceita protocolos decodificados (<code>NEC</code>, <code>SAMSUNG</code>, <code>SONY</code>, <code>JVC</code>, <code>PANASONIC</code>) ou aprendizado <code>RAW</code> limitado (até 448 pulsos em 38 kHz; buffer RX 1024 / timeout 50 ms).</p>
        <p id="cap-msg" class="status-text">Nenhum sinal capturado ainda. Aponte o controle e pressione uma tecla.</p>
        <div id="cap-preview" class="codebox hidden"></div>
        <div class="btn-row">
          <button id="btn-learn-start" type="button" class="btn primary">Iniciar captura</button>
          <button id="btn-learn-cancel" type="button" class="btn secondary hidden">Cancelar captura</button>
          <button id="btn-ir-refresh" type="button" class="btn secondary">Atualizar estado</button>
        </div>
        <form id="form-save-cap" class="stack sep">
          <label>Salvar sinal capturado com nome (até 16 caracteres)
            <input id="cap-name" type="text" maxlength="16" placeholder="Ex: TV Power">
          </label>
          <label class="check-row">
            <input id="cap-overwrite" type="checkbox">
            <span>Sobrescrever se o nome já existir</span>
          </label>
          <button id="btn-save-cap" type="submit" class="btn primary">Salvar sinal capturado</button>
        </form>
        <p id="cap-save-msg" class="status-text" role="status"></p>
      </div>

      <div class="card">
        <div class="row-between">
          <h2>Comandos IR salvos</h2>
          <span id="sig-count" class="badge">0 de 16</span>
        </div>
        <p class="muted">Armazenados em NVS (máximo de 16 comandos, nome de até 16 caracteres).</p>
        <p id="sig-action-msg" class="status-text" role="status"></p>
        <div id="sig-list" class="sig-list"></div>
      </div>

      <div class="card">
        <h2>Envio direto IR</h2>
        <p class="muted">Envia um comando diretamente pelo serviço IR compartilhado ou salva manualmente.</p>
        <form id="form-direct-ir" class="stack">
          <div class="grid2">
            <label>Protocolo
              <select id="direct-proto"></select>
            </label>
            <label>Bits
              <input id="direct-bits" type="number" min="1" max="64" value="32" required>
            </label>
          </div>
          <p id="proto-hint" class="muted small"></p>
          <label>Valor hexadecimal
            <input id="direct-value" type="text" maxlength="18" placeholder="Ex: 20DF10EF ou 0x20DF10EF" required>
          </label>
          <label>Nome (opcional, só para salvar na lista — até 16 caracteres)
            <input id="direct-name" type="text" maxlength="16" placeholder="Ex: Ar Ligar">
          </label>
          <div class="btn-row">
            <button id="btn-direct-send" type="submit" class="btn primary">Enviar comando IR</button>
            <button id="btn-direct-save" type="button" class="btn secondary">Salvar na lista</button>
          </div>
        </form>
        <p id="direct-msg" class="status-text" role="status"></p>
      </div>
    </section>

    <section id="tab-wifi" class="tab-panel hidden" role="tabpanel">
      <div class="card">
        <h2>Estado da conexão Wi-Fi</h2>
        <dl id="wifi-info" class="kv"></dl>
        <p class="note small">Dica: no modo conectado (STA), você pode usar o IP acima ou o nome mDNS (<code>.local</code>). Para parear o app separado, use a aba <strong>Acesso / App</strong> ou o comando <code>pair</code> pela serial USB.</p>
      </div>

      <div class="card">
        <h2>Configurar ou trocar rede Wi-Fi</h2>
        <p class="muted">A senha salva nunca é exibida. Ao salvar, apenas a credencial Wi-Fi é atualizada (o token do app, a lista <code>lan</code>, a senha do painel e os comandos IR são preservados).</p>
        <form id="form-wifi" class="stack">
          <label>Nome da rede (SSID, até 32 caracteres)
            <input id="wifi-ssid" type="text" maxlength="32" required autocomplete="off">
          </label>
          <label>Senha Wi-Fi (8 a 64 caracteres; vazio só para rede aberta)
            <input id="wifi-pass" type="password" maxlength="64" autocomplete="new-password">
          </label>
          <button id="btn-wifi-prepare" type="submit" class="btn primary">Salvar Wi-Fi e reiniciar</button>
        </form>

        <div id="wifi-confirm-box" class="confirm-box hidden">
          <p><strong>Confirmar troca de rede Wi-Fi?</strong> O gateway vai salvar as novas credenciais e reiniciar. Se não conectar em ~20 s, volte ao AP <code id="wifi-confirm-ap">esp32ir-...</code>.</p>
          <div class="btn-row">
            <button id="btn-wifi-confirm" type="button" class="btn danger">Confirmar e reiniciar</button>
            <button id="btn-wifi-cancel" type="button" class="btn secondary">Cancelar</button>
          </div>
        </div>

        <div id="wifi-countdown-box" class="banner info hidden" role="status"></div>
        <p id="wifi-msg" class="status-text" role="status"></p>
      </div>

      <div class="card">
        <h2>Recuperação para modo AP</h2>
        <p class="muted">Reinicia o gateway em modo AP temporário (<code>192.168.4.1</code>) sem apagar o token, a lista <code>lan</code> nem os comandos salvos. Pela USB você também pode usar <code>wifi ap</code> ou <code>wifi clear</code>.</p>
        <button id="btn-ap-prepare" type="button" class="btn secondary">Voltar ao modo AP (recuperação)</button>
        <div id="ap-confirm-box" class="confirm-box hidden">
          <p><strong>Confirmar reinício em modo AP?</strong> O gateway desconectará da LAN atual e abrirá o AP de recuperação.</p>
          <div class="btn-row">
            <button id="btn-ap-confirm" type="button" class="btn danger">Confirmar modo AP</button>
            <button id="btn-ap-cancel" type="button" class="btn secondary">Cancelar</button>
          </div>
        </div>
        <p id="ap-msg" class="status-text" role="status"></p>
      </div>
    </section>

    <section id="tab-access" class="tab-panel hidden" role="tabpanel">
      <div class="card">
        <h2>Login do painel (administrador)</h2>
        <p id="auth-state-text" class="status-text"></p>
        <form id="form-auth-set" class="stack">
          <label id="wrap-cur-pass" class="hidden">Senha atual do administrador
            <input id="auth-cur-pass" type="password" maxlength="64" autocomplete="current-password">
          </label>
          <label>Nova senha do administrador (8 a 64 caracteres)
            <input id="auth-new-pass" type="password" minlength="8" maxlength="64" required autocomplete="new-password">
          </label>
          <label>Confirmar nova senha
            <input id="auth-new-pass2" type="password" minlength="8" maxlength="64" required autocomplete="new-password">
          </label>
          <button id="btn-auth-save" type="submit" class="btn primary">Salvar senha do painel</button>
        </form>

        <div id="auth-set-confirm-box" class="confirm-box hidden">
          <p><strong>Confirmar criação de senha de administrador?</strong> O painel passará a exigir login, todas as sessões abertas serão encerradas e o reset em caso de esquecimento é feito <strong>só pela USB</strong> (<code>admin reset</code>).</p>
          <div class="btn-row">
            <button id="btn-auth-set-confirm" type="button" class="btn danger">Confirmar e ativar senha</button>
            <button id="btn-auth-set-cancel" type="button" class="btn secondary">Cancelar</button>
          </div>
        </div>

        <div id="auth-disable-wrap" class="sep hidden">
          <h3>Desativar login (modo sem senha)</h3>
          <p class="muted">Somente permitido na rede local autorizada. Exibirá aviso fixo no painel.</p>
          <form id="form-auth-disable" class="stack">
            <label>Senha atual para confirmar desativação
              <input id="auth-dis-pass" type="password" maxlength="64" required autocomplete="current-password">
            </label>
            <button id="btn-auth-disable" type="submit" class="btn danger">Desativar senha do painel</button>
          </form>
        </div>

        <p id="auth-msg" class="status-text" role="status"></p>
        <div class="note">
          <strong>Recuperação:</strong> a senha é gravada apenas com hash e sal em NVS. Em caso de esquecimento, o reset é feito <strong>só pela USB</strong> com o comando <code>admin reset</code> (ou <code>admin off</code>).
        </div>
      </div>

      <div class="card">
        <h2>Token Bearer do app separado</h2>
        <p class="muted">O painel web não precisa do token Bearer. Use o token abaixo somente para parear o app separado na API HTTP (<code>/status</code>, <code>/protocols</code>, <code>/learn</code>, <code>/send</code>).</p>
        <p id="token-state-text" class="status-text"></p>
        <button id="btn-token-prepare" type="button" class="btn primary">Gerar / Rotacionar token do app</button>

        <div id="token-confirm-box" class="confirm-box hidden">
          <p><strong>Confirmar rotação do token do app?</strong> O token anterior será invalidado (morre definitivamente no reinício) e o app precisará de novo pareamento (<code>pair</code> ou cópia abaixo). O novo token será exibido <strong>uma única vez</strong>.</p>
          <div class="btn-row">
            <button id="btn-token-confirm" type="button" class="btn danger">Confirmar rotação</button>
            <button id="btn-token-cancel" type="button" class="btn secondary">Cancelar</button>
          </div>
        </div>

        <div id="token-once-box" class="token-box hidden" role="status">
          <p><strong>Novo token Bearer (exibido uma única vez — não será mostrado novamente):</strong></p>
          <div id="token-value" class="codebox break"></div>
          <div class="btn-row">
            <button id="btn-token-copy" type="button" class="btn primary">Copiar token</button>
            <button id="btn-token-hide" type="button" class="btn secondary">Ocultar agora</button>
          </div>
          <p class="small muted">Este token nunca é colocado na URL nem no histórico. O comando <code>pair</code> pela serial USB continua retornando o token atual.</p>
        </div>
        <p id="token-msg" class="status-text" role="status"></p>
      </div>
    </section>
  </main>
</div>
<script src="/app.js"></script>
</body>
</html>
)HTML";

const char PANEL_CSS[] = R"CSS(*{box-sizing:border-box}
html,body{margin:0;padding:0;background:#f4f6f9;color:#111827;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;line-height:1.45;overflow-x:hidden}
.wrap{max-width:760px;margin:0 auto;padding:12px 12px 32px}
.topbar{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:10px;margin-bottom:12px}
.topbar h1{margin:0;font-size:1.25rem}
.topbar-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.muted{color:#4b5563;margin:6px 0}
.small{font-size:0.9rem}
.hidden{display:none!important}
.badge{display:inline-flex;align-items:center;padding:6px 10px;border-radius:999px;font-size:0.85rem;font-weight:600;background:#e5e7eb;color:#1f2937}
.badge.ok{background:#dcfce7;color:#166534}
.badge.warn{background:#fef3c7;color:#92400e}
.badge.err{background:#fee2e2;color:#991b1b}
.banner{padding:12px 14px;border-radius:10px;margin-bottom:12px;border:1px solid transparent;font-size:0.95rem}
.banner.warn{background:#fffbeb;border-color:#f59e0b;color:#78350f}
.banner.info{background:#eff6ff;border-color:#60a5fa;color:#1e3a8a}
.banner.err{background:#fef2f2;border-color:#f87171;color:#991b1b}
.banner.ok{background:#f0fdf4;border-color:#4ade80;color:#166534}
.tabs{display:grid;grid-template-columns:repeat(3,1fr);gap:8px;margin-bottom:12px}
.tab{min-height:44px;min-width:44px;padding:10px 8px;border:1px solid #d1d5db;border-radius:10px;background:#fff;color:#1f2937;font-size:16px;font-weight:600;cursor:pointer}
.tab.active{background:#1d4ed8;color:#fff;border-color:#1d4ed8}
.card{background:#fff;border:1px solid #e5e7eb;border-radius:12px;padding:16px;margin-bottom:14px;box-shadow:0 1px 2px rgba(0,0,0,0.04)}
.card h2{margin:0 0 8px;font-size:1.1rem}
.card h3{margin:8px 0;font-size:1rem}
.row-between{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}
.stack{display:flex;flex-direction:column;gap:12px;margin-top:8px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:10px}
@media(max-width:460px){.grid2{grid-template-columns:1fr}}
label{display:flex;flex-direction:column;gap:5px;font-size:0.95rem;font-weight:500}
input[type=text],input[type=password],input[type=number],select{width:100%;min-height:44px;padding:10px 12px;font-size:16px;border:1px solid #cbd5e1;border-radius:8px;background:#fff;color:#111827}
.check-row{flex-direction:row;align-items:center;gap:10px;font-weight:400;min-height:44px}
.check-row input{width:20px;height:20px;margin:0;flex:0 0 auto}
.btn-row{display:flex;flex-wrap:wrap;gap:8px;margin-top:8px}
.btn{min-height:44px;min-width:44px;padding:10px 16px;border-radius:8px;border:1px solid transparent;font-size:16px;font-weight:600;cursor:pointer}
.btn.primary{background:#1d4ed8;color:#fff}
.btn.secondary{background:#fff;color:#1f2937;border-color:#cbd5e1}
.btn.danger{background:#b91c1c;color:#fff}
.btn:disabled{opacity:0.55;cursor:not-allowed}
.sep{margin-top:16px;padding-top:14px;border-top:1px solid #e5e7eb}
.status-text{margin:10px 0 0;font-size:0.95rem;min-height:1.2em}
.status-text.ok{color:#166534;font-weight:500}
.status-text.err{color:#991b1b;font-weight:500}
.status-text.info{color:#1e40af;font-weight:500}
.codebox{background:#111827;color:#f9fafb;padding:10px 12px;border-radius:8px;font-family:ui-monospace,Consolas,monospace;font-size:0.95rem;margin-top:8px;overflow-wrap:anywhere}
.break{word-break:break-all}
.note{margin-top:12px;padding:10px 12px;border-radius:8px;background:#f8fafc;border:1px solid #e2e8f0;font-size:0.92rem}
.confirm-box{margin-top:12px;padding:12px;border-radius:10px;background:#fef2f2;border:1px solid #fca5a5}
.token-box{margin-top:12px;padding:12px;border-radius:10px;background:#f0fdf4;border:1px solid #86efac}
.sig-list{display:flex;flex-direction:column;gap:8px;margin-top:10px}
.sig-item{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;padding:10px 12px;border:1px solid #e5e7eb;border-radius:10px;background:#f9fafb}
.sig-meta{display:flex;flex-direction:column;gap:2px;min-width:0}
.sig-name{font-weight:700;overflow-wrap:anywhere}
.sig-code{font-family:ui-monospace,Consolas,monospace;font-size:0.88rem;color:#374151}
.kv{display:grid;grid-template-columns:auto 1fr;gap:6px 12px;margin:8px 0}
.kv dt{font-weight:600;color:#374151}
.kv dd{margin:0;overflow-wrap:anywhere}
code{background:#e5e7eb;padding:1px 5px;border-radius:4px;font-size:0.92em}
)CSS";

const char PANEL_JS[] = R"JS((function(){
'use strict';
const PROTO_BITS={NEC:[32],SAMSUNG:[32],SONY:[12,15,20],JVC:[16],PANASONIC:[48]};
const $=id=>document.getElementById(id);
let state=null,csrf='',pollTimer=null,cdTimer=null,activeTab='ir',tabPicked=false;
let pendingWifi=null,pendingAuthSet=null;

function show(el,yes){el.classList.toggle('hidden',!yes);}
function setMsg(id,text,cls){
  const el=$(id);
  if(!el)return;
  el.textContent=text||'';
  el.className='status-text'+(cls?' '+cls:'');
}
function setGlobal(text,cls){
  const el=$('global-msg');
  if(!text){show(el,false);return;}
  el.textContent=text;
  el.className='banner '+(cls||'info');
  show(el,true);
}
function clearTokenBox(){
  $('token-value').textContent='';
  show($('token-once-box'),false);
}

async function runAction(btn,msgId,fn){
  const el=typeof btn==='string'?$(btn):btn;
  if(el)el.disabled=true;
  try{
    await fn();
  }catch(_){
    const txt='Sem resposta do gateway. Verifique a conexão ou aguarde o reinício.';
    if(msgId)setMsg(msgId,txt,'err');
    else setGlobal(txt,'err');
  }finally{
    if(el)el.disabled=false;
  }
}

function selectTab(name){
  activeTab=name;tabPicked=true;
  clearTokenBox();
  document.querySelectorAll('.tab').forEach(b=>{
    const on=b.dataset.tab===name;
    b.classList.toggle('active',on);
    b.setAttribute('aria-selected',on?'true':'false');
  });
  ['ir','wifi','access'].forEach(t=>show($('tab-'+t),t===name));
}

async function api(url,method,body){
  const opts={method:method||'GET',credentials:'same-origin',headers:{}};
  if(body!==undefined){
    opts.headers['Content-Type']='application/json';
    opts.headers['X-CSRF-Token']=csrf;
    opts.body=JSON.stringify(body);
  }else if(method&&method!=='GET'){
    opts.headers['X-CSRF-Token']=csrf;
  }
  const r=await fetch(url,opts);
  const ct=r.headers.get('Content-Type')||'';
  let data={};
  if(ct.indexOf('application/json')>=0){try{data=await r.json();}catch(_){}}
  return {ok:r.ok,status:r.status,data:data,retryAfter:r.headers.get('Retry-After')};
}

function errorText(res,fallback){
  const e=res.data&&res.data.error;
  if(e==='auth_corrupted'){
    return 'Configuração de senha admin corrompida na NVS. Execute admin reset pela serial USB.';
  }
  if(e==='wrong_password'){
    const s=(res.data&&res.data.retry_after)||res.retryAfter;
    return s?'Senha incorreta. Aguarde '+s+' s antes de tentar novamente.':'Senha atual incorreta.';
  }
  if(res.status===401)return 'Sessão expirada ou login necessário (401). Entre novamente no painel.';
  if(res.status===403)return 'Acesso bloqueado (403). Confira se está na rede local autorizada e sem origem externa.';
  if(res.status===429){
    const s=(res.data&&res.data.retry_after)||res.retryAfter||'alguns';
    return 'Muitas tentativas de senha. Aguarde '+s+' s antes de tentar novamente.';
  }
  const map={
    no_capture:'Nenhum sinal capturado no momento. Aponte o controle e pressione uma tecla.',
    invalid_name:'Nome inválido. Use de 1 a 16 caracteres ASCII sem espaços no início ou fim.',
    duplicate_name:'Já existe um comando com este nome. Escolha outro nome ou marque sobrescrever.',
    storage_full:'Limite de 16 comandos atingido (falha de armazenamento / storage_full). Apague um comando antes de salvar outro.',
    raw_too_large:'Falha de armazenamento (storage_error / raw_too_large): quadro RAW excede o limite máximo de pulsos ou blob na NVS.',
    invalid_command:'Comando IR inválido. Verifique protocolo, valor hexadecimal e bits compatíveis.',
    signal_not_found:'Comando salvo não encontrado.',
    transceiver_busy:'Transceptor IR ocupado. Tente novamente em instantes.',
    send_rejected:'O driver IR recusou o envio deste comando.',
    storage_error:'Falha de armazenamento na NVS (storage_error): espaço/cota esgotada ou erro de gravação.',
    invalid_wifi_fields:'SSID ou senha Wi-Fi inválidos. SSID: 1–32 chars; senha: vazia ou 8–64 chars.',
    restart_pending:'O gateway já está reiniciando. Aguarde a conclusão.',
    invalid_password:'Senha de administrador inválida. Use 8 a 64 caracteres ASCII.',
    confirm_required:'Confirmação obrigatória antes de executar esta ação.'
  };
  return map[e]||fallback||('Erro na operação (HTTP '+res.status+').');
}

function updateProtoHint(){
  const p=$('direct-proto').value;
  const list=PROTO_BITS[p]||[];
  $('proto-hint').textContent='Bits aceitos para '+p+': '+list.join(', ')+'.';
  if(list.length&&!list.includes(Number($('direct-bits').value))){
    $('direct-bits').value=list[0];
  }
}

function renderSignals(signals,maxSignals){
  const count=signals.length;
  $('sig-count').textContent=count+' de '+maxSignals;
  const list=$('sig-list');
  list.textContent='';
  if(!count){
    const p=document.createElement('p');
    p.className='muted';
    p.textContent='Nenhum comando salvo ainda. Capture um sinal acima ou salve pelo envio direto.';
    list.appendChild(p);
    return;
  }
  signals.forEach(s=>{
    const item=document.createElement('div');
    item.className='sig-item';
    const meta=document.createElement('div');
    meta.className='sig-meta';
    const nm=document.createElement('span');
    nm.className='sig-name';
    nm.textContent=s.name;
    const cd=document.createElement('span');
    cd.className='sig-code';
    if(s.kind==='raw'||s.protocol==='RAW'){
      cd.textContent='RAW ('+(s.raw_pulses||0)+' pulsos, '+(s.freq_khz||38)+' kHz)';
    }else{
      cd.textContent=s.protocol+' • 0x'+s.value+' • '+s.bits+' bits';
    }
    meta.appendChild(nm);meta.appendChild(cd);

    const acts=document.createElement('div');
    acts.className='btn-row';
    const bSend=document.createElement('button');
    bSend.type='button';bSend.className='btn primary';bSend.textContent='Emitir';
    bSend.onclick=()=>emitSaved(s.name,bSend);
    const bDel=document.createElement('button');
    bDel.type='button';bDel.className='btn danger';bDel.textContent='Apagar';
    bDel.onclick=()=>deleteSaved(s.name,bDel);
    acts.appendChild(bSend);acts.appendChild(bDel);

    item.appendChild(meta);item.appendChild(acts);
    list.appendChild(item);
  });
}

function renderCapture(cap){
  const badge=$('cap-badge'),preview=$('cap-preview');
  const st=cap.state||'idle';
  const diag=cap.diagnostic||{};
  const dcode=diag.code||'';
  const dproto=diag.protocol||'';
  const dbits=diag.bits||0;
  const dpulses=diag.pulses||0;
  const rawMax=diag.raw_max_pulses||448;
  const rxBuf=diag.rx_buffer||1024;
  if(st==='waiting'){
    const sec=Math.max(1,Math.ceil((cap.remaining_ms||0)/1000));
    badge.textContent='Capturando ('+sec+' s)';
    badge.className='badge warn';
    if(dcode==='unsupported_protocol'){
      setMsg('cap-msg','Aguardando quadro completo ('+sec+' s restantes). Último pulso ignorado (unsupported_protocol'+(dproto?': '+dproto:'')+').','info');
    }else{
      setMsg('cap-msg','Aguardando sinal IR... Aponte o controle e pressione uma tecla ('+sec+' s restantes).','info');
    }
    show($('btn-learn-cancel'),true);
  }else if(st==='captured'&&cap.captured&&cap.captured.valid){
    const isRaw=cap.captured.kind==='raw'||cap.captured.protocol==='RAW';
    badge.textContent=isRaw?'RAW capturado':'Sinal capturado';
    badge.className='badge ok';
    setMsg('cap-msg',isRaw
      ?'Sinal RAW limitado capturado ('+(cap.captured.raw_pulses||0)+' pulsos, '+(cap.captured.freq_khz||38)+' kHz)! Informe um nome abaixo para salvar na NVS.'
      :'Sinal decodificado capturado! Informe um nome abaixo para salvar na NVS.','ok');
    show($('btn-learn-cancel'),false);
  }else if(st==='error'||(st==='timeout'&&(dcode==='overflow'||dcode==='unsupported_protocol'))){
    if(dcode==='overflow'){
      badge.textContent='Estouro de buffer';
      badge.className='badge err';
      const detail=diag.hw_overflow
        ?('estouro no buffer RX de '+rxBuf+' entradas, '+dpulses+' pulsos')
        :(dpulses+' pulsos acima do limite RAW de '+rawMax);
      const extra=dproto?(' | detectado: '+dproto+(dbits?' ('+dbits+' bits)':'')):'';
      setMsg('cap-msg','Estouro de buffer (overflow): quadro longo demais ('+detail+extra+'). Tente outra tecla ou controle.','err');
    }else if(dcode==='unsupported_protocol'){
      badge.textContent='Quadro não suportado';
      badge.className='badge err';
      setMsg('cap-msg','Quadro não suportado (unsupported_protocol): sinal recebido não pôde ser aprendido ('+(dproto||'desconhecido')+(dbits?', '+dbits+' bits':'')+', '+dpulses+' pulsos).','err');
    }else{
      badge.textContent='Erro na captura';
      badge.className='badge err';
      setMsg('cap-msg','Erro na captura IR ('+(dcode||'erro')+'). Clique em Iniciar captura para tentar novamente.','err');
    }
    show($('btn-learn-cancel'),false);
  }else if(st==='timeout'){
    badge.textContent='Sem sinal';
    badge.className='badge err';
    setMsg('cap-msg','Ausência de sinal (no_signal): tempo esgotado sem receber pulsos no receptor (GPIO 14). Aponte o controle e clique em Iniciar captura novamente.','err');
    show($('btn-learn-cancel'),false);
  }else{
    badge.textContent='Pronto';
    badge.className='badge';
    if(cap.captured&&cap.captured.valid){
      setMsg('cap-msg','Último sinal disponível abaixo. Clique em Iniciar captura para ler outro botão.','ok');
    }else{
      setMsg('cap-msg','Nenhum sinal capturado ainda. Aponte o controle e pressione uma tecla.','');
    }
    show($('btn-learn-cancel'),false);
  }
  if(cap.captured&&cap.captured.valid){
    if(cap.captured.kind==='raw'||cap.captured.protocol==='RAW'){
      let txt='RAW ('+(cap.captured.raw_pulses||0)+' pulsos, '+(cap.captured.freq_khz||38)+' kHz)';
      if(cap.captured.detected_protocol){
        txt+=' | Detectado: '+cap.captured.detected_protocol+(cap.captured.detected_bits?' ('+cap.captured.detected_bits+' bits)':'');
      }
      preview.textContent=txt;
    }else{
      preview.textContent='Decodificado | Protocolo: '+cap.captured.protocol+' | Valor: 0x'+cap.captured.value+' | Bits: '+cap.captured.bits;
    }
    show(preview,true);
  }else{
    preview.textContent='';
    show(preview,false);
  }
  schedulePoll(st==='waiting');
}

function schedulePoll(active){
  if(pollTimer){clearInterval(pollTimer);pollTimer=null;}
  if(active){pollTimer=setInterval(()=>refreshState(true),1200);}
}

function renderWifiInfo(s){
  const dl=$('wifi-info');
  dl.textContent='';
  const rows=[
    ['Modo atual',s.mode==='sta'?(s.wifi_connected?'STA conectado':'STA reconectando'):'AP de configuração (192.168.4.1)'],
    ['Endereço IP','http://'+s.ip+'/'],
    ['Nome mDNS','http://'+s.host_name+'.local/'],
    ['Rede configurada',s.wifi_ssid||'(nenhuma configurada)'],
    ['AP de recuperação',s.ap_ssid+' ('+s.ap_ip+')'],
  ];
  if(s.mode==='sta'){
    rows.push(['Sinal (RSSI)',(s.rssi!==undefined?s.rssi+' dBm':'—')]);
    rows.push(['Tempo ligado',(s.uptime||0)+' s']);
  }else if(s.last_disconnect_reason){
    rows.push(['Motivo do retorno ao AP',s.last_disconnect_reason]);
  }
  rows.forEach(([k,v])=>{
    const dt=document.createElement('dt');dt.textContent=k;
    const dd=document.createElement('dd');dd.textContent=v;
    dl.appendChild(dt);dl.appendChild(dd);
  });
}

function renderState(s){
  state=s;
  if(s.csrf_token)csrf=s.csrf_token;
  const badge=$('mode-badge');
  if(s.mode==='sta'){
    badge.textContent=s.wifi_connected?'STA conectado':'STA conectando';
    badge.className='badge '+(s.wifi_connected?'ok':'warn');
    $('hdr-meta').textContent='IP: http://'+s.ip+'/ • mDNS: http://'+s.host_name+'.local/';
  }else{
    badge.textContent='Modo AP';
    badge.className='badge warn';
    $('hdr-meta').textContent='AP: '+s.ap_ssid+' • http://'+s.ap_ip+'/';
  }
  if(s.auth_corrupted){
    schedulePoll(false);
    show($('btn-logout'),false);
    show($('banner-nopass'),false);
    show($('banner-ap'),false);
    show($('login-view'),false);
    show($('app-view'),false);
    show($('corrupt-view'),true);
    return;
  }
  show($('corrupt-view'),false);
  show($('btn-logout'),Boolean(s.auth_enabled&&s.authenticated));
  show($('banner-nopass'),!s.auth_enabled);
  show($('banner-ap'),s.mode==='ap');
  if(s.mode==='ap'){
    $('ap-reason').textContent=s.last_disconnect_reason?('Motivo: '+s.last_disconnect_reason+'.'):'';
  }

  const locked=Boolean(s.auth_enabled&&!s.authenticated);
  show($('login-view'),locked);
  show($('app-view'),!locked);
  if(locked){
    schedulePoll(false);
    if(s.retry_after>0){
      setMsg('login-status','Aguarde '+s.retry_after+' s antes de tentar novamente.','err');
    }
    return;
  }

  if(!tabPicked&&s.mode==='ap'){selectTab('wifi');}
  else if(!tabPicked){selectTab('ir');}

  const sel=$('direct-proto');
  if(!sel.options.length&&Array.isArray(s.protocols)){
    s.protocols.forEach(p=>{
      const o=document.createElement('option');o.value=p;o.textContent=p;sel.appendChild(o);
    });
    updateProtoHint();
  }
  renderCapture(s.capture||{});
  renderSignals(s.signals||[],(s.limits&&s.limits.max_signals)||16);
  renderWifiInfo(s);

  $('auth-state-text').textContent=s.auth_enabled
    ?'Login do painel ATIVADO (protegido por sessão e senha com hash+sal em NVS).'
    :'Login do painel DESATIVADO (modo sem senha explícito na LAN autorizada).';
  show($('wrap-cur-pass'),Boolean(s.auth_enabled));
  show($('auth-disable-wrap'),Boolean(s.auth_enabled));

  $('token-state-text').textContent=s.has_token
    ?'Token Bearer ativo em NVS (oculto por segurança). Use pair pela USB ou rotacione abaixo.'
    :'Nenhum token Bearer salvo ainda. Gere um novo token abaixo.';
}

async function refreshState(silent){
  try{
    const res=await api('/panel/state','GET');
    if(!res.ok){
      if(!silent)setGlobal(errorText(res,'Falha ao ler estado do gateway.'),'err');
      return;
    }
    if(!silent)setGlobal('');
    renderState(res.data);
  }catch(_){
    if(!silent)setGlobal('Sem resposta do gateway. Verifique a conexão de rede ou se o aparelho está reiniciando.','err');
  }
}

async function emitSaved(name,btn){
  await runAction(btn,'sig-action-msg',async()=>{
    setMsg('sig-action-msg','Emitindo "'+name+'"...','info');
    const res=await api('/panel/ir/signals/send','POST',{name:name});
    if(res.ok){
      setMsg('sig-action-msg','Comando "'+name+'" enviado pelo driver IR. Nota: só a bancada física comprova a emissão óptica/reação do aparelho.','ok');
    }else{
      setMsg('sig-action-msg',errorText(res,'Falha ao emitir comando.'),'err');
      if(res.status===401)await refreshState(true);
    }
  });
}

async function deleteSaved(name,btn){
  await runAction(btn,'sig-action-msg',async()=>{
    setMsg('sig-action-msg','Apagando "'+name+'"...','info');
    const res=await api('/panel/ir/signals/delete','POST',{name:name});
    if(res.ok){
      setMsg('sig-action-msg','Comando "'+name+'" removido da NVS.','ok');
      await refreshState(true);
    }else{
      setMsg('sig-action-msg',errorText(res,'Falha ao remover comando.'),'err');
      if(res.status===401)await refreshState(true);
    }
  });
}

function startWifiCountdown(info){
  if(cdTimer)clearInterval(cdTimer);
  let secs=20;
  const box=$('wifi-countdown-box');
  const apName=(info&&info.ap_ssid)||(state&&state.ap_ssid)||'esp32ir-...';
  const mdns=(info&&info.mdns)||('http://'+((state&&state.host_name)||'esp32ir-...')+'.local/');
  function paint(){
    box.textContent='Credenciais Wi-Fi salvas! Reiniciando o gateway... Aguarde cerca de '+secs+
      ' s para conectar na nova rede. Depois acesse '+mdns+' ou consulte o novo IP na serial USB (status/pair). '+
      'Se não conectar em ~20 s, volte ao AP '+apName+' (senha na serial USB).';
    show(box,true);
  }
  paint();
  cdTimer=setInterval(()=>{
    secs--;
    if(secs<=0){
      clearInterval(cdTimer);cdTimer=null;
      box.textContent='Tempo estimado concluído. Acesse '+mdns+' na nova rede Wi-Fi ou consulte o IP pela USB. '+
        'Se não conectou, volte ao AP '+apName+'.';
      return;
    }
    paint();
  },1000);
}

function validateWifiClient(ssid,pass){
  if(!ssid||ssid.length>32)return 'Informe um SSID válido (1 a 32 caracteres).';
  if(pass.length>0&&pass.length<8)return 'Senha Wi-Fi curta demais: use 8 a 64 caracteres (ou vazio para rede aberta).';
  if(pass.length>64)return 'Senha Wi-Fi longa demais (máximo 64 caracteres).';
  return '';
}

function validateDirectClient(){
  const proto=$('direct-proto').value;
  const bits=Number($('direct-bits').value);
  const val=$('direct-value').value.trim();
  const allowed=PROTO_BITS[proto]||[];
  if(!allowed.includes(bits)){
    return 'Bits incompatíveis com '+proto+'. Valores aceitos: '+allowed.join(', ')+'.';
  }
  if(!/^(0[xX])?[0-9a-fA-F]{1,16}$/.test(val)){
    return 'Valor hexadecimal inválido (use de 1 a 16 dígitos hex, com 0x opcional).';
  }
  return '';
}

document.querySelectorAll('.tab').forEach(b=>b.addEventListener('click',()=>selectTab(b.dataset.tab)));
$('direct-proto').addEventListener('change',updateProtoHint);

$('form-login').addEventListener('submit',e=>{
  e.preventDefault();
  runAction('btn-login','login-status',async()=>{
    setMsg('login-status','Verificando senha...','info');
    const pwd=$('login-password').value;
    const res=await api('/login','POST',{password:pwd});
    $('login-password').value='';
    if(res.ok){
      if(res.data&&res.data.csrf_token)csrf=res.data.csrf_token;
      setMsg('login-status','Login realizado.','ok');
      await refreshState(false);
    }else{
      setMsg('login-status',errorText(res,'Senha incorreta.'),'err');
    }
  });
});

$('btn-logout').addEventListener('click',()=>{
  clearTokenBox();
  runAction('btn-logout',null,async()=>{
    const res=await api('/logout','POST',{});
    if(res.ok){
      setGlobal('Sessão encerrada com segurança.','info');
      await refreshState(true);
    }else{
      setGlobal(errorText(res,'Falha ao sair.'),'err');
    }
  });
});

$('btn-learn-start').addEventListener('click',()=>{
  setMsg('cap-save-msg','');
  runAction('btn-learn-start','cap-msg',async()=>{
    const res=await api('/panel/ir/learn/start','POST',{});
    if(res.ok){renderCapture(res.data);}
    else{setMsg('cap-msg',errorText(res,'Falha ao iniciar captura.'),'err');}
  });
});

$('btn-learn-cancel').addEventListener('click',()=>{
  runAction('btn-learn-cancel','cap-msg',async()=>{
    const res=await api('/panel/ir/learn/cancel','POST',{});
    if(res.ok){renderCapture(res.data);}
    else{setMsg('cap-msg',errorText(res,'Falha ao cancelar captura.'),'err');}
  });
});

$('btn-ir-refresh').addEventListener('click',()=>{
  runAction('btn-ir-refresh',null,()=>refreshState(false));
});

$('form-save-cap').addEventListener('submit',e=>{
  e.preventDefault();
  const name=$('cap-name').value.trim();
  const overwrite=$('cap-overwrite').checked;
  if(!name||name.length>16){
    setMsg('cap-save-msg','Informe um nome de 1 a 16 caracteres.','err');
    return;
  }
  runAction('btn-save-cap','cap-save-msg',async()=>{
    const res=await api('/panel/ir/signals','POST',{name:name,from_capture:true,overwrite:overwrite});
    if(res.ok){
      $('cap-name').value='';
      $('cap-overwrite').checked=false;
      setMsg('cap-save-msg','Comando "'+name+'" salvo na NVS.','ok');
      await refreshState(true);
    }else{
      setMsg('cap-save-msg',errorText(res,'Não foi possível salvar o sinal.'),'err');
    }
  });
});

$('form-direct-ir').addEventListener('submit',e=>{
  e.preventDefault();
  const err=validateDirectClient();
  if(err){setMsg('direct-msg',err,'err');return;}
  runAction('btn-direct-send','direct-msg',async()=>{
    setMsg('direct-msg','Enviando comando IR...','info');
    const res=await api('/panel/ir/send','POST',{
      protocol:$('direct-proto').value,
      value:$('direct-value').value.trim(),
      bits:Number($('direct-bits').value)
    });
    if(res.ok){
      setMsg('direct-msg','Envio concluído pelo driver IR. Nota: só a bancada física comprova a emissão óptica/reação do aparelho.','ok');
    }else{
      setMsg('direct-msg',errorText(res,'Falha no envio IR.'),'err');
    }
  });
});

$('btn-direct-save').addEventListener('click',()=>{
  const err=validateDirectClient();
  if(err){setMsg('direct-msg',err,'err');return;}
  const name=$('direct-name').value.trim();
  if(!name||name.length>16){
    setMsg('direct-msg','Informe um nome de 1 a 16 caracteres para salvar o comando.','err');
    return;
  }
  runAction('btn-direct-save','direct-msg',async()=>{
    const res=await api('/panel/ir/signals','POST',{
      name:name,
      protocol:$('direct-proto').value,
      value:$('direct-value').value.trim(),
      bits:Number($('direct-bits').value)
    });
    if(res.ok){
      $('direct-name').value='';
      setMsg('direct-msg','Comando "'+name+'" salvo na lista.','ok');
      await refreshState(true);
    }else{
      setMsg('direct-msg',errorText(res,'Falha ao salvar comando.'),'err');
    }
  });
});

$('form-wifi').addEventListener('submit',e=>{
  e.preventDefault();
  const ssid=$('wifi-ssid').value;
  const pass=$('wifi-pass').value;
  const err=validateWifiClient(ssid,pass);
  if(err){setMsg('wifi-msg',err,'err');return;}
  pendingWifi={ssid:ssid,password:pass};
  if(state&&state.mode==='sta'){
    $('wifi-confirm-ap').textContent=(state&&state.ap_ssid)||'esp32ir-...';
    show($('wifi-confirm-box'),true);
    setMsg('wifi-msg','Confirme abaixo para aplicar a nova rede e reiniciar.','info');
  }else{
    submitWifi('btn-wifi-prepare');
  }
});

function submitWifi(btnId){
  if(!pendingWifi)return;
  const payload=pendingWifi;
  pendingWifi=null;
  show($('wifi-confirm-box'),false);
  runAction(btnId||'btn-wifi-confirm','wifi-msg',async()=>{
    setMsg('wifi-msg','Gravando credenciais na NVS...','info');
    const res=await api('/panel/wifi','POST',payload);
    $('wifi-pass').value='';
    if(res.ok){
      setMsg('wifi-msg','Credenciais salvas. Reiniciando o gateway...','ok');
      startWifiCountdown(res.data);
    }else{
      setMsg('wifi-msg',errorText(res,'Falha ao salvar Wi-Fi.'),'err');
    }
  });
}

$('btn-wifi-confirm').addEventListener('click',()=>submitWifi('btn-wifi-confirm'));
$('btn-wifi-cancel').addEventListener('click',()=>{
  pendingWifi=null;show($('wifi-confirm-box'),false);
  setMsg('wifi-msg','Troca de rede cancelada.','');
});

$('btn-ap-prepare').addEventListener('click',()=>show($('ap-confirm-box'),true));
$('btn-ap-cancel').addEventListener('click',()=>show($('ap-confirm-box'),false));
$('btn-ap-confirm').addEventListener('click',()=>{
  show($('ap-confirm-box'),false);
  runAction('btn-ap-confirm','ap-msg',async()=>{
    const res=await api('/panel/wifi/ap','POST',{confirm:true});
    if(res.ok){
      const ap=(res.data&&res.data.ap_ssid)||(state&&state.ap_ssid)||'esp32ir-...';
      setMsg('ap-msg','Reiniciando em modo AP de recuperação. Conecte ao AP '+ap+' (senha na serial USB) e abra http://192.168.4.1/.','ok');
    }else{
      setMsg('ap-msg',errorText(res,'Falha ao ativar modo AP.'),'err');
    }
  });
});

function submitAuthSet(btnId){
  if(!pendingAuthSet)return;
  const payload=pendingAuthSet;
  pendingAuthSet=null;
  show($('auth-set-confirm-box'),false);
  runAction(btnId||'btn-auth-save','auth-msg',async()=>{
    const res=await api('/panel/auth','POST',payload);
    $('auth-cur-pass').value='';$('auth-new-pass').value='';$('auth-new-pass2').value='';
    if(res.ok){
      if(res.data&&res.data.csrf_token)csrf=res.data.csrf_token;
      setMsg('auth-msg','Senha do administrador salva com hash+sal na NVS. Login do painel ativado.','ok');
      await refreshState(true);
    }else{
      setMsg('auth-msg',errorText(res,'Falha ao salvar senha.'),'err');
    }
  });
}

$('form-auth-set').addEventListener('submit',e=>{
  e.preventDefault();
  const cur=$('auth-cur-pass').value;
  const p1=$('auth-new-pass').value;
  const p2=$('auth-new-pass2').value;
  if(p1.length<8||p1.length>64){setMsg('auth-msg','A senha deve ter entre 8 e 64 caracteres.','err');return;}
  if(p1!==p2){setMsg('auth-msg','A confirmação da nova senha não coincide.','err');return;}
  const body={action:'set',new_password:p1};
  if(state&&state.auth_enabled){
    body.current_password=cur;
    pendingAuthSet=body;
    submitAuthSet('btn-auth-save');
  }else{
    pendingAuthSet=body;
    show($('auth-set-confirm-box'),true);
    setMsg('auth-msg','Confirme abaixo para ativar a senha de administrador.','info');
  }
});

$('btn-auth-set-confirm').addEventListener('click',()=>submitAuthSet('btn-auth-set-confirm'));
$('btn-auth-set-cancel').addEventListener('click',()=>{
  pendingAuthSet=null;show($('auth-set-confirm-box'),false);
  setMsg('auth-msg','Criação de senha cancelada.','');
});

$('form-auth-disable').addEventListener('submit',e=>{
  e.preventDefault();
  const cur=$('auth-dis-pass').value;
  runAction('btn-auth-disable','auth-msg',async()=>{
    const res=await api('/panel/auth','POST',{action:'disable',current_password:cur});
    $('auth-dis-pass').value='';
    if(res.ok){
      setMsg('auth-msg','Login desativado. Modo sem senha ativo na LAN autorizada.','ok');
      await refreshState(true);
    }else{
      setMsg('auth-msg',errorText(res,'Falha ao desativar login.'),'err');
    }
  });
});

$('btn-token-prepare').addEventListener('click',()=>{
  clearTokenBox();
  show($('token-confirm-box'),true);
});
$('btn-token-cancel').addEventListener('click',()=>show($('token-confirm-box'),false));
$('btn-token-confirm').addEventListener('click',()=>{
  show($('token-confirm-box'),false);
  runAction('btn-token-confirm','token-msg',async()=>{
    setMsg('token-msg','Gerando novo token Bearer...','info');
    const res=await api('/panel/token/rotate','POST',{confirm:true});
    if(res.ok&&res.data&&res.data.token){
      $('token-value').textContent=res.data.token;
      show($('token-once-box'),true);
      setMsg('token-msg','Token rotacionado e salvo na NVS. Copie agora — ele não será exibido novamente.','ok');
      if(state)state.has_token=true;
      $('token-state-text').textContent='Token Bearer ativo em NVS (oculto por segurança). Use pair pela USB ou rotacione abaixo.';
    }else{
      setMsg('token-msg',errorText(res,'Falha ao rotacionar token.'),'err');
    }
  });
});

$('btn-token-copy').addEventListener('click',async()=>{
  const tok=$('token-value').textContent;
  if(!tok)return;
  try{
    if(navigator.clipboard&&navigator.clipboard.writeText){
      await navigator.clipboard.writeText(tok);
      setMsg('token-msg','Token copiado para a área de transferência.','ok');
      return;
    }
  }catch(_){}
  try{
    const range=document.createRange();
    range.selectNodeContents($('token-value'));
    const sel=window.getSelection();
    sel.removeAllRanges();sel.addRange(range);
    document.execCommand('copy');
    setMsg('token-msg','Token copiado.','ok');
  }catch(_){
    setMsg('token-msg','Token selecionado; copie manualmente (Ctrl+C).','info');
  }
});

$('btn-token-hide').addEventListener('click',()=>{
  clearTokenBox();
  setMsg('token-msg','Token ocultado da tela.','');
});

refreshState(false);
})();
)JS";
