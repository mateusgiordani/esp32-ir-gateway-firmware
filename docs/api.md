# Contrato HTTP — API do app e painel web local

## Separação de superfícies e transporte

O gateway expõe duas superfícies HTTP estritamente isoladas na porta 80:

1. **API HTTP v1 do app separado (`/status`, `/learn`, `/protocols`, `/send`)**:
   - Disponível apenas no modo conectado (STA).
   - Autenticação exclusiva por `Authorization: Bearer <token>` (64 caracteres hexadecimais obtidos via `pair` na serial USB ou via rotação única na aba **Acesso / App** do painel).
   - Cookies de sessão do painel (`ir_sid`) são **ignorados** (requisição sem Bearer válido recebe `401` com `WWW-Authenticate: Bearer`).
   - Exige peer confiável (mesma sub-rede IPv4 ou CIDR privado autorizado via `lan`), `Host` exato (IP STA ou `esp32ir-<sufixo>.local`, com `:80` opcional e sem ponto final) e **nenhum** cabeçalho `Origin` (qualquer `Origin` recebe `403`, sem CORS).
2. **Painel web embarcado (`/`, `/app.css`, `/app.js`, `/panel/*`, `/login`, `/logout`)**:
   - Disponível tanto no SoftAP inicial (`192.168.4.1`) quanto em STA para peers confiáveis com `Host` válido.
   - **Nunca** aceita cabeçalho `Authorization` (`Bearer` em `/` ou `/panel/*` recebe `403` com orientação `"Use o app na API ou entre no painel pela sessao web."` e sem criar cookie de sessão).
   - Usa sessão própria com cookie `ir_sid` (`HttpOnly; SameSite=Strict; Path=/; Max-Age=1800`, renovado a cada requisição autenticada para alinhar navegador e servidor, com evicção priorizando sessões não autenticadas) e token CSRF por sessão no cabeçalho `X-CSRF-Token`, além de validação estrita de `Host`, `Origin` e `Sec-Fetch-Site` (`same-origin` ou `none`) em **todas** as rotas mutáveis (todas em `application/json`; a rota legada `/saveCredentials` foi removida e responde `404` tanto em AP quanto em STA).
   - Em caso de corrupção ou falha de leitura de `admin_auth` na NVS, o painel **falha fechado** (`503 auth_corrupted` nas operações protegidas/mutáveis, sem emitir sessão nem abrir modo sem senha), exigindo recuperação via USB (`admin reset`).
   - Todas as respostas incluem `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` e `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`.

## API v1 do app separado (compatibilidade preservada)

| Método e rota | Resposta | Efeito |
| --- | --- | --- |
| `GET /status` | 200 com `api_version` (`1`), `connected`, `ip`, `rssi`, `uptime` e `last_captured` | Consulta sem consumir (expõe apenas capturas decodificadas da API v1; capturas RAW retornam `last_captured.valid=false`). |
| `GET /learn` | 200 com `protocol`, `value`, `bits`, ou 204 sem corpo | Consome apenas a captura decodificada v1 do slot compartilhado; ignora capturas RAW retornando `204` sem destruí-las. |
| `GET /protocols` | 200 com lista de protocolos | `["NEC","SAMSUNG","SONY","JVC","PANASONIC"]`. |
| `POST /send` | 200 com `{"status":"success"}` | Executa TX pelo serviço IR compartilhado (até 256 B JSON com 3 chaves: `protocol`, `value`, `bits`). |

| Protocolo | Bits aceitos |
| --- | --- |
| `NEC` | 32 |
| `SAMSUNG` | 32 |
| `SONY` | 12, 15 ou 20 |
| `JVC` | 16 |
| `PANASONIC` | 48 |

Códigos de erro da API v1: `400` (`invalid_command` / `incomplete_body`), `401` (`unauthorized`), `403` (`forbidden`), `413` (`body_too_large`), `415` (`json_required`), `422` (`send_rejected`), `503` (`transceiver_busy`).

## Rotas do painel web embarcado

Todas as rotas `POST` abaixo exigem `Content-Type: application/json` (corpo até 512 bytes), cookie `ir_sid` válido, cabeçalho `X-CSRF-Token` correspondente e mesma origem (`Host`/`Origin`/`Sec-Fetch-Site`). Quando o login do administrador está ativo, todas as rotas `/panel/*` (exceto o bootstrap mínimo de `GET /panel/state`) exigem sessão autenticada (`401 login_required` caso contrário).

| Método e rota | Efeito |
| --- | --- |
| `GET /`, `GET /app.css`, `GET /app.js` | Assets locais estáticos servidos da flash; `GET /` emite cookie `ir_sid` inicial se ausente. |
| `GET /panel/state` | Estado atual (modo, IP/mDNS, CSRF, limites `max_signals=16`, `max_name=16`, `rx_buffer=1024`, `rx_timeout_ms=50`, `raw_max_pulses=448`, `raw_freq_khz=38`). Sem login ativo ou quando autenticado, inclui estado Wi-Fi (nunca a senha), captura IR (`state`, `remaining_ms`, `captured` com `kind: "decoded" | "raw"`, `diagnostic` com `code: "" | "no_signal" | "unsupported_protocol" | "overflow" | "storage_error"`, `protocol`, `bits`, `pulses`, `hw_overflow`, `rx_buffer`, `raw_max_pulses`) e lista de sinais salvos (decodificados e `RAW`, nunca o Bearer token). |
| `POST /login` | Autentica `{"password":"..."}` contra hash PBKDF2-HMAC-SHA256 + sal em NVS, rotaciona `ir_sid` e `csrf_token`. Erros aplicam backoff progressivo por IP de origem (2 s, 4 s, 8 s, 16 s, 30 s) retornando `429` + `Retry-After`. Com login desativado retorna `200 {"authenticated":true}`. |
| `POST /logout` | Invalida a sessão em RAM e limpa o cookie (`Max-Age=0`). |
| `POST /panel/ir/learn/start` / `POST /panel/ir/learn/cancel` | Inicia janela de captura de 15 s (decodificados ou RAW limitado de 6 a 448 pulsos em 38 kHz) ou cancela captura no serviço IR compartilhado. |
| `POST /panel/ir/send` | Emite comando IR direto `{"protocol","value","bits"}` retornando o resultado real do driver (`200`, `400`, `422`, `503`). |
| `POST /panel/ir/signals` | Salva sinal em NVS (máx. 16 entradas, nome 1–16 ASCII) a partir da captura decodificada ou RAW (`{"name","from_capture":true,"overwrite":false}`) ou manual decodificado (`{"name","protocol","value","bits"}`). Erros: `400` (`no_capture`/`invalid_name`/`invalid_command`/`raw_too_large`), `409` (`duplicate_name`/`storage_full`), `503` (`transceiver_busy`/`storage_error`). |
| `POST /panel/ir/signals/send` | Emite comando salvo (decodificado via `IRsend::send` ou RAW via `IRsend::sendRaw` em 38 kHz) `{"name":"..."}` pelo serviço IR compartilhado (`200`, `404`, `422`, `503`). |
| `POST /panel/ir/signals/delete` | Remove comando salvo `{"name":"..."}` da NVS (`200`, `404`). |
| `POST /panel/wifi` | Grava apenas a chave `wifi` em NVS (`{"ssid","password"}`) e agenda reinício com desconexão limpa; preserva token, lista `lan`, senha admin e sinais salvos. |
| `POST /panel/wifi/ap` | Requer `{"confirm":true}`; agenda reinício único em modo AP de recuperação (`192.168.4.1`) preservando todas as chaves da NVS. |
| `POST /panel/auth` | Ativa/altera (`{"action":"set","new_password":"...","current_password":"..."}`) ou desativa (`{"action":"disable","current_password":"..."}`) a senha admin. |
| `POST /panel/token/rotate` | Requer `{"confirm":true}`; gera e persiste novo token Bearer de 64 hex, revoga o anterior e retorna o novo token **uma única vez** na resposta JSON. |
