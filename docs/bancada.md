# Roteiro de bancada

Use os comandos de [gravação pela USB](../README.md#gravar-pela-usb) para preparar uma placa de teste.

Use uma placa autorizada para testes e registre o commit, a placa, o circuito, o controle, o aparelho, o protocolo, o quadro e o resultado observado. Os testes de host e o harness local em navegador (`test/panel_harness.py` + `test/test_panel_browser.mjs`) validam contratos, UI, segurança e transceptor simulado. A bancada verifica Wi-Fi, persistência em NVS, temporização, painel web na placa real, menu USB e emissão física.

## Preparação

- Confira o alvo `esp32dev`, a pinagem TX GPIO 4 e RX GPIO 14 e o terra comum. Esses pinos foram preservados.
- Identifique o módulo receptor, a ordem de seus pinos e sua tensão pela folha de dados. Confirme nível seguro de 3,3 V no GPIO 14. Para o emissor, identifique o LED e a corrente de trabalho, use resistor em série e estágio de acionamento adequado à corrente, com transistor/MOSFET quando necessário. Confira a alimentação e evite ligar o LED sem limitação de corrente. Se a placa falhar no boot, teste também o efeito do circuito no GPIO 4 durante o reset.
- Reserve um SSID de teste e uma carga IR conhecida. Preserve o firmware e os dados da placa em uso. Observe TX com um receptor independente, analisador lógico ou instrumento óptico e confira a reação do aparelho.

## Configuração, Wi-Fi e recuperação

1. Sem credenciais utilizáveis (ou após `wifi ap` / `wifi clear` pela USB), o gateway entra no SoftAP `esp32ir-<sufixo>` (`192.168.4.1`) com senha aleatória por boot e serve o painel web completo (com a aba **Wi-Fi** selecionada inicialmente) e o menu USB completo (`help`).
2. Na troca de rede Wi-Fi (pelo painel ou por `wifi set {...}` via USB), apenas a chave `wifi` em NVS é gravada — preservando `pair_token`, `trusted_lan`, `admin_auth` e os até 16 sinais IR salvos (`c0`..`c15`). Em STA, o gateway executa `esp_wifi_disconnect()` antes de `ESP.restart()`.
3. Durante a janela inicial de 20 s em STA, o firmware mantém os parâmetros validados na bancada: `WIFI_PS_NONE`, `802.11b/g` (`HT20`), `11 dBm`, retentativa espaçada de `1 s` a partir da segunda desconexão não voluntária, renovação DHCPC a cada `6 s` quando associado e graça de `5 s` para concluir o DHCP. Se falhar, retorna ao AP informando o motivo simplificado no painel e na serial.
4. Para recuperação sem apagar credenciais salvas, execute `wifi ap` pela USB (ou o botão correspondente na aba **Wi-Fi**): o próximo boot abre o SoftAP uma única vez e um reset posterior retorna automaticamente ao STA salvo.

## Painel web, segurança e menu USB

1. Acesse `http://<IP>/` no navegador a partir de um peer autorizado (sem exigir Bearer token): confirme renderização mobile-friendly (`>= 16 px` nos campos, `>= 44 px` nos botões/abas, sem rolagem horizontal), cabeçalhos de segurança (`Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, CSP estrita sem CDN) e cookie `ir_sid` com `HttpOnly; SameSite=Strict`.
2. Em modo sem senha (padrão na LAN autorizada), confira a faixa fixa de aviso. Ative uma senha na aba **Acesso / App**, faça logout, confirme bloqueio `401`, backoff/rate-limit `429` após senha errada e acesso liberado após login válido. Teste também o reset de senha pela USB (`admin set <senha>`, `admin status`, `admin reset`).
3. Na aba **Acesso / App**, rotacione o Bearer token do app após confirmação: confirme exibição única do token, recusa `401` do token anterior e aceite `200` do novo token na API (`/status`, `/protocols`, `/learn`, `/send`) e conferência via `pair` na serial USB.
4. Confirme isolamento estrito: cookie de sessão sem Bearer recebe `401` em `/status`/`/learn`/`/send`; Bearer sem sessão recebe `403` em `/` e `/panel/*` sem criar cookie; `POST` cross-origin ou sem `X-CSRF-Token` recebe `403`.
5. No painel e pela USB (`ir learn`, `ir last`, `ir save`, `ir add`, `ir list`, `ir send`, `ir raw`, `ir del`), valide o serviço IR compartilhado, o suporte a quadros longos / aprendizado RAW limitado (`IR_RX_BUFFER=1024`, `IR_RX_TIMEOUT_MS=50 ms`, `6..448` pulsos, portadora fixa `38 kHz`, blob binário `IRW1` até `920 B` retrocompatível com slots JSON decodificados), os diagnósticos explícitos (`no_signal`, `unsupported_protocol`, `overflow`, `storage_error`) e os limites de armazenamento NVS (máximo 16 comandos, nomes de 1 a 16 caracteres; controles fora de 38 kHz ou RF/Bluetooth podem não responder).

## Status desta validação

- **Validado na placa real (`ESP32-D0WD-V3`, slot `app0`, firmware do painel + menu USB)**:
  - Gravação restrita a `app0` com backup pré-gravação e leitura pós-validação verificados nos 4 MiB integrais (zero setores alterados fora de `app0` e NVS; `bootloader`, partições, `otadata`, `app1` e `LittleFS` idênticos ao original).
  - Reconexão STA estável preservada (`11 dBm`, `802.11b/g`, `WIFI_PS_NONE`).
  - Menu USB completo (`18/18` verificações reais): `help`, `status`, `pair`, `admin status`/`set`/`reset` com PBKDF2-HMAC-SHA256 sem ecoar senha, `ir learn`/`last`/`raw`/`add`/`list`/`send`/`del` acionando o serviço IR compartilhado com resultado real do driver, e recuperação segura `wifi ap` -> SoftAP `192.168.4.1` -> reset RTS restaurando automaticamente STA + Wi-Fi + token + lista `lan`.
  - Painel web embarcado em navegador real (Playwright / Chromium headless) direto contra o IP da placa na LAN autorizada (`27/27` verificações reais): layout mobile 375 px (`>= 16 px` / `>= 44 px`, sem rolagem horizontal), CSP estrita/`no-store`/`nosniff`, cookie `HttpOnly; SameSite=Strict`, remoção de `/saveCredentials` (`404`), faixa fixa expandida de modo sem senha, captura/envio direto/salvamento NVS/emissão/remoção IR, login PBKDF2 com confirmação inicial + sobrevivência a flood anônimo e renovação deslizante de `Set-Cookie` + logout + backoff `429` + re-login, rotação do token Bearer pelo painel com recusa `401` do antigo e aceite `200` do novo, isolamento Sessão × Bearer e proteção CSRF/Origin, desativação do login e zero erros JS/CSP no console.
  - Cliente do app separado validado fim-a-fim contra a placa real gravada (`/status`, `/protocols`, `/learn`, `/send` e `401` com token antigo).
- **Validado em host C++ e simulador HTTP + navegador real (`test/run_host.py`, `test/panel_harness.py`, `test/test_panel_browser.mjs`)**:
  - `257` verificações C++ de regras/LAN/NVS-store/segurança/sessões (incluindo prioridade de evicção e fail-closed em `admin_auth` corrompida)/rate-limit por IP/JSON/USB + `68` verificações de transceptor/serviço IR compartilhado.
  - `69/69` verificações em navegador real contra o harness local cobrindo primeiro acesso completo via SoftAP (`192.168.4.1`), remoção de `/saveCredentials` (`404` em AP e STA), banner expandido + confirmação de ações sensíveis no modo sem senha, troca de rede Wi-Fi com fallback para AP, saturação de 16 comandos + erro no 17º, resiliência `try/catch/finally` a queda de rede, evicção segura + renovação deslizante de `Set-Cookie`, estado fail-closed em NVS corrompida + recuperação via `admin reset`, login/rate-limit/CSRF/isolamento e rotação de Bearer.
  - App separado validado à parte, com os testes próprios do projeto do app (não faz parte deste repositório).
- **Limitações físicas remanescentes (pendentes de hardware externo ou ação física)**:
  - **Captura e emissão IR ópticas**: sem controle remoto físico, LED emissor/receptor IR óptico conectado aos GPIOs 4/14 ou aparelho alvo na bancada; os testes na placa comprovam o pipeline interno completo do driver até `IRsend::send()` e a persistência/listagem em NVS, mas não comprovam modulação óptica a 38 kHz no ambiente.
  - **Cliente HTTP conectado diretamente ao SoftAP `192.168.4.1`**: o host possui apenas 1 adaptador Wi-Fi físico (em uso na rede principal); a subida do SoftAP via `wifi ap` foi comprovada na placa pela serial USB, enquanto o fluxo HTTP do primeiro acesso em AP foi validado em navegador real no simulador fiel (`panel_harness.py`).
  - **Ciclo de energia físico (corte real de 5 V / VBUS)** e **app nativo em dispositivo Android/iOS real** (sem hub USB comutável nem Android/ADB conectado).
