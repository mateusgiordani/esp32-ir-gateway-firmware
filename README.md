# ESP32 IR Gateway

Firmware para o alvo PlatformIO `esp32dev`, com emissor em **GPIO 4** e receptor em **GPIO 14**. O gateway oferece um **painel web embarcado** (em AP inicial e na LAN autorizada), **menu completo pela serial USB** e **API HTTP v1 com Bearer token** para o app separado, todos compartilhando o mesmo serviço IR e armazenamento persistente limitado em NVS.

Este repositório contém **apenas o firmware**: recepção e emissão de IR, configuração e recuperação da rede Wi-Fi, painel web embarcado e menu de bancada pela serial USB. O app Android que consome a API v1 é um projeto separado, mantém sua própria biblioteca de cliente do protocolo e não está incluído aqui.

## Hardware de referência e ambiente

O firmware foi compilado, gravado e validado em uma placa de bancada com estas características verificadas:

| Item | Valor verificado |
| --- | --- |
| Chip | ESP32-D0WD-V3, revision v3.1 |
| Flash | 4 MiB |
| Conversor USB-serial | CH340 |
| Alvo PlatformIO | `esp32dev` |

`esp32dev` é o nome do alvo genérico do PlatformIO para ESP32 Dev Module; não é marca nem modelo comercial. A validação física se limita à placa descrita acima. Outros módulos e variantes de ESP32 (flash, partição, conversor USB ou pinagem diferentes) não foram testados e podem exigir ajustes.

### Pinagem

| Função | GPIO | Observação |
| --- | --- | --- |
| Emissor IR (TX) | 4 | LED IR com resistor em série e estágio de acionamento adequado à corrente (transistor/MOSFET quando necessário). |
| Receptor IR (RX) | 14 | Módulo receptor demodulado em 38 kHz, sinal de 3,3 V; confira a ordem dos pinos e a tensão na folha de dados. |
| Serial USB | — | Conversor CH340, 115200 baud, comandos em linha única. |
| Terra comum | GND | Placa, receptor e estágio do emissor devem compartilhar o GND. |

## Compilar e testar

O ambiente de referência é **Windows** com **PlatformIO Core 6.1.19**, **Python 3** e o framework **Arduino** para ESP32. O `platformio.ini` fixa as versões para reproduzir o build:

| Componente | Versão fixada |
| --- | --- |
| Plataforma | `platformio/espressif32 @ 6.12.0` |
| Framework Arduino | `framework-arduinoespressif32 @ 3.20017.241212+sha.dcc1105b` |
| Toolchain Xtensa | `toolchain-xtensa-esp32 @ 8.4.0+2021r2-patch5` |
| esptool | `tool-esptoolpy @ 2.40900.250804` |
| IRremoteESP8266 | `2.9.0` |
| ESPAsyncWebServer-esphome | `3.4.0` |
| AsyncTCP-esphome | `2.1.4` |
| ArduinoJson | `7.4.2` |

Com o PlatformIO instalado e um compilador C++17 com interface `g++`:

```sh
python -m pip install platformio==6.1.19
pio run -e esp32dev
python test/run_host.py
```

É possível indicar outro executável compatível pela variável `CXX`. Os testes de host compilam as regras de requisição, política LAN, armazenamento limitado de sinais IR (16 slots), segurança web (sessão, CSRF, backoff, isolamento Sessão × Bearer), parser de comandos USB e executam o serviço IR com transceptor simulado.

Resultados de referência desta árvore: **257** verificações C++ e **68** de transceptor/serviço IR no host, e **69/69** no navegador real (Playwright/Chromium). A validação física na placa de referência (menu USB `18/18` e painel na LAN `27/27`) e os limites de portadora, buffering e NVS estão no [roteiro de bancada](docs/bancada.md).

### Harness local do painel no navegador (sem placa)

Para abrir e validar o painel embarcado localmente em um navegador usando exatamente o HTML/CSS/JS embutido em `src/html_templates.cpp` com um simulador HTTP stateful:

```sh
python test/panel_harness.py --port 8765
# ou iniciando em modo AP (use --strict-ap-host para restringir Host a 192.168.4.1 como na placa):
python test/panel_harness.py --port 8765 --mode ap
```

Para executar a suíte automatizada em navegador real (Playwright / Chromium headless) contra o simulador local ou contra uma placa real na LAN autorizada:

```sh
node test/test_panel_browser.mjs
node test/test_panel_browser.mjs --target-url http://<IP-da-placa>
```

A suíte requer `playwright` ou `playwright-core` resolvível pelo Node (por exemplo, via `NODE_PATH`) e o Chromium instalado.

## Gravar pela USB

Conecte a placa de teste, execute `pio device list` e substitua `COM7` nos exemplos pela porta USB identificada (no Linux, por exemplo, `/dev/ttyUSB0`). Feche o monitor serial antes de gravar.

```sh
pio run -e esp32dev -t upload --upload-port COM7
pio device monitor --port COM7 --baud 115200
```

O [roteiro de bancada](docs/bancada.md) cobre a validação física, a rede e a delimitação entre testes em bancada real e simulação.

## Primeiro uso

1. Grave o firmware pela USB e abra o monitor serial em 115200 baud.
2. No primeiro boot, sem credenciais Wi-Fi salvas, a placa abre o SoftAP `esp32ir-<sufixo>` (o sufixo vem do MAC) em `http://192.168.4.1/`. A senha do SoftAP é aleatória por boot e é impressa na serial USB na linha `AP: ... | senha desta sessao: ...`.
3. Conecte o computador ou celular a esse SoftAP e abra o painel. Na aba **Wi-Fi**, informe o SSID e a senha de uma rede **2,4 GHz**. A placa tenta conectar por cerca de 20 s; se falhar, volta ao AP e informa o motivo.
4. Depois de associada, acesse `http://<IP>/` ou `http://esp32ir-<sufixo>.local/` a partir de um peer da LAN autorizada. O token Bearer do app é mantido pela placa e pode ser exibido uma única vez ao ser rotacionado na aba **Acesso / App**; `pair` na serial USB mostra o token atual.
5. Para recuperar o acesso sem apagar os dados salvos, use `wifi ap` (SoftAP temporário) ou `admin reset` (remove a senha do painel) pela serial USB. O roteiro completo, incluindo a ligação do receptor e do emissor, está em [docs/bancada.md](docs/bancada.md).

## Painel web embarcado (`GET /`)

O painel é servido diretamente pela flash do ESP32 (sem CDN externo, layout responsivo para celular e CSP estrita `default-src 'none'; script-src 'self'; style-src 'self'`), tanto no SoftAP inicial (`http://192.168.4.1/`) quanto em modo STA na rede local autorizada (`http://<IP>/` ou `http://esp32ir-<sufixo>.local/`), sem exigir o app separado nem copiar Bearer token.

O painel é organizado em três abas:

1. **Controle IR**: iniciar/cancelar captura, visualizar o sinal capturado em tempo real — tanto protocolos decodificados (`NEC`, `SAMSUNG`, `SONY`, `JVC`, `PANASONIC`) quanto **aprendizado RAW limitado** para quadros longos (como controles de ar-condicionado, até **448 pulsos** em **38 kHz**), com diagnóstico explícito de `no_signal`, `unsupported_protocol`, `overflow` e `storage_error` —, salvar até **16 comandos** em NVS (nomes de **1 a 16** caracteres ASCII visíveis, sem espaços nas pontas), listar (`X de 16` diferenciando decodificado vs `RAW (N pulsos, 38 kHz)`), emitir comando salvo, apagar e enviar comandos IR diretos, exibindo sempre o resultado real do driver.
2. **Wi-Fi**: consultar o estado da rede (IP, mDNS, SSID atual sem nunca expor a senha, RSSI e uptime), configurar ou trocar a rede Wi-Fi com confirmação prévia, contagem regressiva e instrução de retorno ao AP (`esp32ir-<sufixo>`) caso falhe em ~20 s, além de botão de recuperação para modo AP temporário preservando token, lista `lan`, senha do painel e sinais salvos.
3. **Acesso / App**:
   - **Login opcional do painel**: desativado por padrão em modo sem senha explícito (restrito à LAN autorizada, com faixa fixa de aviso declarando que qualquer aparelho autorizado controla o IR e também pode trocar o Wi-Fi, rotacionar o token do app e definir senha de administrador, e com confirmação explícita nessas ações sensíveis). Quando ativado, armazena a senha apenas como hash PBKDF2-HMAC-SHA256 + sal aleatório de 16 bytes em NVS, autentica via sessão (`POST /login` e `POST /logout`) com cookie `HttpOnly; SameSite=Strict` (TTL deslizante reemitido a cada requisição autenticada e proteção contra evicção por acessos anônimos), aplica backoff crescente por IP de origem após erros de senha (`429`), falha fechado (`503`) em caso de corrupção da chave `admin_auth` na NVS e documenta o reset **só pela USB** (`admin reset` / `admin off`).
   - **Token Bearer do app separado**: gera/rotaciona o token sob demanda atrás da sessão com confirmação explícita, exibindo o novo token de 64 hex **uma única vez** com botão de copiar (nunca em URL, histórico ou logs).

Todas as ações mutáveis do painel exigem validação estrita de `Host`, `Origin`/`Sec-Fetch-Site`, cookie de sessão `HttpOnly; SameSite=Strict` e cabeçalho `X-CSRF-Token` por sessão. A sessão web **não** autentica a API Bearer (`/status`, `/learn`, `/protocols`, `/send`), e o Bearer do app **não** abre nem muta rotas do painel (`403`).

## Menu e comandos pela serial USB

Todos os comandos pela serial USB (115200 baud) devem ser enviados em linha única encerrada com Enter (`\n`, com `\r\n` opcional). Envie `help` (ou `menu` / `?`) para listar os comandos disponíveis:

| Comando USB | Função |
| --- | --- |
| `help` / `menu` / `?` | Exibe o menu de comandos USB. |
| `status` | Exibe modo (`STA`/`AP`), IP, mDNS, login do painel, contagem IR (`X/16`) e estado da captura. |
| `wifi set {"ssid":"..","password":".."}` | Grava novas credenciais Wi-Fi (somente a chave `wifi` em NVS) e reinicia com desconexão limpa. Em modo AP, o JSON puro `{"ssid":"..","password":".."}` continua aceito. |
| `wifi ap` | Reinicia em modo AP temporário de recuperação (`192.168.4.1`) preservando Wi-Fi salvo, token, lista `lan`, senha admin e comandos IR. |
| `wifi clear` | Remove apenas a credencial Wi-Fi da NVS e reinicia em modo AP. |
| `admin status` | Mostra se o login do painel está ativado ou em modo sem senha na LAN autorizada. |
| `admin set <senha>` | Ativa ou altera a senha do painel (8–64 caracteres ASCII, gravada com hash+sal PBKDF2, nunca exibida nos logs). |
| `admin off` / `admin reset` | Desativa a senha do painel (recuperação de acesso via USB) e encerra sessões web ativas. |
| `ir learn` / `ir last` | Inicia captura IR (15 s; decodificados ou RAW até 448 pulsos em 38 kHz) ou mostra estado, último sinal e diagnóstico explícito (`no_signal`, `unsupported_protocol`, `overflow`, `storage_error`). |
| `ir save <nome>` | Salva o último sinal capturado (decodificado ou RAW limitado) com `<nome>` (1–16 chars) na NVS pelo serviço IR compartilhado. |
| `ir add <PROTO> <HEX> <BITS> <nome>` | Salva um comando IR direto na NVS pelo serviço IR compartilhado. |
| `ir list` / `ir send <nome>` / `ir del <nome>` | Lista comandos salvos (`X de 16`, indicando decodificado ou `RAW (N pulsos, 38 kHz)`), emite um comando salvo retornando o resultado real do driver ou remove um comando. |
| `ir raw <PROTO> <HEX> <BITS>` | Envia um comando IR direto pelo serviço IR compartilhado, informando o resultado real do driver. |
| `pair` | No modo STA, exibe IP, mDNS e Bearer token atual do app separado. |
| `rotate` | No modo STA, substitui o Bearer token em NVS (preservando lista `lan` e demais dados) e reinicia. |
| `lan <CIDR[,CIDR]>` / `lan clear` | No modo STA, autoriza até 4 CIDRs privados RFC 1918 ou revoga rotas adicionais. |

### Limites técnicos de IR (portadora, buffering e NVS)

- **Portadora e controles suportados**: o receptor padrão em GPIO 14 é demodulado para **38 kHz**, e o aprendizado **RAW limitado** reemite sempre em portadora fixa de **38 kHz** via `IRsend::sendRaw`. Controles que operam em outras frequências (36 kHz, 40 kHz, 56 kHz) podem ter perda de alcance ou não responder; controles puramente **RF/Bluetooth** não emitem infravermelho e não podem ser capturados.
- **Buffering de quadros longos**: o receptor usa `IR_RX_BUFFER = 1024` entradas e `IR_RX_TIMEOUT_MS = 50 ms` (capturando quadros longos e multi-bloco típicos de ar-condicionado). Quadros não pertencentes aos 5 protocolos decodificados (`NEC` 32b, `SAMSUNG` 32b, `SONY` 12/15/20b, `JVC` 16b, `PANASONIC` 48b) são aceitos como **RAW limitado** durante a janela ativa de captura (`ir learn` ou **Iniciar captura**) quando possuem entre **6 e 448 pulsos** (`IR_RAW_MIN_LEN = 6`, `IR_RAW_MAX_LEN = 448`) e sem estouro de buffer.
- **Diagnósticos explícitos**: tanto o painel web (`/panel/state`) quanto a serial USB (`status` / `ir last`) distinguem explicitamente: `no_signal` (tempo esgotado sem pulsos no GPIO 14), `unsupported_protocol` (quadro curto/incompleto ou repetição isolada fora do formato aceito), `overflow` (estouro do buffer RX de 1024 entradas ou quadro acima de 448 pulsos RAW, exibindo contagem e limite) e `storage_error` (NVS cheia `16/16`, blob acima da cota ou erro de gravação na flash).
- **Armazenamento NVS e retrocompatibilidade**: até **16 slots** (`c0`..`c15`) na partição NVS de 20 KiB. Comandos decodificados preservam integralmente o formato JSON legado (`{"n","p","v","b"}`), garantindo 100% de retrocompatibilidade com comandos já salvos em versões anteriores. Comandos RAW são gravados em formato binário compacto (`IRW1`, até **920 bytes** por comando) carregado sob demanda na emissão; caso múltiplos quadros RAW longos esgotem a cota real da partição NVS antes de 16 slots, o gateway rejeita a gravação com `storage_error` preservando os slots já gravados.

### Permitir acesso de outra sub-rede IPv4

Se sua rede já roteia o tráfego até o gateway, abra a serial USB com o gateway conectado no modo normal (STA), envie uma linha `lan <CIDR>` e pressione Enter. Use o endereço de rede e o tamanho do prefixo do IPv4 de origem efetivamente visto pela placa na conexão TCP. Por exemplo, `lan 10.23.6.0/24` permite essa sub-rede e `lan 10.23.6.25/32` permite apenas esse IP. Se houver NAT no caminho entre o cliente e o gateway, a placa vê o IP traduzido pelo NAT (e não o IP original do cliente); o CIDR configurado precisa cobrir esse IP traduzido, ciente de que liberar um IP de NAT compartilhado autoriza qualquer cliente atrás dele. A placa aceita até quatro CIDRs dentro dos blocos IPv4 privados RFC 1918, separados por vírgulas sem espaços. Use a menor faixa que atenda aos clientes, como um `/32` para cada IP fixo.

O comando substitui a lista inteira, preserva o token Bearer salvo e reinicia após confirmar a gravação. Uma lista inválida é rejeitada sem substituir a anterior. Para revogar todos os acessos por rotas adicionais (mantendo o token Bearer atual), envie `lan clear` e pressione Enter.

O HTTP transmite dados em claro na LAN local; use uma rede local de confiança, mantenha a porta 80 fora de encaminhamentos externos e proteja o acesso físico à USB e à placa.

- [Contrato HTTP (API do app e painel local)](docs/api.md)
- [Roteiro de bancada e recuperação](docs/bancada.md)
- [Versões, origens e avisos de terceiros](docs/dependencias.md)

## Versão

Primeira versão pública: **v0.1.0**, distribuída como release de código-fonte (sem binários pré-compilados).

## Licença

O código e a documentação próprios deste firmware são licenciados sob a [Licença MIT](LICENSE).

As dependências de terceiros conservam suas próprias licenças e avisos. Consulte [Versões, origens e avisos de terceiros](docs/dependencias.md).

A distribuição de imagens binárias do firmware exige revisar as licenças e os avisos de todos os componentes incorporados ao build, incluindo as condições aplicáveis à ligação estática.
