# Dependências e avisos de terceiros

Versões verificadas no build `esp32dev` e em `pio pkg list -e esp32dev`. A plataforma, o core Arduino, o compilador, o empacotador e as quatro bibliotecas estão fixados em `platformio.ini`.

| Componente | Versão | Licença e procedência |
| --- | --- | --- |
| PlatformIO Core | 6.1.19 | Apache-2.0. Ferramenta de build. [Projeto](https://github.com/platformio/platformio-core) |
| Espressif32 | 6.12.0 | Apache-2.0 no manifesto. [Plataforma](https://github.com/platformio/platform-espressif32) |
| Arduino-ESP32 | 2.0.17, pacote `3.20017.241212+sha.dcc1105b` | LGPL-2.1-or-later no manifesto, com componentes e avisos próprios. Inclui bibliotecas WiFi, DNSServer, ESPmDNS, LittleFS e Preferences e o SDK ESP-IDF 4.4.7. [Core](https://github.com/espressif/arduino-esp32) |
| Toolchain Xtensa | 8.4.0+2021r2-patch5 | GPL-2.0-or-later no manifesto. Conferir os avisos da toolchain e da biblioteca de runtime. |
| esptool | 4.9.0, pacote `2.40900.250804` | GPL-2.0-or-later no manifesto. Gera as imagens do build. [Projeto](https://github.com/espressif/esptool) |
| IRremoteESP8266 | 2.9.0 | Texto LGPL 2.1 em `LICENSE.txt` do pacote. [Projeto](https://github.com/crankyoldgit/IRremoteESP8266) |
| ESPAsyncWebServer-esphome | 3.4.0 | `LGPL-3.0` no manifesto, com cabeçalhos indicando LGPL 2.1 ou posterior. A raiz do pacote examinado não traz arquivo de licença. [Fork declarado no manifesto](https://github.com/esphome/ESPAsyncWebServer) |
| AsyncTCP-esphome | 2.1.4 | `LGPL-3.0` no manifesto e texto LGPL 3 no pacote; cabeçalhos indicam 2.1 ou posterior. [Fork declarado no manifesto](https://github.com/esphome/AsyncTCP) |
| ArduinoJson | 7.4.2 | MIT, aviso de Benoît Blanchon no `LICENSE.txt`. [Projeto](https://github.com/bblanchon/ArduinoJson) |

O ambiente local também resolveu SCons 4.40801.0 (MIT), mkfatfs 2.0.1 (MIT), mklittlefs 1.203.210628 (MIT), mkspiffs 2.230.0 (MIT) e OpenOCD ESP32 2.1100.20220706 (GPL-2.0-or-later), conforme os manifestos dos pacotes. O trabalho verificou a compilação da aplicação. A resolução em outra máquina a partir de zero, a identidade binária entre máquinas e o inventário de avisos do SDK seguem pendentes.

Ao revisar a distribuição futura, preserve os avisos e os textos originais de terceiros, confirme a licença de cada fork na origem e verifique as obrigações para um firmware ligado estaticamente, incluindo os meios de substituição/religação quando aplicáveis. O inventário cobre as versões examinadas e os avisos locais, sem avaliação de advisories ou de distribuição. O firmware e a documentação próprios deste repositório são licenciados sob MIT (ver `LICENSE`); as dependências acima mantêm suas próprias licenças e avisos.
