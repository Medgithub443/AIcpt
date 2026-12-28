# Changelog — AIcpt

## 0.6-alfa (2026-12-29)

Причина релиза: реальный .pkt, собранный из промпта 0.5, не открывался в PT.
Диагноз (доказан расшифровкой файла и корпусом): ИИ по совету промпта взял
model="Router-PT" для «лишних Ethernet» и соединил FastEthernet4/0…5/0
медным crossover — а эти порты ОПТИЧЕСКИЕ (eFiberFastEthernet). Медь на
оптике в PT невозможна (в корпусе из 79 реальных сейвов — ни одного).

### Главное

- **Валидатор .pkt** — `validate_pkt.py`: статический верификатор, который
  доказывает, что файл откроется в Cisco Packet Tracer 6.2. Проверяет
  контейнер (Twofish-EAX/zlib/XML), структуру и все семантические запреты
  PT: существование портов в линках, совместимость кабель↔порт, два кабеля
  в один порт, индексы FROM/TO, PORT без TYPE и пр. Калиброван на 79 реальных
  сейвах: **0 ложных срабатываний**; все синтетические порчи ловит.
  `python validate_pkt.py file.pkt` → exit 0/1.
- **Валидация линков в сборщике**: `build_full_xml` больше не создаёт
  невозможные линки — несуществующий порт, несовместимый кабель и дубль
  порта дают точную ошибку; медь на двух оптических портах автоматически
  заменяется на fiber (с предупреждением).
- **WIC-карты**: `<modules><module model="WIC-1ENET" slot="1"/></modules>`
  вставляет реальную карту в пустой слот 1841 → порт Ethernet0/1/0
  (10 Мбит/copper), WIC-2T/HWIC-2T → Serial0/{slot}/0..1. Структуры и
  имена — из реальных сейвов (IsatapPcClient.pkt, asa_acl_nat.pkt).
- **Промпт переписан**: убрана ловушка «Router-PT для лишних Ethernet»;
  добавлены WIC-карты, правила кабель↔порт и предупреждение об оптических
  FastEthernet4/0-5/0.
- **Реестр исправлен по корпусу**: Cloud-PT = Serial0..3, Modem0..1,
  Ethernet0, Coaxial0 (порядок сверен с шаблоном и реальным сейвом);
  Sniffer = Port 0, Port 1.

### Доказательство

- Лаборатория из обращения пользователя (RIP, 5 роутеров, 1841+WIC-1ENET,
  crossover Ethernet0/1/0 ↔ Ethernet0/1/0) пересобрана через новый API:
  `lab15_rip_fixed.pkt` — валидатор зелёный, round-trip байт-в-байт.
- tests/test_validator.py: 10 проверок (валидные → OK, все виды порчи → ERROR);
- tests/selftest_corpus.py: 79 реальных сейвов → 0 ошибок;
- tests/test_wic_links.py: WIC-вставка + правила кабель↔порт;
- тесты 0.5 (test_fixes.py, test_release_lte.py) — зелёные.

## 0.5-alfa (2026-12-29)

Первый релиз после аудита «вслепую»: все 9 существенных багов найдены
сравнением с **расшифрованными реальными .pkt-файлами Packet Tracer 6.2**
(79 сейвов из дистрибутива PT 6.2) и исправлены. Каждое исправление
проверено автотестами (`tests/`) и байт-в-байт round-trip'ом
(XML → .pkt → XML).

### Новое

- **Сотовые и WiFi-сети в simplified-XML**: тег `<modules>` меняет модуль
  в первом съёмном слоте устройства. Пример для ноутбука с 3G/4G:
  `<modules><module model="cellular"/></modules>` → в XML подставляется
  `PT-LAPTOP-NM-3G/4G` с портом `Cellular0` (TYPE пустой, BANDWIDTH=54000,
  CLOCKRATE=2000000 — как в saves/6.2/Cellular). Поддержаны `wifi`/`wireless`,
  `cellular`/`lte`/`3g`/`4g` и полные имена `PT-*-NM-*`; семейство модуля
  вычисляется по модели устройства (Laptop-PT → PT-LAPTOP-NM-*, PC-PT →
  PT-HOST-NM-* и т.д.).
- **Коаксиальные линки** `type="coaxial"`: внешний `eCoaxial` без
  внутреннего TYPE, с GEO_VIEW_COLOR — формат реальных Cell Tower /
  Central-Office лабораторий.
- Атрибут `wifi_ssid` у устройства задаёт SSID в WIRELESS_CLIENT
  (беспроводная ассоциация без LINK-элемента — как в реальных файлах).
- `unpacket.py --raw`: пишет расшифрованные байты как есть (раньше XML
  переформатировался) — доказуемый байт-в-байт round-trip.
- `requirements.txt`, `VERSION`, этот CHANGELOG, `tests/` в поставке.

### Исправлено (xml_builder.py)

1. Шлюз и DNS конечных устройств пишутся на порт (PORT_GATEWAY/PORT_DNS) и
   в DNS_CLIENT/SERVER_IP — в реальных сейвах шлюз/DNS хранятся на порту
   (проверено на 20 файлах).
2. Формат `<link>` приведён к реальному: кэши `FROM/TO_PORT_MEM_ADDR` на
   всех линках, `DCEDEV/DCEPORT` на serial (DCE = сторона с clockrate),
   коаксиал — GEO_VIEW_COLOR без внутреннего TYPE, медь — внутренний
   TYPE=eStraightThrough без цвета.
3. Реестр портов: Central-Office-Server = `Backbone` + `Coaxial0/0..0/5`
   (было: вымышленные Modem0/Coaxial0-2/Fa0-4), Cell-Tower =
   `Coaxial0`/`Cellular0` (сверено с saves/6.2/Cellular/*.pkt).
4. Из DHCP-блока убран несуществующий в реальных файлах `<AUTOCONFIG>`.
5. Пустые `<devices>/<links>` больше не вызывают DeprecationWarning.

### Исправлено (table_builder.py)

6. Столбец «Подсеть/Subnet» классифицируется как маска, а не сеть;
   автолинк switch↔switch — crossover; «Vlan» без номера → Vlan1.

### Исправлено (prompt_builder.py)

7. «Добавить авто-распознанную топологию» действительно работает для
   PDF/DOCX: встроенные изображения документа (pypdf page.images /
   word/media) передаются в topology_recogniser — раньше передавался
   сам документ и распознавание всегда падало с ValueError.

### Доказательство

Интеграционный тест `tests/test_release_lte.py`: LTE-лаборатория
(2 сервера, Hub, Central-Office, Cell-Tower, 2 ноутбука с 3G/4G,
3 медных + 1 коаксиальный линк) собирается **только публичным API** из
обычного simplified-XML и проходит байт-в-байт round-trip. В 0.4.x для
этой же лаборатории требовалась ручная хирургия XML-шаблона.

## 0.4.2-alfa (2026-12-28)

- Финальная сборка доаудитного состояния проекта.

## 0.4a

- topology_recogniser (BETA), pre_prompt.txt, specification_guide.txt,
  devices_reference.txt.
