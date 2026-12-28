# AIcpt — описание сети → Cisco Packet Tracer .pkt

**Версия: 0.6-alfa** (см. [CHANGELOG.md](CHANGELOG.md))

AIcpt берёт описание сети на естественном языке (или текст лабораторной
работы в txt/pdf/docx), превращает его в **prompt для нейросети**,
а упрощённый XML, который вернёт Claude/ChatGPT, превращает в **валидный
Cisco Packet Tracer 6.2 XML** и затем шифрует в формат **.pkt**.

> 0.6-alfa — добавлен **валидатор .pkt** (`validate_pkt.py`), проверяющий
> что файл откроется в PT 6.2; сборщик больше не создаёт невозможные линки
> (медь на оптике и т.п.); поддержка WIC-карт (WIC-1ENET → Ethernet0/1/0).
> Полная история — в [CHANGELOG.md](CHANGELOG.md).

## Как это работает

```
[описание сети]        ┌────────────────┐        ┌─────────────┐
  txt / pdf / docx ──► │ prompt_builder │ ──►    │ prompt_for_ │ ──► Claude / ChatGPT
                       └────────────────┘        │  ai.txt     │           │
                                                 └─────────────┘           ▼
                                                                     [упрощённый XML]
                                                                           │
                       ┌────────────────┐        ┌──────────────┐          │
     network.pkt ◄──── │ Twofish / EAX  │ ◄───── │ xml_builder  │  ◄───────┘
                       └────────────────┘        │ + white.xml  │
                                                 └──────────────┘
```

## Установка

Нужен Python 3.10+.

```bash
pip install -r requirements.txt
# Опционально — для авто-распознавания топологии (вкладка 1, BETA):
# (раскомментируйте соответствующие строки в requirements.txt)
pip install opencv-python numpy pillow pymupdf
```

Всё остальное (zlib, xml.etree, struct) — стандартная библиотека.
Модули Twofish/EAX лежат рядом, отдельно ставить не нужно.

## Запуск

### GUI (PyQt5) — рекомендуется

```bash
python main.py
```

Открывается окно с тремя вкладками:

1. **«Промпт для нейросети»** — выбери txt/pdf/docx с описанием сети,
   нажми «Собрать prompt_for_ai.txt», скопируй получившийся текст и
   вставь в Claude или ChatGPT.
   - Чекбокс **«Добавить авто-распознанную топологию [BETA]»** (по
     умолчанию вкл, активен только для PDF/DOCX) запускает
     `topology_recogniser` — он находит в документе скриншот схемы,
     детектирует устройства и связи, добавляет результат в промпт.

2. **«Сборка .pkt»** — вставь упрощённый XML от нейросети (или загрузи
   из файла), нажми «Собрать полный XML и .pkt». Готовый `realTopolog.pkt`
   появится в каталоге сессии `output/YYYY-MM-DD_HH-MM-SS/`.

3. **«Таблица IP-плана»** — заполни таблицу: Сеть | Устройство | Интерфейс |
   IP | Маска | Шлюз | Тип. Если столбец «Тип» пустой, программа определит
   его сама по имени (Server2_popov → server, Router1 → router, SW1 → switch,
   Hub-X → hub, Comp1/PC1 → pc). Кнопка «Сгенерировать» переведёт таблицу
   в simplified XML и автоматически перейдёт ко 2-й вкладке.

### CLI

```bash
# Шаг 1: собрать prompt_for_ai.txt
python main.py prompt "моё_задание.pdf"
# → output/2026-04-18_14-33-09/prompt_for_ai.txt

# скопировал промпт в Claude, получил XML, сохранил в simplified.xml

# Шаг 2: собрать полный XML и упаковать в .pkt
python main.py build simplified.xml
# → output/…/realTopolog.xml и realTopolog.pkt

# Шаг 3: проверить, что .pkt откроется в Packet Tracer 6.2
python validate_pkt.py realTopolog.pkt
# ВЕРДИКТ: ОШИБОК НЕТ / НЕ ОТКРОЕТСЯ (exit 0/1)
```

## Структура проекта

```
AIcpt/
├── main.py                          # CLI + PyQt5 GUI (3 вкладки)
├── validate_pkt.py                   # валидатор .pkt: откроется ли в PT 6.2  (NEW v0.6a)
├── prompt_builder.py                # описание → prompt_for_ai.txt
├── table_builder.py                 # IP-таблица → simplified XML
├── xml_builder.py                   # simplified → полный PT XML → .pkt
├── topology_recogniser_helper.py    # PDF/DOCX → recogniser  (NEW v0.4a)
├── repacket.py / unpacket.py        # шифровка/расшифровка .pkt
├── white.xml                        # пустой шаблон PT 6.2
├── templates/                       # 44 DEVICE-шаблона
├── topology_recogniser/             # утилита распознавания  (NEW v0.4a)
│   ├── topology_recogniser.py
│   └── Logical/                     # ~50 PNG-иконок устройств
├── Decipher/                        # Twofish + EAX + CMAC
├── tests/                           # автотесты: фиксы + LTE-лаба (NEW v0.5a)
├── VERSION / CHANGELOG.md / requirements.txt  (NEW v0.5a)
├── pre_prompt.txt                   # ENG: инструкция для AI  (v0.4a)
├── specification_guide.txt          # ENG: спецификация       (v0.4a)
├── devices_reference.txt            # ENG: каталог            (v0.4a)
└── output/                          # рабочие сессии
    └── 2026-04-25_18-14-59/
        ├── user_input.txt, prompt_for_ai.txt
        ├── simplified.xml
        ├── realTopolog.xml      # валидный Cisco PT XML
        └── realTopolog.pkt      # шифрованный .pkt (открывается в PT 6.2)
```

## Формат упрощённого XML

Нейросеть должна вернуть один блок `<network>` с двумя секциями:

```xml
<network>
  <devices>
    <device name="R1" type="router" model="1841" x="200" y="200">
      <interface name="FastEthernet0/0" ip="10.0.0.1" subnet="255.255.255.0"/>
      <config>
        <line>hostname R1</line>
        <line>interface FastEthernet0/0</line>
        <line> ip address 10.0.0.1 255.255.255.0</line>
        <line> no shutdown</line>
      </config>
    </device>
    <device name="PC1" type="pc" model="PC-PT" x="400" y="200">
      <interface name="FastEthernet0" ip="10.0.0.10" subnet="255.255.255.0"
                 gateway="10.0.0.1"/>
    </device>
  </devices>
  <links>
    <link from="R1" from_port="FastEthernet0/0"
          to="PC1" to_port="FastEthernet0" type="copper"/>
  </links>
</network>
```

Полный справочник разрешённых тегов — в `specification_guide.txt`,
список моделей — в `devices_reference.txt`. Оба файла автоматически
включаются в `prompt_for_ai.txt`, так что нейросеть их увидит.

### Новое в 0.6-alfa: беспроводные, сотовые и WIC-карты

Съёмные модули задаются тегом `<modules>` — WiFi и 3G/4G для хостов,
WIC-карты для роутеров; коаксиальный линк — `type="coaxial"`, SSID —
`wifi_ssid`:

```xml
<device name="NOTEBOOK-1" type="laptop" model="Laptop-PT" x="250" y="680">
  <modules><module model="cellular"/></modules>   <!-- PT-LAPTOP-NM-3G/4G -->
  <interface name="Cellular0" ip="192.168.1.101" subnet="255.255.255.0"/>
</device>
<device name="R1" type="router" model="1841">
  <modules><module model="WIC-1ENET" slot="1"/></modules>  <!-- Ethernet0/1/0 -->
  <interface name="Ethernet0/1/0" ip="31.0.0.1" subnet="255.0.0.0"/>
</device>
<link from="LTE-TOWER" from_port="Coaxial0" to="CO-SERVER"
      to_port="Coaxial0/0" type="coaxial"/>      <!-- eCoaxial, реальный формат -->
```

**Кабель должен подходить к порту** (сборщик отклонит невозможное): медь —
только в медные порты, serial — в serial, fiber — в оптические
(внимание: у Router-PT порты FastEthernet4/0 и 5/0 — оптические!).

Готовый интеграционный пример — LTE-лаборатория (Cell Tower + CO-Server +
2 ноутбука с 3G/4G) — собран и проверена в `tests/test_release_lte.py`.

## Валидатор .pkt (проверка «откроется ли в PT 6.2")

```bash
python validate_pkt.py file.pkt            # текстовый вердикт
python validate_pkt.py file.pkt --json      # машина-читаемый JSON
```

Проверяет контейнер (Twofish-EAX/zlib/XML), структуру и все известные
запреты загрузчика PT 6.2: существование портов в линках, совместимость
кабель↔порт, два кабеля в один порт, индексы FROM/TO и пр. Калиброван на
79 реальных сейвах из дистрибутива PT 6.2 — 0 ложных срабатываний;
`[ERROR]` = доказанная невозможность открытия, `[WARN]` = откроется, но
подозрительно.

## Тесты

```bash
python tests/test_fixes.py         # 30 проверок всех фиксов 0.5-alfa
python tests/test_release_lte.py   # LTE-лаборатория чистым API + round-trip
python tests/test_validator.py     # валидатор: 10 позитив/негатив проверок
python tests/test_wic_links.py     # WIC-карты + правила кабель↔порт
python tests/selftest_corpus.py   # 79 реальных сейвов → 0 ошибок (если корпус доступен)
```

Оба теста включают байт-в-байт round-trip (XML → .pkt → XML через
`unpacket.py --raw`).

## Частые проблемы

**«PyQt5 не установлен»**
```bash
pip install PyQt5
```

**«ModuleNotFoundError: No module named 'pypdf'»**
```bash
pip install pypdf
# или старая альтернатива:
pip install PyPDF2
```

**«ModuleNotFoundError: No module named 'docx'»**
```bash
pip install python-docx   # пакет называется python-docx, а import — docx
```

**«В ответе нейросети не найдено `<network>…</network>`»**
Нейросеть обернула XML в markdown-блок или добавила текст до/после.
Удали всё лишнее и оставь только `<network>…</network>`.

**Файл .pkt не открывается в Packet Tracer**
- Убедись, что версия Packet Tracer — **6.2**. Файлы несовместимы с 7.x/8.x.
- Открой `output/…/realTopolog.xml` вручную и проверь, что он валиден.
- Проверь, что все устройства в `<link>` существуют как `<device>` с тем
  же именем буква-в-букву.

## Лицензия

Скрипты шифрования (repacket/unpacket/Decipher/*) взяты из публичного
проекта, используются «как есть» для образовательных целей.
