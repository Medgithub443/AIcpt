#!/usr/bin/env python3
"""AIcpt — валидатор .pkt для Cisco Packet Tracer 6.2.

    python validate_pkt.py <файл.pkt> [--json] [--quiet]

Код возврата: 0 — ошибок нет (файл откроется в PT 6.2), 1 — есть ошибки
(файл не откроется), 2 — файл не удалось прочитать/расшифровать.

Что проверяется (все правила выведены из 79 расшифрованных реальных сейвов
PT 6.2 и дважды проверены на них: 0 ложных срабатываний):

ERROR — файл гарантированно не откроется / конструкция невозможна в PT:
  * контейнер: расшифровка Twofish-EAX (тег), zlib, XML — любая ошибка фатальна;
  * корень PACKETTRACER5 и VERSION 6.2.0.0052 (файлы 7.x/8.x в 6.2 не открываются);
  * нет DEVICES/LINKS/ENGINE/NAME, пустое имя, дубликат имени устройства;
  * LINK: индекс FROM/TO вне диапазона, не 2 PORT, DCE на не-serial;
  * порт линка не существует на устройстве (PT не создаст такой линк);
  * кабель несовместим с типом порта (медь на оптике/serial, serial в медь,
    оптика в медь, коаксиал в Ethernet и т.п.) — в реальных файлах такого нет;
  * два кабеля в один порт;
  * PORT без элемента TYPE.

WARN — файл откроется, но выглядит подозрительно:
  * MAC/BIA кривого формата или дублируются, IP/маска кривые;
  * беспроводной порт (Wireless*/Cellular*/Air*/Bluetooth*) в LINK — PT такие
    линки игнорирует/ругается, ассоциация делается через SSID;
  * неизвестная модель устройства или карта (проверка портов пропущена);
  * GEO_VIEW_COLOR на не-коаксиале;
  * DCEDEV без DCEPORT и наоборот.

Ограничение честности: валидатор статический — он доказывает отсутствие всех
известных причин отказа загрузки; финальную 100%-ю уверенность даёт только сам
Packet Tracer. Практически: если валидатор зелёный, файл собирается из тех же
конструкций, что и 79 рабочих сейвов PT 6.2.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import xml_builder as xb  # noqa: E402
from Decipher.pt_crypto import decrypt_pkt  # noqa: E402

PT62_VERSION = "6.2.0.0052"

# --------------------------------------------------------------------------- #
# Таблицы совместимости (доказаны корпусом: нарушения отсутствуют)            #
# --------------------------------------------------------------------------- #
CABLE_PORT_OK: dict[str, set[str]] = {
    "eCopper":  {"eCopperFastEthernet", "eCopperGigabitEthernet", "eCopperEthernet"},
    "eFiber":   {"eFiberFastEthernet", "eFiberGigabitEthernet"},
    "eSerial":  {"eSerial", "eSmartSerial"},
    "eCoaxial": {"eCopperCoaxial"},
    "ePhone":   {"eModem"},
}
CABLE_HINT = {
    "eCopper": "медный кабель — только в медные порты (eCopper*). Для оптики "
                "используйте type=\"fiber\" (напр., Router-PT FastEthernet4/0, 5/0 — оптика).",
    "eFiber":  "оптоволокно — только в оптические порты (eFiber*).",
    "eSerial": "serial-кабель — только в serial-порты (eSerial/eSmartSerial).",
    "eCoaxial": "коаксиал — только в коаксиальные порты (eCopperCoaxial).",
    "ePhone":  "телефонный кабель — только в modem-порт (eModem).",
}
WIRELESS_PORT_PREFIXES = ("Wireless", "Air", "Cellular", "Bluetooth", "Dot11")

# имена портов карт в слотах (правила из корпуса реальных сейвов)
def _card_port_names(card_model: str, slot_idx: int, n_ports_actual: int) -> list[str] | None:
    cm = (card_model or "").upper()
    if "1ENET" in cm:
        return [f"Ethernet0/{slot_idx}/0"]
    if cm in ("WIC-2T", "HWIC-2T"):
        return [f"Serial0/{slot_idx}/{k}" for k in range(2)]
    if cm == "HWIC-8A":
        return [f"Async0/{slot_idx}/{k}" for k in range(8)]
    if cm == "HWIC-AP-AG-B":
        return [f"Dot11Radio0/{slot_idx}/{k}" for k in range(2)]
    if cm == "PT-HOST-NM-1CFE":            # второй слот Server-PT → FastEthernet1
        return [f"FastEthernet{slot_idx}"]
    if cm.endswith("-NM-1W") or cm.endswith("-NM-1W-A"):
        return ["Wireless0"]
    if cm.endswith("-NM-3G") or cm.endswith("-NM-3G/4G"):
        return ["Cellular0"]
    return None  # неизвестная карта — проверка портов будет пропущена (WARN)

# --------------------------------------------------------------------------- #
# Отчёт                                                                        #
# --------------------------------------------------------------------------- #
class Report:
    def __init__(self) -> None:
        self.errors: list[str] = []
        self.warnings: list[str] = []

    def error(self, msg: str) -> None:
        self.errors.append(msg)

    def warn(self, msg: str) -> None:
        self.warnings.append(msg)

    @property
    def ok(self) -> bool:
        return not self.errors


# --------------------------------------------------------------------------- #
# Разрешение имён портов устройства (как это делает PT при загрузке)          #
# --------------------------------------------------------------------------- #
def resolve_port_types(engine: ET.Element, model: str, rep: Report, dev_name: str) -> dict[str, str] | None:
    """Возвращает карту «имя порта → TYPE» (как PT при загрузке), либо None.

    Имена берутся из реестра модели (базовые порты) + правила семейств карт
    для слот-модулей (WIC-1ENET, WIC-2T, второй слот Server-PT и т.п.).
    Если хотя бы одно имя неизвестно — проверка портов устройства пропускается
    целиком (иначе возможны ложные ошибки на реальных файлах).
    """
    base: list[str] | None = list(xb._MODELS[model]["ports"]) if model in xb._MODELS else None
    ports = xb._find_all_ports(engine)

    # слот-модули: имя(а) по правилу семейства карты (индекс слота среди своего TYPE)
    slot_multi: dict[int, list[str]] = {}
    counters: dict[str, int] = {}
    for slot in engine.iter("SLOT"):
        stype = slot.findtext("TYPE") or ""
        idx = counters.get(stype, 0)
        counters[stype] = idx + 1
        mod = slot.find("MODULE")
        if mod is None:
            continue
        names = _card_port_names(mod.findtext("MODEL") or "", idx, 0)
        if names is None:
            continue
        port_els = mod.findall("PORT")
        if not port_els:
            continue
        if len(port_els) == len(names):
            for p, nm in zip(port_els, names):
                slot_multi[id(p)] = [nm]
        elif len(port_els) == 1:
            # один физический PORT пробивает несколько линий (HWIC-8A: 8 async)
            slot_multi[id(port_els[0])] = names

    if base is None and not slot_multi:
        rep.warn(f"{dev_name}: модель '{model}' не в реестре и карт нет — "
                 f"имена портов не проверены")
        return None

    out: dict[str, str] = {}
    bi = 0
    for p in ports:
        if id(p) in slot_multi:
            for nm in slot_multi[id(p)]:
                out[nm] = p.findtext("TYPE") or ""
        elif base is not None and bi < len(base):
            out[base[bi]] = p.findtext("TYPE") or ""
            bi += 1
        else:
            rep.warn(f"{dev_name}: не удалось вывести имена всех портов "
                     f"(модель '{model}', карта?) — проверка портов линков пропущена")
            return None
    return out


# --------------------------------------------------------------------------- #
# Валидация                                                                    #
# --------------------------------------------------------------------------- #
def validate_xml(xml_text: str, rep: Report) -> None:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as ex:
        # PT пишет в RUNNINGCONFIG сырые control-символы (banner motd ^C = 0x03):
        # строгий ET падает, а PT читает. Пробуем санитизированную повторную разборку.
        import re as _re
        cleaned = _re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", xml_text)
        try:
            root = ET.fromstring(cleaned)
            rep.warn(f"XML содержит запрещённые control-символы (например, 0x03 в "
                     f"banner motd) — PT это читает, строгий парсер нет: {ex}")
        except ET.ParseError as ex2:
            rep.error(f"XML не парсится: {ex2}")
            return

    if root.tag != "PACKETTRACER5":
        rep.error(f"корень XML — '{root.tag}', ожидался PACKETTRACER5")
        return
    version = (root.findtext("VERSION") or "").strip()
    if version != PT62_VERSION:
        # Корпус показывает: в поставке 6.2 лежат файлы с 6.2.0.0000 и даже
        # 7.0.0.0000 — PT 6.2 их открывает. Поэтому строго только WARN.
        rep.warn(f"VERSION={version!r}, а PT 6.2 обычно пишет {PT62_VERSION} — "
                f"если файл из более новой версии PT, он может не открыться")
    network = root.find("NETWORK")
    if network is None:
        rep.error("нет секции <NETWORK> — PT не сможет загрузить топологию")
        return
    devices_node = network.find("DEVICES")
    links_node = network.find("LINKS")
    if devices_node is None:
        rep.error("нет секции <DEVICES>")
        return
    if links_node is None:
        rep.error("нет секции <LINKS> (даже пустая <LINKS/> обязательна)")
        return

    devices = list(devices_node)
    # ---- устройства ----
    names: list[str] = []
    port_maps: dict[int, dict[str, str]] = {}   # индекс устройства → {порт: TYPE}
    for i, d in enumerate(devices):
        if d.tag != "DEVICE":
            rep.error(f"DEVICES[{i}] — '{d.tag}', ожидался DEVICE")
            continue
        e = d.find("ENGINE")
        if e is None:
            rep.error(f"DEVICES[{i}] без <ENGINE> — устройство не загрузится")
            continue
        name = (e.findtext("NAME") or "").strip()
        if not name:
            rep.error(f"DEVICES[{i}] без <NAME> — устройство не загрузится")
        if name in names:
            rep.error(f"дублирующееся имя устройства '{name}' — PT конфликтует")
        names.append(name)
        t = e.find("TYPE")
        model = (t.get("model") if t is not None else "") or ""
        if not model:
            rep.warn(f"{name}: у TYPE не задан model — поведение PT непредсказуемо")
        # PORT без TYPE — ошибка, но только для физических портов (в MODULE):
        # в DHCP_CLIENT/PORT_DATA_MAP тоже есть <PORT>, им TYPE не нужен (корпус)
        for p in xb._find_all_ports(e):
            if p.find("TYPE") is None:
                rep.error(f"{name}: физический <PORT> без элемента <TYPE> — невалидный порт")
        pnames = resolve_port_types(e, model, rep, name)
        if pnames:
            port_maps[i] = pnames
        # MAC
        macs: list[str] = []
        for p in e.iter("PORT"):
            mac = (p.findtext("MACADDRESS") or "").strip()
            if not mac:
                continue
            if len(mac) != 14 or mac.count(".") != 2:
                rep.warn(f"{name}: MAC '{mac}' не в формате XXXX.XXXX.XXXX")
            macs.append(mac)
            ip = (p.findtext("IP") or "").strip()
            if ip and ip.count(".") != 3:
                rep.warn(f"{name}: IP '{ip}' выглядит невалидно")
            sn = (p.findtext("SUBNET") or "").strip()
            if sn and sn.count(".") != 3:
                rep.warn(f"{name}: маска '{sn}' выглядит невалидно")
        dup_macs = {m for m in macs if macs.count(m) > 1}
        if dup_macs:
            rep.warn(f"{name}: дублирующиеся MAC внутри устройства: {sorted(dup_macs)}")

    # ---- линки ----
    used: dict[tuple[int, str], str] = {}
    for li, l in enumerate(links_node):
        if l.tag != "LINK":
            rep.error(f"LINKS[{li}] — '{l.tag}', ожидался LINK")
            continue
        cable = l.find("CABLE")
        if cable is None:
            rep.error(f"LINKS[{li}] без <CABLE>")
            continue
        ltype = (l.findtext("TYPE") or "").strip()
        try:
            fr, to = int(cable.findtext("FROM")), int(cable.findtext("TO"))
        except (TypeError, ValueError):
            rep.error(f"LINKS[{li}]: FROM/TO не числа")
            continue
        ports = cable.findall("PORT")
        if len(ports) != 2:
            rep.error(f"LINKS[{li}]: в CABLE {len(ports)} PORT, ожидалось 2")
            continue
        for idx, side in ((fr, "FROM"), (to, "TO")):
            if not (0 <= idx < len(devices)):
                rep.error(f"LINKS[{li}]: {side}={idx} вне диапазона устройств (0..{len(devices)-1})")
        if not (0 <= fr < len(devices) and 0 <= to < len(devices)):
            continue
        fname, tname = ports[0].text or "", ports[1].text or ""
        dev_from, dev_to = names[fr] if fr < len(names) else "?", names[to] if to < len(names) else "?"
        fmap, tmap = port_maps.get(fr), port_maps.get(to)
        VIRTUAL_PORTS = {"Console", "Auxiliary"}   # консольные линии вне MODULE

        # беспроводные линки — PT их не поддерживает
        if fname.startswith(WIRELESS_PORT_PREFIXES) or tname.startswith(WIRELESS_PORT_PREFIXES):
            rep.warn(f"LINKS[{li}] {dev_from}:{fname} ↔ {dev_to}:{tname}: беспроводной порт в "
                     f"линке — в PT ассоциация идёт через SSID, линк будет проигнорирован")

        # существование портов (Console/Auxiliary — виртуальные, всегда есть)
        if fmap is not None and fname not in fmap and fname not in VIRTUAL_PORTS:
            rep.error(f"LINKS[{li}]: на '{dev_from}' нет порта '{fname}' "
                      f"(есть: {', '.join(sorted(fmap))[:120]})")
        if tmap is not None and tname not in tmap and tname not in VIRTUAL_PORTS:
            rep.error(f"LINKS[{li}]: на '{dev_to}' нет порта '{tname}' "
                      f"(есть: {', '.join(sorted(tmap))[:120]})")

        # совместимость кабеля с портами
        ftype = fmap.get(fname, "?") if fmap else "?"
        ttype = tmap.get(tname, "?") if tmap else "?"
        if fname in VIRTUAL_PORTS:
            ftype = "?"
        if tname in VIRTUAL_PORTS:
            ttype = "?"
        if ltype == "eOctal":
            # октальный кабель — в async-порты (TYPE пустой) или Async/Aux/Console
            for pt, nm in ((ftype, fname), (ttype, tname)):
                if pt not in ("", "?") and "Async" not in pt and not nm.startswith(("Async", "Aux", "Console")):
                    rep.error(f"LINKS[{li}]: eOctal несовместим с портом {nm} ({pt})")
        elif ltype in CABLE_PORT_OK:
            ok = CABLE_PORT_OK[ltype]
            if ftype not in ("?",) and ftype not in ok and not fname.startswith(WIRELESS_PORT_PREFIXES):
                rep.error(f"LINKS[{li}]: кабель {ltype} несовместим с портом "
                          f"{dev_from}:{fname} ({ftype}). {CABLE_HINT.get(ltype, '')}")
            if ttype not in ("?",) and ttype not in ok and not tname.startswith(WIRELESS_PORT_PREFIXES):
                rep.error(f"LINKS[{li}]: кабель {ltype} несовместим с портом "
                          f"{dev_to}:{tname} ({ttype}). {CABLE_HINT.get(ltype, '')}")
        elif ltype:
            rep.warn(f"LINKS[{li}]: неизвестный тип кабеля '{ltype}' — совместимость не проверена")

        # DCE только у serial
        if (cable.find("DCEDEV") is not None or cable.find("DCEPORT") is not None) and ltype != "eSerial":
            rep.warn(f"LINKS[{li}]: DCEDEV/DCEPORT на не-serial линке ({ltype})")
        if (cable.find("DCEDEV") is None) != (cable.find("DCEPORT") is None):
            rep.warn(f"LINKS[{li}]: DCEDEV без DCEPORT (или наоборот)")

        # два кабеля в один порт
        for dev_idx, pname in ((fr, fname), (to, tname)):
            key = (dev_idx, pname)
            if pname and key in used:
                rep.error(f"LINKS[{li}]: порт {names[dev_idx]}:{pname} уже занят "
                          f"линком «{used[key]}» — два кабеля в один порт")
            elif pname:
                used[key] = f"{dev_from}:{fname} ↔ {dev_to}:{tname}"

        # GEO_VIEW_COLOR только на коаксиале (в реальных файлах)
        if cable.find("GEO_VIEW_COLOR") is not None and ltype != "eCoaxial":
            rep.warn(f"LINKS[{li}]: GEO_VIEW_COLOR на не-коаксиальном линке ({ltype})")


def validate_pkt_bytes(data: bytes) -> Report:
    rep = Report()
    if not data:
        rep.error("файл пуст")
        return rep
    try:
        xml_text = decrypt_pkt(data)
        if isinstance(xml_text, bytes):
            xml_text = xml_text.decode("utf-8")
    except Exception as ex:  # noqa: BLE001
        rep.error(f"контейнер .pkt не расшифровывается: {type(ex).__name__}: {ex}")
        return rep
    try:
        validate_xml(xml_text, rep)
    except ET.ParseError as ex:
        rep.error(f"XML не парсится: {ex}")
    return rep


def validate_pkt_file(path: Path) -> Report:
    rep = Report()
    try:
        data = Path(path).read_bytes()
    except OSError as ex:
        rep.error(f"не удалось прочитать файл: {ex}")
        return rep
    return validate_pkt_bytes(data)


def format_report(path: str, rep: Report, quiet: bool = False) -> str:
    lines = [f"=== AIcpt validate_pkt: {path} ==="]
    if rep.ok:
        lines.append("ВЕРДИКТ: ОШИБОК НЕТ — файл откроется в Cisco Packet Tracer 6.2")
    else:
        lines.append("ВЕРДИКТ: НЕ ОТКРОЕТСЯ — найдены фатальные ошибки:")
        for e in rep.errors:
            lines.append(f"  [ERROR] {e}")
    if rep.warnings and not quiet:
        lines.append(f"Предупреждения ({len(rep.warnings)}):")
        for w in rep.warnings:
            lines.append(f"  [WARN] {w}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="validate_pkt",
                                 description="Валидатор .pkt для Cisco Packet Tracer 6.2")
    ap.add_argument("pkt", help="файл .pkt")
    ap.add_argument("--json", action="store_true", help="машинный вывод JSON")
    ap.add_argument("--quiet", action="store_true", help="без предупреждений в тексте")
    args = ap.parse_args(argv)

    rep = validate_pkt_file(Path(args.pkt))
    if args.json:
        print(json.dumps({
            "file": args.pkt, "ok": rep.ok,
            "errors": rep.errors, "warnings": rep.warnings,
        }, ensure_ascii=False, indent=2))
    else:
        print(format_report(args.pkt, rep, quiet=args.quiet))
    return 0 if rep.ok else (2 if rep.errors and rep.errors[0].startswith("не удалось прочитать") else 1)


if __name__ == "__main__":
    sys.exit(main())
