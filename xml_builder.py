"""AIcpt — xml_builder (template-based, full device catalog).

Берёт реальные DEVICE-шаблоны из templates/*.xml (43 шаблона устройств
Cisco Packet Tracer 6.2), подставляет в них имя, IP, координаты,
running-config, серверные сервисы и пр., и вклеивает в white.xml.
"""

from __future__ import annotations

import copy
import struct
import sys
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path
from typing import Callable


Log = Callable[[str], None]


def _noop(_: str) -> None: ...


HERE = Path(__file__).resolve().parent
TEMPLATES_DIR = HERE / "templates"


# =============================================================================
# 1. РЕЕСТР МОДЕЛЕЙ
# =============================================================================

def _fa(start: int, count: int) -> list[str]:
    return [f"FastEthernet0/{i}" for i in range(start, start + count)]

def _gi(start: int, count: int) -> list[str]:
    return [f"GigabitEthernet0/{i}" for i in range(start, start + count)]

def _eth(start: int, count: int) -> list[str]:
    return [f"Ethernet0/{i}" for i in range(start, start + count)]

def _hub_ports(count: int) -> list[str]:
    return [f"Port {i}" for i in range(count)]


_MODELS: dict[str, dict] = {
    # ---- маршрутизаторы ------------------------------------------------------
    "1841":             {"file": "1841.xml",            "ports": _fa(0, 2),                    "kind": "router",  "oui": "0001.42"},
    "1941":             {"file": "1941.xml",            "ports": _gi(0, 2),                    "kind": "router",  "oui": "0001.43"},
    "2620XM":           {"file": "2620XM.xml",          "ports": _fa(0, 1),                    "kind": "router",  "oui": "0002.16"},
    "2621XM":           {"file": "2621XM.xml",          "ports": _fa(0, 2),                    "kind": "router",  "oui": "0002.17"},
    "2811":             {"file": "2811.xml",            "ports": _fa(0, 2),                    "kind": "router",  "oui": "0003.E4"},
    "2901":             {"file": "2901.xml",            "ports": _gi(0, 2),                    "kind": "router",  "oui": "0004.9A"},
    "2911":             {"file": "2911.xml",            "ports": _gi(0, 3),                    "kind": "router",  "oui": "0005.5E"},
    "819HGW":           {"file": "819HGW.xml",          "ports": _fa(0, 4) + ["FastEthernet1", "GigabitEthernet0", "Cellular0", "Serial0", "Vlan1"], "kind": "router", "oui": "0006.2A"},
    "Router-PT":        {"file": "Router-PT.xml",       "ports": _fa(0, 2) + ["Serial2/0", "Serial3/0", "FastEthernet4/0", "FastEthernet5/0"], "kind": "router", "oui": "0007.EC"},
    "Router-PT-Empty":  {"file": "Router-PT-Empty.xml", "ports": [],                            "kind": "router",  "oui": "0008.21"},

    # ---- коммутаторы ---------------------------------------------------------
    "2950-24":          {"file": "2950-24.xml",         "ports": _fa(1, 24),                                       "kind": "switch",  "oui": "0010.11"},
    "2950T-24":         {"file": "2950T-24.xml",        "ports": _fa(1, 24) + _gi(1, 2),                           "kind": "switch",  "oui": "0010.A4"},
    "2960-24TT":        {"file": "2960-24TT.xml",       "ports": _fa(1, 24) + _gi(1, 2),                           "kind": "switch",  "oui": "0011.93"},
    "3560-24PS":        {"file": "3560-24PS.xml",       "ports": _fa(1, 24) + _gi(1, 2),                           "kind": "switch",  "oui": "0012.7F"},
    "Switch-PT":        {"file": "Switch-PT.xml",       "ports": _fa(0, 6),                                        "kind": "switch",  "oui": "0030.A3"},
    "Switch-PT-Empty":  {"file": "Switch-PT-Empty.xml", "ports": [],                                                "kind": "switch",  "oui": "0030.B0"},

    # ---- защитный экран ------------------------------------------------------
    "5505":             {"file": "5505.xml",            "ports": _eth(0, 8),                    "kind": "firewall","oui": "0040.0B"},

    # ---- IP-телефон ----------------------------------------------------------
    "7960":             {"file": "7960.xml",            "ports": ["FastEthernet0/0", "PCFastEthernet0/1"], "kind": "ip_phone", "oui": "0050.0F"},

    # ---- беспроводные точки --------------------------------------------------
    "AccessPoint-PT":   {"file": "AccessPoint-PT.xml",  "ports": ["Wireless0", "Ethernet0/1/0"], "kind": "ap",     "oui": "0060.5C"},
    "AccessPoint-PT-A": {"file": "AccessPoint-PT-A.xml","ports": ["Wireless0", "Ethernet0/1/0"], "kind": "ap",     "oui": "0060.5D"},
    "AccessPoint-PT-N": {"file": "AccessPoint-PT-N.xml","ports": ["Wireless0", "Ethernet0/1/0"], "kind": "ap",     "oui": "0060.5E"},

    # ---- беспроводный роутер -------------------------------------------------
    "Linksys-WRT300N":  {"file": "Linksys-WRT300N.xml", "ports": ["Internet", "Ethernet1", "Ethernet2", "Ethernet3", "Ethernet4", "Wireless"], "kind": "wrouter", "oui": "0080.A1"},

    # ---- end-hosts -----------------------------------------------------------
    "PC-PT":            {"file": "pc-pt.xml",           "ports": ["FastEthernet0"],             "kind": "host",   "oui": "00D0.D3"},
    "Laptop-PT":        {"file": "Laptop-PT.xml",       "ports": ["FastEthernet0"],             "kind": "host",   "oui": "00D0.5E"},
    "Server-PT":        {"file": "Server-PT.xml",       "ports": ["FastEthernet0"],             "kind": "server", "oui": "00D0.97"},
    "Printer-PT":       {"file": "Printer-PT.xml",      "ports": ["FastEthernet0"],             "kind": "host",   "oui": "00D0.BC"},
    "WiredEndDevice-PT":   {"file": "WiredEndDevice-PT.xml",   "ports": ["FastEthernet0"], "kind": "host", "oui": "00D0.D0"},
    "WirelessEndDevice-PT":{"file": "WirelessEndDevice-PT.xml","ports": ["Wireless0"],     "kind": "host", "oui": "00D0.D1"},
    "TabletPC-PT":      {"file": "TabletPC-PT.xml",     "ports": ["Bluetooth0", "Wireless0"],   "kind": "host",   "oui": "00D0.E0"},
    "SMARTPHONE-PT":    {"file": "SMARTPHONE-PT.xml",   "ports": ["Bluetooth0", "Wireless0"],   "kind": "host",   "oui": "00D0.E1"},

    # ---- хаб / мост / репитер / сниффер -------------------------------------
    "Hub-PT":           {"file": "Hub-PT.xml",          "ports": _hub_ports(6),                 "kind": "hub",    "oui": "000D.BD"},
    "Bridge-PT":        {"file": "Bridge-PT.xml",       "ports": ["Ethernet0", "Ethernet1"],    "kind": "bridge", "oui": "0090.21"},
    "Repeater-PT":      {"file": "Repeater-PT.xml",     "ports": ["Ethernet0", "Ethernet1"],    "kind": "repeater", "oui": "00B0.C2"},
    "Sniffer":          {"file": "Sniffer.xml",         "ports": ["Port 0", "Port 1"],         "kind": "sniffer","oui": "00B1.C2"},

    # ---- модемы / облака / тв ------------------------------------------------
    # Порядок и состав сверены с шаблоном и реальным сейвом eigrp_fr_no_broadcast.pkt:
    # 4 × PT-CLOUD-NM-1S (Serial0..3), 2 × 1AM (Modem0..1), 1CE (Ethernet0), 1CX (Coaxial0)
    "Cloud-PT":         {"file": "Cloud-PT.xml",        "ports": [f"Serial{i}" for i in range(4)] + ["Modem0", "Modem1", "Ethernet0", "Coaxial0"], "kind": "cloud", "oui": "0090.A2"},
    "Cloud-PT-Empty":   {"file": "Cloud-PT-Empty.xml",  "ports": [],                                                                     "kind": "cloud", "oui": "0090.A3"},
    "DSL-Modem-PT":     {"file": "DSL-Modem-PT.xml",    "ports": ["Modem0", "Ethernet1"],       "kind": "modem",  "oui": "0090.A4"},
    "Cable-Modem-PT":   {"file": "Cable-Modem-PT.xml",  "ports": ["Coaxial0", "Ethernet1"],     "kind": "modem",  "oui": "0090.A5"},
    "Home-VoIP-PT":     {"file": "Home-VoIP-PT.xml",    "ports": ["Modem0", "Ethernet1"],       "kind": "voip",   "oui": "0090.A6"},
    # Реальные имена портов подтверждены расшифровкой saves/6.2/Cellular/*.pkt:
    #   Ethernet-порт CO-сервера в линках зовётся "Backbone", коаксиалы — Coaxial0/0..0/5.
    "Cell-Tower":       {"file": "Cell-Tower.xml",      "ports": ["Coaxial0", "Cellular0"],     "kind": "cell",   "oui": "0090.B0"},
    "CoAxialSplitter-PT":{"file": "CoAxialSplitter-PT.xml","ports": ["Coaxial0", "Coaxial1", "Coaxial2"], "kind": "splitter", "oui": "0090.B1"},
    "Central-Office-Server":{"file": "Central-Office-Server.xml","ports": ["Backbone"] + [f"Coaxial0/{i}" for i in range(6)], "kind": "co_server", "oui": "0090.B2"},
    "TV-PT":            {"file": "TV-PT.xml",           "ports": ["Coaxial0"],                  "kind": "host",   "oui": "0090.C0"},
    "Analog-Phone-PT":  {"file": "Analog-Phone-PT.xml", "ports": ["Modem0"],                    "kind": "host",   "oui": "0090.C1"},
}


# Тип устройства (из simplified XML) → дефолтная модель, если model не задан.
_TYPE_DEFAULT = {
    "router":       "1841",
    "switch":       "2960-24TT",
    "pc":           "PC-PT",
    "laptop":       "Laptop-PT",
    "server":       "Server-PT",
    "printer":      "Printer-PT",
    "ip_phone":     "7960",
    "access_point": "AccessPoint-PT",
    "hub":          "Hub-PT",
    "bridge":       "Bridge-PT",
    "repeater":     "Repeater-PT",
    "sniffer":      "Sniffer",
    "cloud":        "Cloud-PT",
    "modem":        "DSL-Modem-PT",
    "tablet":       "TabletPC-PT",
    "smartphone":   "SMARTPHONE-PT",
    "tv":           "TV-PT",
    "firewall":     "5505",
    "wireless_router": "Linksys-WRT300N",
    "voip":         "Home-VoIP-PT",
}


def resolve_model(dtype: str, model: str | None) -> tuple[str, dict]:
    """type+model → (resolved_model, model_info). Если ничего не подошло — PC-PT."""
    if model and model in _MODELS:
        return model, _MODELS[model]
    fallback = _TYPE_DEFAULT.get((dtype or "").lower(), "PC-PT")
    return fallback, _MODELS[fallback]


# =============================================================================
# 2. УТИЛИТЫ
# =============================================================================


def _gen_mac(oui: str, device_idx: int, port_idx: int) -> str:
    low = (device_idx * 100 + port_idx + 1) & 0xFFFFFF
    return f"{oui}{low >> 16 & 0xFF:02X}.{low & 0xFFFF:04X}"


def _mac_to_eui64_ll(mac: str) -> str:
    hx = mac.replace(".", "").replace(":", "").upper()
    if len(hx) != 12:
        return ""
    b = [int(hx[i : i + 2], 16) for i in range(0, 12, 2)]
    b[0] ^= 0x02
    groups = [
        f"{b[0]:X}{b[1]:02X}",
        f"{b[2]:02X}FF",
        f"FE{b[3]:02X}",
        f"{b[4]:02X}{b[5]:02X}",
    ]
    return "FE80::" + ":".join(groups).upper()


def _gen_serial(kind: str, idx: int) -> str:
    if kind in ("host", "server", "ap", "hub", "ip_phone", "bridge", "repeater"):
        return f"PTT{idx:04d}X{idx * 7 % 1000:03d}"
    if kind == "switch":
        return f"FOC{idx:04d}Z{idx * 11 % 100:02d}A"
    return f"FTX{idx:04d}Y{idx * 13 % 1000:03d}"


def _set_text(el: ET.Element | None, text: str) -> None:
    if el is not None:
        el.text = text


def _find_all_ports(engine: ET.Element) -> list[ET.Element]:
    ports: list[ET.Element] = []

    def walk(e: ET.Element) -> None:
        for child in list(e):
            if child.tag == "PORT":
                ports.append(child)
            else:
                walk(child)

    module = engine.find("MODULE")
    if module is not None:
        walk(module)
    return ports


# =============================================================================
# 3. ПАРСИНГ УПРОЩЁННОГО XML
# =============================================================================


def _extract_network_root(text: str) -> ET.Element:
    s = text.strip()
    start = s.find("<network")
    end = s.rfind("</network>")
    if start == -1 or end == -1:
        raise ValueError("В ответе нейросети не найдено <network>…</network>.")
    chunk = s[start : end + len("</network>")]
    try:
        return ET.fromstring(chunk)
    except ET.ParseError as e:
        raise ValueError(f"Невалидный XML от нейросети: {e}") from e


def _as_float(v, default: float) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        return default


def parse_simplified(text: str) -> tuple[list[dict], list[dict]]:
    root = _extract_network_root(text)

    devices: list[dict] = []
    devices_node = root.find("devices")
    for idx, d in enumerate(list(devices_node) if devices_node is not None else []):
        if d.tag.lower() != "device":
            continue
        name = d.get("name") or f"Device{idx}"
        dtype = (d.get("type") or "router").lower()
        model = d.get("model")
        col = idx % 6
        row = idx // 6
        x = _as_float(d.get("x"), 100.0 + col * 150)
        y = _as_float(d.get("y"), 100.0 + row * 150)

        interfaces: list[dict] = []
        for i in d.findall("interface"):
            interfaces.append(dict(i.attrib))

        vlans: list[dict] = []
        vnode = d.find("vlans")
        if vnode is not None:
            for v in vnode.findall("vlan"):
                vlans.append(dict(v.attrib))

        cfg_lines: list[str] = []
        cnode = d.find("config")
        if cnode is not None:
            for ln in cnode.findall("line"):
                cfg_lines.append(ln.text or "")

        gateway = d.get("gateway")
        for iface in interfaces:
            if iface.get("gateway"):
                gateway = iface["gateway"]
                break

        services_node = d.find("services")
        services = _parse_services(services_node) if services_node is not None else None

        modules: list[dict] = []
        mnode = d.find("modules")
        if mnode is not None:
            for m in mnode.findall("module"):
                modules.append(dict(m.attrib))

        devices.append({
            "name": name, "type": dtype, "model": model,
            "x": x, "y": y,
            "interfaces": interfaces, "vlans": vlans,
            "config_lines": cfg_lines, "gateway": gateway,
            "services": services, "modules": modules,
            "dns": d.get("dns"),
            "ssid": d.get("wifi_ssid") or d.get("ssid"),
        })

    links: list[dict] = []
    links_node = root.find("links")
    for link in list(links_node) if links_node is not None else []:
        if link.tag.lower() != "link":
            continue
        links.append({
            "from": link.get("from"),
            "to": link.get("to"),
            "from_port": link.get("from_port"),
            "to_port": link.get("to_port"),
            "type": (link.get("type") or "copper").lower(),
        })

    return devices, links


def _parse_services(node: ET.Element) -> dict:
    out: dict = {}
    for child in list(node):
        tag = child.tag.lower()
        if tag == "dhcp":
            pools = []
            for pool in child.findall("pool"):
                pools.append(dict(pool.attrib))
            out["dhcp"] = {
                "enabled": child.get("enabled", "true").lower() == "true",
                "pools": pools,
            }
        elif tag == "dns":
            records = []
            for rec in child.findall("record"):
                records.append(dict(rec.attrib))
            out["dns"] = {
                "enabled": child.get("enabled", "true").lower() == "true",
                "records": records,
            }
        elif tag in ("http", "https", "ftp", "tftp", "ntp", "syslog", "email"):
            out[tag] = {
                "enabled": child.get("enabled", "true").lower() == "true",
            }
    return out


# =============================================================================
# 4. МУТАЦИЯ ШАБЛОНА
# =============================================================================


_TEMPLATE_CACHE: dict[str, bytes] = {}


def _load_template(filename: str) -> ET.Element:
    path = TEMPLATES_DIR / filename
    if filename not in _TEMPLATE_CACHE:
        _TEMPLATE_CACHE[filename] = path.read_bytes()
    return ET.fromstring(_TEMPLATE_CACHE[filename])


def _apply_interface(port: ET.Element, mac: str, iface: dict | None) -> None:
    _set_text(port.find("MACADDRESS"), mac)
    _set_text(port.find("BIA"), mac)

    ll = _mac_to_eui64_ll(mac)
    for tag in ("IPV6_LINK_LOCAL", "IPV6_DEFAULT_LINK_LOCAL"):
        el = port.find(tag)
        if el is not None and ll:
            el.text = ll

    if iface is None:
        return

    ip_el = port.find("IP")
    sub_el = port.find("SUBNET")
    if ip_el is None:
        ip_el = ET.SubElement(port, "IP")
    if sub_el is None:
        sub_el = ET.SubElement(port, "SUBNET")
    ip_el.text = iface.get("ip") or ""
    sub_el.text = iface.get("subnet") or ""

    if iface.get("clockrate"):
        cr = port.find("CLOCKRATE")
        if cr is None:
            cr = ET.SubElement(port, "CLOCKRATE")
        cr.text = str(iface["clockrate"])
        crf = port.find("CLOCKRATEFLAG")
        if crf is None:
            crf = ET.SubElement(port, "CLOCKRATEFLAG")
        crf.text = "true"
    if iface.get("bandwidth"):
        bw = port.find("BANDWIDTH")
        if bw is None:
            bw = ET.SubElement(port, "BANDWIDTH")
        bw.text = str(iface["bandwidth"])
    if iface.get("mac"):
        _set_text(port.find("MACADDRESS"), iface["mac"])
        _set_text(port.find("BIA"), iface["mac"])

    # Шлюз и DNS уровня порта: PT хранит их именно в PORT_GATEWAY/PORT_DNS
    # (подтверждено реальными сейвами, напр. saves/6.2/HTML/*.pkt).
    if iface.get("gateway"):
        gw_el = port.find("PORT_GATEWAY")
        if gw_el is None:
            gw_el = ET.SubElement(port, "PORT_GATEWAY")
        gw_el.text = str(iface["gateway"])
    if iface.get("dns"):
        dns_el = port.find("PORT_DNS")
        if dns_el is None:
            dns_el = ET.SubElement(port, "PORT_DNS")
        dns_el.text = str(iface["dns"])


def _replace_config(engine: ET.Element, tag: str, lines: list[str]) -> None:
    cfg = engine.find(tag)
    if cfg is None:
        cfg = ET.SubElement(engine, tag)
    for c in list(cfg):
        cfg.remove(c)
    for line in lines:
        ln = ET.SubElement(cfg, "LINE")
        ln.text = line


def _replace_vlans(engine: ET.Element, user_vlans: list[dict]) -> None:
    if not user_vlans:
        return
    vlans = engine.find("VLANS")
    if vlans is None:
        return
    existing_nums = {v.get("number") for v in vlans.findall("VLAN")}
    for v in user_vlans:
        num = str(v.get("number") or v.get("id") or "")
        if not num or num in existing_nums:
            continue
        ET.SubElement(vlans, "VLAN", number=num, name=str(v.get("name", "")))
        existing_nums.add(num)


def _update_workspace(dev_node: ET.Element, x: float, y: float, name: str) -> None:
    ws = dev_node.find("WORKSPACE")
    if ws is None:
        return
    logical = ws.find("LOGICAL")
    if logical is not None:
        _set_text(logical.find("X"), f"{x}")
        _set_text(logical.find("Y"), f"{y}")
        for t in ("MEM_ADDR", "DEV_ADDR"):
            el = logical.find(t)
            if el is not None:
                el.text = "0"

    phys = ws.find("PHYSICAL")
    if phys is not None and phys.text:
        parts = phys.text.split(",")
        if parts:
            parts[-1] = name
        phys.text = ",".join(parts)


def _apply_server_services(engine: ET.Element, services: dict, port_name: str) -> None:
    """Применяет настройки сервисов к шаблону Server-PT."""
    boolean_services = {
        "http": ("HTTP_SERVER", "ENABLED"),
        "https": ("HTTPS_SERVER", "HTTPSENABLED"),
        "tftp": ("TFTP_SERVER", "ENABLED"),
        "ftp": ("FTP_SERVER", "ENABLED"),
        "ntp": ("NTP_SERVER", "ENABLED"),
        "syslog": ("SYSLOG_SERVER", "ENABLED"),
    }
    for svc, (block, flag) in boolean_services.items():
        cfg = services.get(svc)
        if not cfg:
            continue
        block_el = engine.find(block)
        if block_el is None:
            continue
        flag_el = block_el.find(flag)
        if flag_el is None:
            flag_el = ET.SubElement(block_el, flag)
        flag_el.text = "1" if cfg.get("enabled") else "0"

    if services.get("email"):
        es = engine.find("EMAIL_SERVER")
        if es is not None:
            for tag in ("SMTP_ENABLED", "POP3_ENABLED"):
                el = es.find(tag)
                if el is None:
                    el = ET.SubElement(es, tag)
                el.text = "1" if services["email"].get("enabled") else "0"

    if services.get("dhcp"):
        dhcp_block = engine.find("DHCP_SERVERS")
        if dhcp_block is not None:
            ports_node = dhcp_block.find("ASSOCIATED_PORTS")
            if ports_node is not None:
                for c in list(ports_node):
                    ports_node.remove(c)
                ap = ET.SubElement(ports_node, "ASSOCIATED_PORT")
                ET.SubElement(ap, "NAME").text = port_name
                dhcp_srv = ET.SubElement(ap, "DHCP_SERVER")
                ET.SubElement(dhcp_srv, "ENABLED").text = "1" if services["dhcp"].get("enabled") else "0"
                pools_node = ET.SubElement(dhcp_srv, "POOLS")
                for pool in services["dhcp"].get("pools", []):
                    p = ET.SubElement(pools_node, "POOL")
                    ET.SubElement(p, "NAME").text = pool.get("name", "serverPool")
                    ET.SubElement(p, "NETWORK").text = pool.get("network", "0.0.0.0")
                    ET.SubElement(p, "MASK").text = pool.get("mask", "0.0.0.0")
                    ET.SubElement(p, "DEFAULT_ROUTER").text = pool.get("default_router", "0.0.0.0")
                    ET.SubElement(p, "TFTP_ADDRESS").text = pool.get("tftp", "0.0.0.0")
                    ET.SubElement(p, "START_IP").text = pool.get("start", "0.0.0.0")
                    ET.SubElement(p, "END_IP").text = pool.get("end", "0.0.2.0")
                    ET.SubElement(p, "DNS_SERVER").text = pool.get("dns", "0.0.0.0")
                    ET.SubElement(p, "MAX_USERS").text = str(pool.get("max_users", 512))
                    ET.SubElement(p, "DOMAIN_NAME").text = pool.get("domain", "")
                    ET.SubElement(p, "DHCP_POOL_LEASES")
                ET.SubElement(dhcp_srv, "DHCP_RESERVATIONS")
                # NOTE: <AUTOCONFIG> в реальных файлах PT 6.2 отсутствует — не добавляем

    if services.get("dns"):
        dns_block = engine.find("DNS_SERVER")
        if dns_block is not None:
            en = dns_block.find("ENABLED")
            if en is None:
                en = ET.SubElement(dns_block, "ENABLED")
            en.text = "1" if services["dns"].get("enabled") else "0"
            db = dns_block.find("NAMESERVER-DATABASE")
            if db is None:
                db = ET.SubElement(dns_block, "NAMESERVER-DATABASE")
            for c in list(db):
                db.remove(c)
            # PT 6.2 формат: <RESOURCE-RECORD> с TYPE=A-REC/CNAME/MX/NS,
            # NAME, TTL и IPADDRESS (для A-REC) либо HOSTNAME (для CNAME/NS).
            # Принимаем "A" как алиас "A-REC".
            for rec in services["dns"].get("records", []):
                rtype = (rec.get("type") or "A").upper()
                if rtype == "A":
                    rtype = "A-REC"
                r = ET.SubElement(db, "RESOURCE-RECORD")
                ET.SubElement(r, "TYPE").text = rtype
                ET.SubElement(r, "NAME").text = rec.get("name", "")
                ET.SubElement(r, "TTL").text = str(rec.get("ttl", 86400))
                if rtype == "A-REC":
                    ET.SubElement(r, "IPADDRESS").text = (
                        rec.get("ip") or rec.get("address") or rec.get("ipaddress") or ""
                    )
                else:
                    # CNAME/NS — указатель на host
                    ET.SubElement(r, "HOSTNAME").text = (
                        rec.get("hostname") or rec.get("ip") or rec.get("address") or ""
                    )


def _running_config_for_router(dev: dict, port_names: list[str]) -> list[str]:
    lines = [
        "!", "version 12.4",
        "no service timestamps log datetime msec",
        "no service timestamps debug datetime msec",
        "no service password-encryption", "!",
        f"hostname {dev['name']}", "!",
        "ip cef", "no ipv6 cef", "!",
        "spanning-tree mode pvst", "!",
    ]
    iface_map = {i["name"]: i for i in dev["interfaces"]}
    for p in port_names:
        iface = iface_map.get(p)
        lines.append(f"interface {p}")
        if iface and iface.get("ip") and iface.get("subnet"):
            lines.append(f" ip address {iface['ip']} {iface['subnet']}")
            if p.startswith("Serial") and iface.get("clockrate"):
                lines.append(f" clock rate {iface['clockrate']}")
            lines.append(" duplex auto")
            lines.append(" speed auto")
            lines.append(" no shutdown")
        else:
            lines.append(" no ip address")
            lines.append(" duplex auto")
            lines.append(" speed auto")
            lines.append(" shutdown")
        lines.append("!")
    lines.extend([
        "interface Vlan1", " no ip address", " shutdown", "!",
        "ip classless", "!", "ip flow-export version 9", "!",
        "line con 0", "!", "line aux 0", "!",
        "line vty 0 4", " login", "!", "end",
    ])
    return lines


def _running_config_for_switch(dev: dict, port_names: list[str]) -> list[str]:
    lines = [
        "!", "version 12.1",
        "no service timestamps log datetime msec",
        "no service timestamps debug datetime msec",
        "no service password-encryption", "!",
        f"hostname {dev['name']}", "!", "spanning-tree mode pvst", "!",
    ]
    iface_map = {i["name"]: i for i in dev["interfaces"]}
    for p in port_names:
        iface = iface_map.get(p)
        lines.append(f"interface {p}")
        if iface and iface.get("vlan"):
            lines.append(" switchport mode access")
            lines.append(f" switchport access vlan {iface['vlan']}")
        elif iface and iface.get("trunk"):
            lines.append(" switchport mode trunk")
        lines.append("!")
    lines.extend([
        "interface Vlan1", " no ip address", " shutdown", "!",
        "line con 0", "!",
        "line vty 0 4", " login",
        "line vty 5 15", " login", "!", "end",
    ])
    return lines


# =============================================================================
# 5. СБОРКА DEVICE
# =============================================================================


# Спецификация порта при смене модуля (данные из реальных сейвов PT 6.2):
#   PT-LAPTOP-NM-1W      → PORT TYPE=eHostWirelessG, BANDWIDTH=54000,
#                          FULLDUPLEX=false, CLOCKRATE=0   (saves/Wireless/*.pkt)
#   PT-*-NM-3G/4G         → PORT TYPE="" (пусто), BANDWIDTH=54000,
#                          FULLDUPLEX=true, CLOCKRATE=2000000 (Cellular/*.pkt)
_MODULE_PORT_SPEC: dict[str, tuple[str, str, str, str]] = {
    # суффикс модели: (PORT TYPE, bandwidth, fullduplex, clockrate)
    "1W":     ("eHostWirelessG", "54000", "false", "0"),
    "1W-A":   ("eHostWirelessG", "54000", "false", "0"),
    "3G/4G":  ("",               "54000", "true",  "2000000"),
    "3G":     ("",               "54000", "true",  "2000000"),
}

# Полное имя модуля по МОДЕЛИ устройства: (wifi, cellular).
# Важно: Laptop-PT в реестре имеет kind="host", поэтому семейство
# определяется по модели, а не по kind (иначе ноут получит PT-HOST-NM-*).
_MODULE_FAMILY_BY_MODEL: dict[str, tuple[str | None, str | None]] = {
    "PC-PT":               ("PT-HOST-NM-1W",            "PT-HOST-NM-3G/4G"),
    "Server-PT":           ("PT-HOST-NM-1W",            "PT-HOST-NM-3G/4G"),
    "WiredEndDevice-PT":   ("PT-WIREDENDDEVICE-NM-1W",  None),
    "Laptop-PT":           ("PT-LAPTOP-NM-1W",          "PT-LAPTOP-NM-3G/4G"),
    "TabletPC-PT":         ("PT-TABLETPC-NM-1W",        "PT-TABLETPC-NM-3G"),
    "SMARTPHONE-PT":       ("PT-PDA-NM-1W",             "PT-PDA-NM-3G/4G"),
    "WirelessEndDevice-PT": ("PT-WIRELESSENDDEVICE-NM-1W", None),
}
# запасной вариант по kind (если модели нет в таблице выше)
_MODULE_FAMILY = {
    "host":    ("PT-HOST-NM-1W",   "PT-HOST-NM-3G/4G"),
    "server":  ("PT-HOST-NM-1W",   "PT-HOST-NM-3G/4G"),
    "laptop":  ("PT-LAPTOP-NM-1W", "PT-LAPTOP-NM-3G/4G"),
    "pda":     ("PT-PDA-NM-1W",   "PT-PDA-NM-3G/4G"),
}

# -----------------------------------------------------------------------------
# WIC-карты: вставка в пустой слот eInterfaceCard маршрутизатора (1841 и др.).
# Структуры и имена портов — из реальных сейвов PT 6.2:
#   WIC-1ENET  (saves/Router/Ipv6Ip Tunneling/IsatapPcClient.pkt):
#              1 × eCopperEthernet, BANDWIDTH=10000, CLOCKRATEFLAG=false,
#              порт называется Ethernet0/{слот}/0 (RUNNINGCONFIG: interface Ethernet0/0/0);
#   WIC-2T     (saves/Router/ASA/asa_acl_nat.pkt):
#              2 × eSmartSerial, BANDWIDTH=1544, CLOCKRATEFLAG=true,
#              порты Serial0/{слот}/0 и Serial0/{слот}/1;
#   HWIC-2T    (saves/6.2/Enhanced Features/ospf/*.pkt): аналогично WIC-2T.
# -----------------------------------------------------------------------------
_WIC_CARDS: dict[str, dict] = {
    "WIC-1ENET": {"port_type": "eCopperEthernet", "bandwidth": "10000",
                   "fullduplex": "true", "clock": "2000000", "cflag": "false",
                   "prefix": "Ethernet", "n_ports": 1},
    "WIC-2T":    {"port_type": "eSmartSerial", "bandwidth": "1544",
                   "fullduplex": "true", "clock": "2000000", "cflag": "true",
                   "prefix": "Serial", "n_ports": 2},
    "HWIC-2T":   {"port_type": "eSmartSerial", "bandwidth": "1544",
                   "fullduplex": "true", "clock": "2000000", "cflag": "true",
                   "prefix": "Serial", "n_ports": 2},
}
_WIC_ALIASES = {
    "wic1enet": "WIC-1ENET", "1enet": "WIC-1ENET", "enet": "WIC-1ENET",
    "wic2t": "WIC-2T", "2t": "WIC-2T", "wic2serial": "WIC-2T",
    "hwic2t": "HWIC-2T", "hwic2serial": "HWIC-2T",
}

# Имя порта первого слота после смены модуля (для <interface name="...">).
_MODULE_PORT_NAME = {"1W": "Wireless0", "1W-A": "Wireless0", "3G": "Cellular0", "3G/4G": "Cellular0"}

_MODULE_ALIASES = {
    "wifi": "wireless", "wi-fi": "wireless", "802.11": "wireless",
    "cellular": "cellular", "lte": "cellular", "wimax": "cellular",
    "3g": "cellular", "3g/4g": "cellular", "4g": "cellular", "модем": "cellular",
}


def _resolve_module_model(requested: str, model_name: str, kind: str) -> str | None:
    """Имя модуля из упрощённого XML → полное PT-имя (или None).

    Семейство определяется по МОДЕЛИ устройства (Laptop-PT → PT-LAPTOP-NM-*),
    с fallback на kind, — т.к. у Laptop-PT в реестре kind="host".
    """
    r = (requested or "").strip()
    if not r:
        return None
    rl = r.lower()
    alias = _MODULE_ALIASES.get(rl)
    fam = _MODULE_FAMILY_BY_MODEL.get(model_name) or _MODULE_FAMILY.get(kind)
    if alias and fam:
        want_wifi = (alias == "wireless")
        full = fam[0] if want_wifi else fam[1]
        if full is None:
            return None
        return full
    if r.upper().startswith("PT-"):        # уже полное имя вида PT-LAPTOP-NM-1W
        return r
    ru = r.strip().upper()
    if ru in _WIC_CARDS:                    # WIC-1ENET / WIC-2T / HWIC-2T
        return ru
    return None


def _insert_wic(engine: ET.Element, card_name: str, slot_idx: int | None,
                dev_name: str, log: Log = _noop) -> list[str]:
    """Вставляет WIC-карту в пустой слот eInterfaceCard маршрутизатора.

    Порт создаётся копией существующего порта устройства (структура 1-в-1 с
    шаблоном) с параметрами реальной карты из сейвов PT 6.2. Возвращает список
    имён новых портов (порядок = порядок обхода PORT при загрузке).
    """
    card = _WIC_CARDS[card_name]
    module = engine.find("MODULE")
    if module is None:
        log(f"    [warn] {dev_name}: в шаблоне нет MODULE — WIC не вставить")
        return []
    slots = [s for s in module.iter("SLOT")
             if (s.findtext("TYPE") or "") == "eInterfaceCard"]
    empty = [s for s in slots if s.find("MODULE") is None]
    if not empty:
        log(f"    [warn] {dev_name}: нет пустого слота eInterfaceCard — "
            f"WIC {card_name} не вставить")
        return []
    target = None
    if slot_idx is not None and 0 <= slot_idx < len(slots) and slots[slot_idx].find("MODULE") is None:
        target = slots[slot_idx]
    if target is None:
        target = empty[0]
    slot_pos = slots.index(target)

    tmpl_port = _find_all_ports(engine)[0]      # готовый порт устройства
    mod = ET.SubElement(target, "MODULE")
    ET.SubElement(mod, "TYPE").text = "eInterfaceCard"
    ET.SubElement(mod, "MODEL").text = card_name
    names: list[str] = []
    for k in range(card["n_ports"]):
        port = copy.deepcopy(tmpl_port)
        _set_text(port.find("TYPE"), card["port_type"])
        _set_text(port.find("BANDWIDTH"), card["bandwidth"])
        _set_text(port.find("FULLDUPLEX"), card["fullduplex"])
        _set_text(port.find("CLOCKRATE"), card["clock"])
        crf = port.find("CLOCKRATEFLAG")
        if crf is not None:
            crf.text = card["cflag"]
        for tag in ("IP", "SUBNET", "PORT_GATEWAY", "PORT_DNS"):
            el = port.find(tag)
            if el is not None:
                el.text = ""
        mod.append(port)
        names.append(f"{card['prefix']}0/{slot_pos}/{k}")
    log(f"    [module] {dev_name}: WIC {card_name} в слот {slot_pos}, "
        f"порты: {', '.join(names)}")
    return names


def _apply_modules(engine: ET.Element, dev: dict, info: dict,
                    model_name: str = "", log: Log = _noop) -> tuple[str, list[str]] | None:
    """Применяет <modules> из simplified XML.

    Два режима:
      'swap' — смена модуля в первом съёмном слоте (wifi → PT-*-NM-1W,
               cellular → PT-*-NM-3G/4G): имя ЗАМЕНЯЕТ port_names[0];
      'wic'  — вставка WIC-карты (WIC-1ENET, WIC-2T, HWIC-2T) в пустой слот
               eInterfaceCard: новые имена ДОБАВЛЯЮТСЯ в начало port_names
               (в реальных 1841 порты слотов идут перед фиксированными).
    Возвращает (mode, [имена портов]) или None.
    """
    requested = dev.get("modules") or []
    if not requested:
        return None
    mod_req = requested[0].get("model") or requested[0].get("name") or ""
    new_model = _resolve_module_model(mod_req, model_name, info["kind"])
    if new_model is None:
        log(f"    [warn] {dev['name']}: модуль '{mod_req}' не распознан "
            f"(доступны: wifi/wireless, cellular/lte/3g/4g, WIC-1ENET/WIC-2T/HWIC-2T "
            f"или полное имя PT-*-NM-*)")
        return None

    if new_model in _WIC_CARDS:
        slot_req = requested[0].get("slot")
        slot_idx: int | None = None
        if slot_req is not None and str(slot_req).strip() != "":
            try:
                slot_idx = int(slot_req)
            except (TypeError, ValueError):
                log(f"    [warn] {dev['name']}: slot='{slot_req}' не число — "
                    f"берём первый пустой слот")
        names = _insert_wic(engine, new_model, slot_idx, dev["name"], log=log)
        if not names:
            return None
        return ("wic", names)

    module = engine.find("MODULE/SLOT/MODULE")
    if module is None:
        log(f"    [warn] {dev['name']}: в шаблоне нет съёмного слота — модуль не вставить")
        return None

    _set_text(module.find("MODEL"), new_model)
    port = module.find("PORT")
    suffix = None
    for key in ("3G/4G", "3G", "1W-A", "1W"):
        if new_model.upper().endswith(key.upper()):
            suffix = key
            break
    spec = _MODULE_PORT_SPEC.get(suffix or "")
    if port is not None and spec:
        ptype, bw, fdup, clock = spec
        _set_text(port.find("TYPE"), ptype)
        _set_text(port.find("BANDWIDTH"), bw)
        _set_text(port.find("FULLDUPLEX"), fdup)
        _set_text(port.find("CLOCKRATE"), clock)
        crf = port.find("CLOCKRATEFLAG")
        if crf is not None:
            crf.text = "false"
        _set_text(port.find("CHANNEL"), "0")
    port_name = _MODULE_PORT_NAME.get(suffix or "")
    log(f"    [module] {dev['name']}: {mod_req} → {new_model}"
        + (f" (порт {port_name})" if port_name else ""))
    return ("swap", [port_name or ""])


def _set_wireless_ssid(engine: ET.Element, ssid: str) -> None:
    """SSID беспроводного клиента: WIRELESS_COMMON + все WIRELESS_PROFILE."""
    common = engine.find("WIRELESS_CLIENT/WIRELESS_COMMON")
    if common is not None:
        _set_text(common.find("SSID"), ssid)
    for holder in ("WIRELESS_CLIENT/PROFILES", "WIRELESS_CLIENT/CURRENT_PROFILE"):
        for prof in engine.findall(holder + "/WIRELESS_PROFILE"):
            _set_text(prof.find("SSID"), ssid)


def build_device(dev: dict, device_idx: int, log: Log = _noop,
                  port_types: dict[str, str] | None = None) -> ET.Element:
    model_name, info = resolve_model(dev["type"], dev.get("model"))
    template = _load_template(info["file"])
    node = copy.deepcopy(template)

    engine = node.find("ENGINE")
    if engine is None:
        raise RuntimeError(f"шаблон {info['file']} без <ENGINE>?")

    type_el = engine.find("TYPE")
    if type_el is not None:
        type_el.set("model", model_name)
        type_el.set("customModel", "")

    name_el = engine.find("NAME")
    if name_el is not None:
        name_el.text = dev["name"]
    sys_name_el = engine.find("SYS_NAME")
    if sys_name_el is not None:
        sys_name_el.text = dev["name"]
    serial_el = engine.find("SERIALNUMBER")
    if serial_el is not None:
        serial_el.text = _gen_serial(info["kind"], device_idx + 1)

    port_names = list(info["ports"])

    # --- модули: смена первого съёмного (WiFi/3G) или вставка WIC-карты ---
    if dev.get("modules"):
        applied = _apply_modules(engine, dev, info, model_name=model_name, log=log)
        if applied:
            mode, extra = applied
            if mode == "swap" and extra and extra[0]:
                port_names[0] = extra[0]
            elif mode == "wic" and extra:
                # порты WIC-слотов идут в XML ПЕРЕД фиксированными — как у 1841
                port_names = extra + port_names

    ports = _find_all_ports(engine)
    # карта «имя порта → TYPE» для валидации линков (см. build_full_xml)
    if port_types is not None:
        for nm, p in zip(port_names, ports):
            if nm:
                port_types[nm] = p.findtext("TYPE") or ""
    iface_map = {i["name"]: i for i in dev["interfaces"]}

    for pi, port in enumerate(ports):
        mac = _gen_mac(info["oui"], device_idx + 1, pi + 1)
        pname = port_names[pi] if pi < len(port_names) else None
        iface = dict(iface_map.get(pname)) if (pname and pname in iface_map) else None
        if iface is not None:
            # шлюз и DNS устройства наследуются интерфейсом без собственных
            # gateway/dns — PT хранит их именно в PORT_GATEWAY/PORT_DNS
            if not iface.get("gateway") and dev.get("gateway"):
                iface["gateway"] = dev["gateway"]
            if not iface.get("dns") and dev.get("dns"):
                iface["dns"] = dev["dns"]
        elif pi == 0 and (dev.get("gateway") or dev.get("dns")):
            # шлюз/DNS задан на устройстве без <interface> — пишем в первый порт
            iface = {"gateway": dev.get("gateway") or "", "dns": dev.get("dns") or ""}
        _apply_interface(port, mac, iface)

    if dev.get("gateway"):
        gw = engine.find("GATEWAY")
        if gw is None:
            gw = ET.SubElement(engine, "GATEWAY")
        gw.text = dev["gateway"]

    # DNS-клиент устройства: PT хранит адрес сервера в DNS_CLIENT/SERVER_IP
    if dev.get("dns"):
        dns_client = engine.find("DNS_CLIENT")
        if dns_client is None:
            dns_client = ET.SubElement(engine, "DNS_CLIENT")
            ET.SubElement(dns_client, "SERVER_IP")
            ET.SubElement(dns_client, "SERVER_IPV6")
        _set_text(dns_client.find("SERVER_IP"), str(dev["dns"]))

    # SSID для беспроводных клиентов (WiFi-ассоциация без LINK-элемента)
    if dev.get("ssid"):
        _set_wireless_ssid(engine, str(dev["ssid"]))

    if engine.find("RUNNINGCONFIG") is not None:
        if dev["config_lines"]:
            lines = dev["config_lines"]
        elif info["kind"] == "router":
            lines = _running_config_for_router(dev, port_names)
        elif info["kind"] == "switch":
            lines = _running_config_for_switch(dev, port_names)
        else:
            lines = None
        if lines is not None:
            _replace_config(engine, "RUNNINGCONFIG", lines)
            if engine.find("STARTUPCONFIG") is not None:
                _replace_config(engine, "STARTUPCONFIG", lines)

    if info["kind"] == "switch" and dev["vlans"]:
        _replace_vlans(engine, dev["vlans"])

    if info["kind"] == "server" and dev.get("services"):
        port_for_dhcp = port_names[0] if port_names else "FastEthernet0"
        _apply_server_services(engine, dev["services"], port_for_dhcp)

    if dev.get("modules"):
        # модули уже применены выше через _apply_modules
        pass

    _update_workspace(node, dev["x"], dev["y"], dev["name"])
    return node


# =============================================================================
# 6. LINK
# =============================================================================

_LINK_TYPE = {
    # simplified-тип → (внешний TYPE, внутренний TYPE; None = внутреннего нет,
    # как в реальных eCoaxial-линках) — формат сверен с расшифрованными сейвами
    "copper":    ("eCopper", "eStraightThrough"),
    "crossover": ("eCopper", "eCrossOver"),
    "serial":    ("eSerial", "eStraightThrough"),
    "fiber":     ("eFiber",  "eStraightThrough"),
    "coaxial":   ("eCoaxial", None),
    "phone":     ("ePhone",  "eStraightThrough"),
}


def build_link(link: dict, name_to_index: dict[str, int],
               dce_side: tuple[str, str] | None = None) -> ET.Element:
    """Собирает <LINK> в формате реальных файлов PT 6.2:
    LENGTH, FROM/TO + PORT, кэши *_MEM_ADDR, для serial — DCEDEV/DCEPORT,
    для коаксиала GEO_VIEW_COLOR без внутреннего TYPE."""
    outer, inner = _LINK_TYPE.get(link["type"], _LINK_TYPE["copper"])
    if link["from"] not in name_to_index:
        raise ValueError(f"LINK: неизвестное устройство from='{link['from']}'")
    if link["to"] not in name_to_index:
        raise ValueError(f"LINK: неизвестное устройство to='{link['to']}'")
    i_from = name_to_index[link["from"]]
    i_to = name_to_index[link["to"]]
    is_coax = (outer == "eCoaxial")

    n = ET.Element("LINK")
    ET.SubElement(n, "TYPE").text = outer
    cable = ET.SubElement(n, "CABLE")
    ET.SubElement(cable, "LENGTH").text = "1" if not is_coax else "1.0"
    ET.SubElement(cable, "FROM").text = str(i_from)
    ET.SubElement(cable, "PORT").text = link["from_port"] or ""
    ET.SubElement(cable, "TO").text = str(i_to)
    ET.SubElement(cable, "PORT").text = link["to_port"] or ""
    # Кэши адресов времени выполнения — PT пересчитывает их при загрузке,
    # но реальные файлы всегда их содержат (все 21 проверенных линка).
    ET.SubElement(cable, "FROM_DEVICE_MEM_ADDR").text = str(344100000 + i_from * 8192)
    ET.SubElement(cable, "TO_DEVICE_MEM_ADDR").text = str(344200000 + i_to * 8192)
    ET.SubElement(cable, "FROM_PORT_MEM_ADDR").text = str(344700000 + i_from * 512)
    ET.SubElement(cable, "TO_PORT_MEM_ADDR").text = str(344710000 + i_to * 512)
    if outer == "eSerial" and dce_side:
        dce_dev, dce_port = dce_side
        ET.SubElement(cable, "DCEDEV").text = str(name_to_index.get(dce_dev, i_from))
        ET.SubElement(cable, "DCEPORT").text = dce_port or ""
    if is_coax:
        ET.SubElement(cable, "GEO_VIEW_COLOR").text = "#000000"
    if inner:
        ET.SubElement(cable, "TYPE").text = inner
    return n


# =============================================================================
# 7. ИТОГОВЫЙ XML
# =============================================================================


def _indent(elem: ET.Element, level: int = 0) -> None:
    i = "\n" + level * "  "
    if len(elem):
        if not elem.text or not elem.text.strip():
            elem.text = i + "  "
        for child in elem:
            _indent(child, level + 1)
            if not child.tail or not child.tail.strip():
                child.tail = i + "  "
        if not elem[-1].tail or not elem[-1].tail.strip():
            elem[-1].tail = i
    else:
        if level and (not elem.tail or not elem.tail.strip()):
            elem.tail = i


def build_full_xml(white_xml_text: str, simplified_xml_text: str, log: Log = _noop) -> str:
    devices, links = parse_simplified(simplified_xml_text)
    log(f"[*] Разобрано устройств: {len(devices)}, связей: {len(links)}")

    root = ET.fromstring(white_xml_text)
    network = root.find("NETWORK")
    if network is None:
        raise ValueError("white.xml не содержит <NETWORK>.")

    devices_node = network.find("DEVICES")
    if devices_node is None:
        devices_node = ET.SubElement(network, "DEVICES")
    else:
        for c in list(devices_node):
            devices_node.remove(c)

    links_node = network.find("LINKS")
    if links_node is None:
        links_node = ET.SubElement(network, "LINKS")
    else:
        for c in list(links_node):
            links_node.remove(c)

    name_to_index: dict[str, int] = {}
    for idx, dev in enumerate(devices):
        if dev["name"] in name_to_index:
            raise ValueError(f"Дублирующееся имя устройства: {dev['name']}")
        name_to_index[dev["name"]] = idx

    port_types_by_name: dict[str, dict[str, str]] = {}

    for idx, dev in enumerate(devices):
        ptypes: dict[str, str] = {}
        node = build_device(dev, idx, log=log, port_types=ptypes)
        port_types_by_name[dev["name"]] = ptypes
        devices_node.append(node)
        log(f"    + {dev['name']} ({dev['type']}, "
            f"{dev.get('model') or _TYPE_DEFAULT.get(dev['type'].lower(), 'PC-PT')})")

    devs_by_name = {d["name"]: d for d in devices}

    # ------------------------------------------------------------------
    # Валидация линков: порт должен существовать, кабель — подходить к порту.
    # Правила выведены из реальных сейвов: в PT НЕТ ни одного медного кабеля
    # на оптическом порту, serial — только в serial, коаксиал — в коаксиал.
    # ------------------------------------------------------------------
    _CABLE_PORT_OK: dict[str, set[str]] = {
        "eCopper":  {"eCopperFastEthernet", "eCopperGigabitEthernet", "eCopperEthernet"},
        "eFiber":   {"eFiberFastEthernet", "eFiberGigabitEthernet"},
        "eSerial":  {"eSerial", "eSmartSerial"},
        "eCoaxial": {"eCopperCoaxial"},
        "ePhone":   {"eModem"},
    }
    _CABLE_HINT = {
        "eCopper": "Для оптических портов (eFiberFastEthernet — например, "
                   "Router-PT FastEthernet4/0, 5/0) используйте type=\"fiber\".",
        "eFiber":  "Оптоволокно подключается только к оптическим портам (eFiber*).",
        "eSerial": "Serial-кабель — только в serial-порты (eSerial/eSmartSerial).",
        "eCoaxial": "Коаксиал — только в коаксиальные порты (eCopperCoaxial).",
        "ePhone":  "Телефонный кабель — только в modem-порт (eModem).",
    }
    _WIRELESS_PORT_PREFIXES = ("Wireless", "Air", "Cellular", "Bluetooth")
    used_ports: dict[tuple[str, str], str] = {}

    for link in links:
        ltype = (link.get("type") or "copper").lower()
        fn = link.get("from_port") or ""
        tn = link.get("to_port") or ""
        from_map = port_types_by_name.get(link["from"], {})
        to_map = port_types_by_name.get(link["to"], {})

        # беспроводные линки в PT XML не существуют: WiFi/Cellular/Air-
        # ассоциация делается через WIRELESS_CLIENT/SSID без <LINK>.
        if fn.startswith(_WIRELESS_PORT_PREFIXES) or tn.startswith(_WIRELESS_PORT_PREFIXES):
            log(f"    [warn] {link['from']}:{fn} — беспроводный порт: "
                f"в PT XML линков к нему не существует (ассоциация через SSID); "
                f"линк всё равно создан, PT может его игнорировать/показать ошибку")
        else:
            # порт должен существовать на устройстве
            if fn not in from_map:
                raise ValueError(
                    f"LINK {link['from']}:{fn} → {link['to']}:{tn}: на устройстве "
                    f"'{link['from']}' нет порта '{fn}'. "
                    f"Разрешённые: {', '.join(from_map)}")
            if tn not in to_map:
                raise ValueError(
                    f"LINK {link['from']}:{fn} → {link['to']}:{tn}: на устройстве "
                    f"'{link['to']}' нет порта '{tn}'. "
                    f"Разрешённые: {', '.join(to_map)}")

            # кабель должен быть совместим с типом обоих портов
            outer, _inner = _LINK_TYPE.get(ltype, _LINK_TYPE["copper"])
            ok_types = _CABLE_PORT_OK.get(outer, set())
            ftype, ttype = from_map[fn], to_map[tn]
            if ok_types and (ftype not in ok_types or ttype not in ok_types):
                # однозначный авто-фикс: оба порта оптические → кабель fiber
                if outer == "eCopper" and ftype.startswith("eFiber") and ttype.startswith("eFiber"):
                    log(f"    [warn] {link['from']}:{fn} ↔ {link['to']}:{tn}: оба порта "
                        f"оптические ({ftype}) — кабель заменён copper → fiber")
                    link["type"] = ltype = "fiber"
                else:
                    raise ValueError(
                        f"LINK {link['from']}:{fn} ({ftype}) ↔ {link['to']}:{tn} ({ttype}): "
                        f"кабель '{outer}' несовместим с портом. {_CABLE_HINT.get(outer, '')}")

            # в один порт нельзя вставить два кабеля
            for owner, pname in ((link["from"], fn), (link["to"], tn)):
                key = (owner, pname)
                if key in used_ports:
                    raise ValueError(
                        f"Порт {owner}:{pname} уже занят линком «{used_ports[key]}» — "
                        f"в PT в порт нельзя вставить два кабеля")
                used_ports[key] = f"{link['from']}:{fn} ↔ {link['to']}:{tn}"

        # DCE-сторона serial-линка = та, у чьего интерфейса задан clockrate
        dce_side = None
        if ltype == "serial":
            for dev_name, port_name in ((link["from"], link.get("from_port")),
                                        (link["to"], link.get("to_port"))):
                for iface in devs_by_name.get(dev_name, {}).get("interfaces", []):
                    if iface.get("name") == port_name and iface.get("clockrate"):
                        dce_side = (dev_name, port_name)
                        break
                if dce_side:
                    break
            if dce_side is None:
                dce_side = (link["from"], link.get("from_port") or "")

        n = build_link(link, name_to_index, dce_side=dce_side)
        links_node.append(n)
        log(f"    + {link['from']}:{link['from_port']} "
            f"<-{link['type']}-> {link['to']}:{link['to_port']}"
            + (f"  [DCE: {dce_side[0]}:{dce_side[1]}]" if dce_side else ""))

    _indent(root)
    return ET.tostring(root, encoding="utf-8", xml_declaration=True).decode("utf-8")


def build_full_xml_file(white_xml_path, simplified_xml_path, output_xml_path, log=_noop) -> Path:
    white = Path(white_xml_path).read_text(encoding="utf-8")
    simp = Path(simplified_xml_path).read_text(encoding="utf-8", errors="replace")
    full = build_full_xml(white, simp, log=log)
    out = Path(output_xml_path)
    out.write_text(full, encoding="utf-8")
    return out


# =============================================================================
# 8. ШИФРОВАНИЕ XML → .pkt
# =============================================================================


def _compress_qt(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + zlib.compress(data)


def _obf_stage2(data: bytes) -> bytes:
    L = len(data)
    return bytes(b ^ (L - i & 0xFF) for i, b in enumerate(data))


def _obf_stage1(data: bytes) -> bytes:
    L = len(data)
    out = bytearray(L)
    for i in range(L):
        key_byte = (L - i * L) & 0xFF
        out[L - 1 - i] = data[i] ^ key_byte
    return bytes(out)


def _encrypt_pkt(data: bytes) -> bytes:
    here = Path(__file__).resolve().parent
    if str(here) not in sys.path:
        sys.path.insert(0, str(here))
    from Decipher.eax import EAX
    from Decipher.twofish import Twofish

    key = bytes([137]) * 16
    iv = bytes([16]) * 16
    tf = Twofish(key)
    eax = EAX(tf.encrypt)
    ct, tag = eax.encrypt(nonce=iv, plaintext=data)
    return ct + tag


def xml_to_pkt(xml_path, pkt_path, log: Log = _noop) -> Path:
    xml_bytes = Path(xml_path).read_bytes()
    log("[*] Сжатие zlib…")
    s2 = _compress_qt(xml_bytes)
    log("[*] Обфускация (stage 2)…")
    s2d = _obf_stage2(s2)
    log("[*] Шифрование Twofish/EAX…")
    s1 = _encrypt_pkt(s2d)
    log("[*] Обфускация (stage 1)…")
    final = _obf_stage1(s1)
    out = Path(pkt_path)
    out.write_bytes(final)
    log(f"[+] .pkt записан: {out}")
    return out


# =============================================================================
# 9. CLI
# =============================================================================

if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="AIcpt: simplified XML → полный PT XML → .pkt")
    ap.add_argument("--white", default=str(HERE / "white.xml"))
    ap.add_argument("simplified_xml")
    ap.add_argument("--out-xml", default="realTopolog.xml")
    ap.add_argument("--out-pkt", default="realTopolog.pkt")
    args = ap.parse_args()

    def _log(m: str) -> None:
        print(m)

    build_full_xml_file(args.white, args.simplified_xml, args.out_xml, log=_log)
    xml_to_pkt(args.out_xml, args.out_pkt, log=_log)
