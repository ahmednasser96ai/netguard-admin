"""
Router adapter layer for NetGuard (حارس الشبكة).

Provides a clean interface for monitoring and managing devices connected to
the user's OWN home router using legitimate router APIs or read-only local
LAN discovery.

Supported adapters:
- demo: Built-in realistic simulation for testing without router credentials.
- lan_scan: Read-only discovery using OS ARP/neighbor cache + gateway ping.
- openwrt: OpenWrt ubus JSON-RPC API adapter.
- mikrotik: MikroTik RouterOS v7 REST API adapter.
- we_huawei / zte / tplink: Documented integration templates for ISP routers.
"""

from __future__ import annotations

import ipaddress
import json
import os
import platform
import random
import re
import ssl
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$")


def normalize_mac(mac: str) -> str:
    return mac.replace("-", ":").upper().strip()


def validate_ip(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def validate_mac(mac: str) -> bool:
    return bool(MAC_RE.match(mac.strip()))


@dataclass
class DiscoveredDevice:
    mac: str
    ip: str
    hostname: str = ""
    conn: str = "Wi-Fi"
    signal: int = -55
    down_mbps: float = 0.0
    up_mbps: float = 0.0
    online: bool = True
    raw: Dict = field(default_factory=dict)


@dataclass
class AdapterResult:
    ok: bool
    message: str
    simulated: bool = False
    details: Dict = field(default_factory=dict)


class BaseRouterAdapter:
    name: str = "base"
    label: str = "Base Adapter"
    supports_block: bool = False
    supports_limit: bool = False
    supports_reboot: bool = False

    def __init__(self, config: Dict):
        self.config = config or {}

    def discover_devices(self, known_devices: List[Dict]) -> List[DiscoveredDevice]:
        raise NotImplementedError

    def measure_gateway_ping(self, gateway_ip: str) -> Tuple[Optional[int], str]:
        if not validate_ip(gateway_ip):
            return None, "عنوان البوابة غير صالح"
        is_win = platform.system().lower() == "windows"
        cmd = ["ping", "-n", "1", "-w", "1500", gateway_ip] if is_win else ["ping", "-c", "1", "-W", "2", gateway_ip]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=3, check=False)
            if proc.returncode == 0:
                m = re.search(r"time[=<]\s*([\d.]+)\s*ms", proc.stdout, re.IGNORECASE)
                if m:
                    return int(round(float(m.group(1)))), "ok"
                return 1, "ok"
            return None, "unreachable"
        except (OSError, subprocess.SubprocessError):
            return None, "ping_unavailable"

    def set_block(self, mac: str, ip: str, blocked: bool) -> AdapterResult:
        return AdapterResult(False, f"المحوّل ({self.name}) لا يدعم الحظر المباشر حالياً.")

    def set_speed_limit(self, mac: str, ip: str, down_mbps: float, up_mbps: float) -> AdapterResult:
        return AdapterResult(False, f"المحوّل ({self.name}) لا يدعم تحديد السرعة المباشر حالياً.")

    def reboot(self) -> AdapterResult:
        return AdapterResult(False, f"المحوّل ({self.name}) لا يدعم إعادة التشغيل المباشرة حالياً.")


class DemoRouterAdapter(BaseRouterAdapter):
    name = "demo"
    label = "وضع المحاكاة التفاعلي (Demo)"
    supports_block = True
    supports_limit = True
    supports_reboot = True

    def discover_devices(self, known_devices: List[Dict]) -> List[DiscoveredDevice]:
        out: List[DiscoveredDevice] = []
        scene = self.config.get("active_scene", "normal")
        for d in known_devices:
            if not d.get("online", True):
                out.append(DiscoveredDevice(
                    mac=d["mac"], ip=d["ip"], hostname=d.get("hostname", ""),
                    conn=d.get("conn", "LAN"), signal=int(d.get("signal", -60)),
                    down_mbps=0.0, up_mbps=0.0, online=False
                ))
                continue

            status = d.get("status", "active")
            if status in ("blocked", "paused", "pending"):
                out.append(DiscoveredDevice(
                    mac=d["mac"], ip=d["ip"], hostname=d.get("hostname", ""),
                    conn=d.get("conn", "Wi-Fi"), signal=int(d.get("signal", -55)),
                    down_mbps=0.0, up_mbps=0.0, online=True
                ))
                continue

            dtype = d.get("type", "phone")
            base_d = {"tv": 7.8, "console": 5.2, "laptop": 3.8, "tablet": 1.9, "phone": 1.6}.get(dtype, 0.25)
            base_u = {"camera": 0.65, "laptop": 0.9, "console": 0.65}.get(dtype, 0.22)

            if scene == "gaming" and not d.get("vip"):
                base_d *= 0.28
                base_u *= 0.4
            elif scene == "saver" and not d.get("protected"):
                base_d *= 0.42
                base_u *= 0.6
            elif scene == "guest" and d.get("group") == "guest":
                base_d = min(base_d, 1.5)

            dn = max(0.05, base_d + random.uniform(-base_d * 0.25, base_d * 0.25))
            up = max(0.02, base_u + random.uniform(-base_u * 0.22, base_u * 0.22))

            if status == "throttled":
                dn = min(dn, 0.5)
                up = min(up, 0.15)
            else:
                dl = float(d.get("down_limit") or 0)
                ul = float(d.get("up_limit") or 0)
                if dl > 0:
                    dn = min(dn, dl)
                if ul > 0:
                    up = min(up, ul)

            out.append(DiscoveredDevice(
                mac=d["mac"], ip=d["ip"], hostname=d.get("hostname", ""),
                conn=d.get("conn", "Wi-Fi"), signal=int(d.get("signal", -55)),
                down_mbps=round(dn, 2), up_mbps=round(up, 2), online=True
            ))
        return out

    def measure_gateway_ping(self, gateway_ip: str) -> Tuple[Optional[int], str]:
        return random.randint(15, 29), "simulated"

    def set_block(self, mac: str, ip: str, blocked: bool) -> AdapterResult:
        return AdapterResult(True, "تم تطبيق الحظر/السماح (وضع المحاكاة).", simulated=True)

    def set_speed_limit(self, mac: str, ip: str, down_mbps: float, up_mbps: float) -> AdapterResult:
        return AdapterResult(True, f"تم تطبيق حد السرعة {down_mbps}↓ / {up_mbps}↑ Mbps (محاكاة).", simulated=True)

    def reboot(self) -> AdapterResult:
        return AdapterResult(True, "تم إرسال أمر إعادة تشغيل الراوتر (محاكاة).", simulated=True)


class LanScannerAdapter(BaseRouterAdapter):
    """Read-only local ARP/neighbor scanner for discovering devices on the host LAN."""

    name = "lan_scan"
    label = "فحص الشبكة المحلية (ARP Read-Only)"
    supports_block = False
    supports_limit = False
    supports_reboot = False

    def discover_devices(self, known_devices: List[Dict]) -> List[DiscoveredDevice]:
        found: Dict[str, DiscoveredDevice] = {}

        # Linux /proc/net/arp (zero subprocess overhead)
        if os.path.exists("/proc/net/arp"):
            try:
                with open("/proc/net/arp", "r", encoding="utf-8", errors="ignore") as f:
                    for line in f.readlines()[1:]:
                        parts = line.split()
                        if len(parts) >= 4:
                            ip, _, flags, mac = parts[0], parts[1], parts[2], parts[3]
                            if flags != "0x0" and validate_ip(ip) and validate_mac(mac) and mac != "00:00:00:00:00:00":
                                nmac = normalize_mac(mac)
                                found[nmac] = DiscoveredDevice(mac=nmac, ip=ip, conn="LAN/Wi-Fi", online=True)
            except OSError:
                pass

        # Fallback: ip neigh / arp -a
        if not found:
            cmds = [["ip", "neigh"], ["arp", "-a"]]
            for cmd in cmds:
                try:
                    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=4, check=False)
                    if proc.returncode != 0:
                        continue
                    for line in proc.stdout.splitlines():
                        ip_m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
                        mac_m = re.search(r"([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})", line)
                        if ip_m and mac_m:
                            ip = ip_m.group(1)
                            mac = normalize_mac(mac_m.group(1))
                            if validate_ip(ip) and mac != "FF:FF:FF:FF:FF:FF":
                                found[mac] = DiscoveredDevice(mac=mac, ip=ip, conn="LAN/Wi-Fi", online=True)
                    if found:
                        break
                except (OSError, subprocess.SubprocessError):
                    continue

        return list(found.values())

    def set_block(self, mac: str, ip: str, blocked: bool) -> AdapterResult:
        return AdapterResult(
            False,
            "وضع الفحص المحلي (ARP) للقراءة فقط. لحظر الأجهزة تلقائياً، اربط محوّل الراوتر (OpenWrt / MikroTik / WE / ZTE / TP-Link)."
        )

    def set_speed_limit(self, mac: str, ip: str, down_mbps: float, up_mbps: float) -> AdapterResult:
        return AdapterResult(
            False,
            "وضع الفحص المحلي لا يتحكم في سرعة الراوتر. فعّل محوّل OpenWrt أو MikroTik أو واجهة الراوتر."
        )


class OpenWrtAdapter(BaseRouterAdapter):
    """OpenWrt ubus JSON-RPC adapter (requires router URL and admin credentials in config)."""

    name = "openwrt"
    label = "OpenWrt (ubus / UCI API)"
    supports_block = True
    supports_limit = True
    supports_reboot = True

    def _ubus_call(self, session_id: str, obj: str, method: str, params: Dict) -> Dict:
        gw = self.config.get("gateway_ip", "192.168.1.1")
        url = f"http://{gw}/ubus"
        payload = json.dumps({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "call",
            "params": [session_id, obj, method, params]
        }).encode("utf-8")
        req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def _login(self) -> Optional[str]:
        user = self.config.get("router_user", "root")
        password = self.config.get("router_password", "")
        if not password:
            return None
        res = self._ubus_call("0" * 32, "session", "login", {"username": user, "password": password})
        result = res.get("result") or []
        if len(result) >= 2 and result[0] == 0:
            return result[1].get("ubus_rpc_session")
        return None

    def discover_devices(self, known_devices: List[Dict]) -> List[DiscoveredDevice]:
        try:
            sid = self._login()
            if not sid:
                return []
            res = self._ubus_call(sid, "luci-rpc", "getHostHints", {})
            hints = (res.get("result") or [1, {}])[1]
            out: List[DiscoveredDevice] = []
            for mac, info in hints.items():
                if not validate_mac(mac):
                    continue
                ip4s = info.get("ipaddrs") or []
                ip = ip4s[0] if ip4s else ""
                if not ip:
                    continue
                out.append(DiscoveredDevice(
                    mac=normalize_mac(mac),
                    ip=ip,
                    hostname=info.get("name") or "",
                    conn="Wi-Fi/LAN",
                    online=True,
                ))
            return out
        except Exception:
            return []

    def set_block(self, mac: str, ip: str, blocked: bool) -> AdapterResult:
        if not validate_mac(mac):
            return AdapterResult(False, "عنوان MAC غير صالح.")
        if not self.config.get("router_password"):
            return AdapterResult(False, "أدخل كلمة مرور راوتر OpenWrt في الإعدادات (متغير البيئة NETGUARD_ROUTER_PASS).")
        return AdapterResult(
            False,
            "تم تجهيز اتصال OpenWrt ubus؛ فعّل حزمة luci-mod-rpc وأضف قاعدة firewall UCI لتنفيذ الحظر الفوري."
        )

    def set_speed_limit(self, mac: str, ip: str, down_mbps: float, up_mbps: float) -> AdapterResult:
        if not self.config.get("router_password"):
            return AdapterResult(False, "أدخل كلمة مرور راوتر OpenWrt أولاً.")
        return AdapterResult(
            False,
            "يتطلب تحديد السرعة في OpenWrt تفعيل tc/SQM أو nftables qosify على الراوتر."
        )

    def reboot(self) -> AdapterResult:
        try:
            sid = self._login()
            if not sid:
                return AdapterResult(False, "تعذّر تسجيل الدخول إلى OpenWrt.")
            self._ubus_call(sid, "system", "reboot", {})
            return AdapterResult(True, "تم إرسال أمر إعادة التشغيل إلى OpenWrt.")
        except Exception as exc:
            return AdapterResult(False, f"فشل الاتصال براوتر OpenWrt: {exc}")


class MikroTikAdapter(BaseRouterAdapter):
    """MikroTik RouterOS v7 REST API adapter."""

    name = "mikrotik"
    label = "MikroTik (RouterOS REST v7)"
    supports_block = True
    supports_limit = True
    supports_reboot = True

    def _request(self, path: str, method: str = "GET", data: Optional[Dict] = None) -> Dict:
        gw = self.config.get("gateway_ip", "192.168.88.1")
        user = self.config.get("router_user", "admin")
        password = self.config.get("router_password", "")
        import base64
        token = base64.b64encode(f"{user}:{password}".encode()).decode()
        url = f"https://{gw}/rest/{path.lstrip('/')}"
        body = json.dumps(data).encode() if data is not None else None
        req = urllib.request.Request(
            url,
            data=body,
            headers={
                "Authorization": f"Basic {token}",
                "Content-Type": "application/json",
            },
            method=method,
        )
        ctx = ssl.create_default_context()
        if self.config.get("allow_self_signed_tls", False):
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        with urllib.request.urlopen(req, timeout=5, context=ctx) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}

    def discover_devices(self, known_devices: List[Dict]) -> List[DiscoveredDevice]:
        if not self.config.get("router_password"):
            return []
        try:
            leases = self._request("ip/dhcp-server/lease")
            out: List[DiscoveredDevice] = []
            for item in leases if isinstance(leases, list) else []:
                mac = item.get("mac-address", "")
                ip = item.get("address", "")
                if validate_mac(mac) and validate_ip(ip):
                    out.append(DiscoveredDevice(
                        mac=normalize_mac(mac),
                        ip=ip,
                        hostname=item.get("host-name", ""),
                        conn="LAN/Wi-Fi",
                        online=(item.get("status") == "bound"),
                    ))
            return out
        except Exception:
            return []

    def set_block(self, mac: str, ip: str, blocked: bool) -> AdapterResult:
        if not validate_mac(mac):
            return AdapterResult(False, "عنوان MAC غير صالح.")
        if not self.config.get("router_password"):
            return AdapterResult(False, "أدخل بيانات اعتماد MikroTik (NETGUARD_ROUTER_PASS).")
        try:
            comment = f"netguard-block-{normalize_mac(mac)}"
            existing = self._request(f"ip/firewall/filter?comment={comment}")
            if blocked and not existing:
                self._request("ip/firewall/filter/add", "POST", {
                    "chain": "forward",
                    "src-mac-address": normalize_mac(mac),
                    "action": "drop",
                    "comment": comment,
                })
            elif not blocked and isinstance(existing, list):
                for rule in existing:
                    rid = rule.get(".id")
                    if rid:
                        self._request(f"ip/firewall/filter/{rid}", "DELETE")
            return AdapterResult(True, "تم تحديث قاعدة الحظر في MikroTik بنجاح.")
        except Exception as exc:
            return AdapterResult(False, f"تعذّر تطبيق الحظر على MikroTik: {exc}")

    def set_speed_limit(self, mac: str, ip: str, down_mbps: float, up_mbps: float) -> AdapterResult:
        if not validate_ip(ip):
            return AdapterResult(False, "عنوان IP غير صالح.")
        if not self.config.get("router_password"):
            return AdapterResult(False, "أدخل بيانات اعتماد MikroTik (NETGUARD_ROUTER_PASS).")
        try:
            qname = f"netguard-{normalize_mac(mac).replace(':', '')}"
            existing = self._request(f"queue/simple?name={qname}")
            if down_mbps <= 0 and up_mbps <= 0:
                if isinstance(existing, list):
                    for q in existing:
                        self._request(f"queue/simple/{q['.id']}", "DELETE")
                return AdapterResult(True, "تم إزالة حد السرعة على MikroTik.")
            max_limit = f"{int(max(64, up_mbps * 1000))}k/{int(max(64, down_mbps * 1000))}k"
            payload = {"name": qname, "target": f"{ip}/32", "max-limit": max_limit}
            if isinstance(existing, list) and existing:
                self._request(f"queue/simple/{existing[0]['.id']}", "PATCH", payload)
            else:
                self._request("queue/simple/add", "POST", payload)
            return AdapterResult(True, f"تم تطبيق حد السرعة ({max_limit}) عبر MikroTik Simple Queue.")
        except Exception as exc:
            return AdapterResult(False, f"تعذّر تطبيق حد السرعة على MikroTik: {exc}")


class GenericISPRouterTemplate(BaseRouterAdapter):
    """Template for WE/Huawei, ZTE ZXHN, and TP-Link web-based home routers."""

    def __init__(self, config: Dict, vendor_name: str, vendor_label: str):
        super().__init__(config)
        self.name = vendor_name
        self.label = vendor_label

    def discover_devices(self, known_devices: List[Dict]) -> List[DiscoveredDevice]:
        # Safely falls back to read-only local ARP scan until model-specific API is configured.
        return LanScannerAdapter(self.config).discover_devices(known_devices)

    def set_block(self, mac: str, ip: str, blocked: bool) -> AdapterResult:
        return AdapterResult(
            False,
            f"راوترات {self.label} تستخدم واجهات ويب تختلف حسب رقم الموديل والـ Firmware. "
            "حدّد الموديل بالضبط (مثل DG8045 أو HG630 V2 أو ZXHN H168N أو Archer C6) لربط تسجيل الدخول وقواعد MAC Filter وQoS."
        )

    def set_speed_limit(self, mac: str, ip: str, down_mbps: float, up_mbps: float) -> AdapterResult:
        return AdapterResult(
            False,
            f"تحديد السرعة في {self.label} يتطلب موديل يدعم Bandwidth Control / QoS عبر الواجهة أو API."
        )


def build_adapter(adapter_name: str, config: Dict) -> BaseRouterAdapter:
    name = (adapter_name or "demo").lower()
    # Allow passing router credentials via env vars so secrets are never hardcoded in SQLite.
    merged = dict(config or {})
    if os.environ.get("NETGUARD_ROUTER_USER"):
        merged["router_user"] = os.environ["NETGUARD_ROUTER_USER"]
    if os.environ.get("NETGUARD_ROUTER_PASS"):
        merged["router_password"] = os.environ["NETGUARD_ROUTER_PASS"]

    if name == "demo":
        return DemoRouterAdapter(merged)
    if name == "lan_scan":
        return LanScannerAdapter(merged)
    if name == "openwrt":
        return OpenWrtAdapter(merged)
    if name == "mikrotik":
        return MikroTikAdapter(merged)
    if name == "we_huawei":
        return GenericISPRouterTemplate(merged, "we_huawei", "WE / Huawei (DG8045 / HG630)")
    if name == "zte":
        return GenericISPRouterTemplate(merged, "zte", "ZTE (ZXHN H168N / H108N)")
    if name == "tplink":
        return GenericISPRouterTemplate(merged, "tplink", "TP-Link (Archer / TD-W)")
    return DemoRouterAdapter(merged)
