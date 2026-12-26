"""
Low-Impact Protocol-Level Network Security Probes across Windows, Linux, Database,
Messaging, Container, and Infrastructure services on ANY standard or non-standard port.
Strictly non-destructive (single handshake/metadata query; zero brute force or DoS).
"""

from __future__ import annotations

import socket
import ssl
import struct
from typing import Any, Dict, List

import httpx

WEAK_SSH_KEX = {"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1"}
WEAK_SSH_CIPHERS = {"3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc", "arcfour", "arcfour128", "arcfour256", "blowfish-cbc"}
WEAK_SSH_MACS = {"hmac-md5", "hmac-md5-96", "hmac-sha1", "hmac-sha1-96"}


def _read_ssh_name_list(buf: bytes, offset: int) -> tuple[List[str], int]:
    if offset + 4 > len(buf):
        return [], offset
    length = struct.unpack(">I", buf[offset : offset + 4])[0]
    start = offset + 4
    end = min(len(buf), start + length)
    raw = buf[start:end].decode("ascii", errors="ignore")
    return ([x.strip() for x in raw.split(",") if x.strip()], end)


def probe_ssh_algorithms(host: str, port: int = 22, timeout_sec: float = 4.0) -> Dict[str, Any]:
    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as sock:
            banner = sock.recv(256).decode("ascii", errors="ignore").strip()
            if not banner.startswith("SSH-"):
                return {"is_ssh": False, "banner": banner}
            sock.sendall(b"SSH-2.0-FlawHawk_Audit\r\n")
            pkt = sock.recv(4096)
            if len(pkt) < 22 or pkt[5] != 20:
                return {"is_ssh": True, "banner": banner, "kex_parsed": False}
            off = 22
            kex, off = _read_ssh_name_list(pkt, off)
            _, off = _read_ssh_name_list(pkt, off)
            c2s, off = _read_ssh_name_list(pkt, off)
            s2c, off = _read_ssh_name_list(pkt, off)
            m2s, off = _read_ssh_name_list(pkt, off)
            m2c, _ = _read_ssh_name_list(pkt, off)
            return {
                "is_ssh": True,
                "banner": banner,
                "kex_parsed": True,
                "weak_kex": sorted(set(kex) & WEAK_SSH_KEX),
                "weak_ciphers": sorted((set(c2s) | set(s2c)) & WEAK_SSH_CIPHERS),
                "weak_macs": sorted((set(m2s) | set(m2c)) & WEAK_SSH_MACS),
            }
    except Exception as exc:
        return {"is_ssh": False, "error": str(exc)}


def probe_ftp_posture(host: str, port: int = 21, timeout_sec: float = 4.0) -> Dict[str, Any]:
    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as sock:
            banner = sock.recv(1024).decode("ascii", errors="ignore").strip()
            if not banner[:3].isdigit():
                return {"is_ftp": False, "banner": banner}
            sock.sendall(b"FEAT\r\n")
            feat = sock.recv(2048).decode("ascii", errors="ignore").strip()
            has_tls = "AUTH TLS" in feat.upper()
            sock.sendall(b"USER anonymous\r\n")
            u_resp = sock.recv(1024).decode("ascii", errors="ignore").strip()
            anon_ok = False
            p_resp = ""
            bounce_resp = ""
            bounce_possible = False
            if u_resp.startswith("331"):
                sock.sendall(b"PASS anonymous@audit.local\r\n")
                p_resp = sock.recv(1024).decode("ascii", errors="ignore").strip()
                anon_ok = p_resp.startswith("230")
            elif u_resp.startswith("230"):
                anon_ok = True
            # Non-destructive FTP bounce check using RFC 5737 TEST-NET-1 (192.0.2.1); never issues LIST/RETR
            if anon_ok:
                try:
                    sock.sendall(b"PORT 192,0,2,1,4,1\r\n")
                    bounce_resp = sock.recv(1024).decode("ascii", errors="ignore").strip()
                    bounce_possible = bounce_resp.startswith("200")
                except OSError:
                    pass
            try:
                sock.sendall(b"QUIT\r\n")
            except OSError:
                pass
            raw_lines = [f"Banner: {banner}", f"FEAT: {feat}", f"USER: {u_resp}"]
            if p_resp:
                raw_lines.append(f"PASS: {p_resp}")
            if bounce_resp:
                raw_lines.append(f"PORT 192,0,2,1,4,1: {bounce_resp}")
            return {
                "is_ftp": True,
                "banner": banner,
                "has_tls": has_tls,
                "anonymous_allowed": anon_ok,
                "bounce_possible": bounce_possible,
                "bounce_response": bounce_resp,
                "raw": "\n".join(raw_lines),
            }
    except Exception as exc:
        return {"is_ftp": False, "error": str(exc)}


def probe_ldap_anonymous_bind(host: str, port: int = 389, timeout_sec: float = 4.0, use_tls: bool = False) -> Dict[str, Any]:
    bind_pkt = bytes.fromhex("300c020101600702010304008000")
    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as raw_sock:
            sock: socket.socket = raw_sock
            if use_tls:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                sock = ctx.wrap_socket(raw_sock, server_hostname=host)
            sock.sendall(bind_pkt)
            resp = sock.recv(1024)
            if len(resp) >= 7 and 0x61 in resp and b"\x0a\x01\x00" in resp:
                return {"is_ldap": True, "anonymous_bind_accepted": True, "tls": use_tls, "raw_hex": resp[:64].hex()}
            if len(resp) >= 7 and 0x61 in resp:
                return {"is_ldap": True, "anonymous_bind_accepted": False, "tls": use_tls, "raw_hex": resp[:64].hex()}
            return {"is_ldap": False}
    except Exception as exc:
        return {"is_ldap": False, "error": str(exc)}


def probe_smb_posture(host: str, port: int = 445, timeout_sec: float = 4.0) -> Dict[str, Any]:
    smb2_neg = (
        b"\x00\x00\x00\x6a"
        b"\xfeSMB\x40\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00"
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        b"\x24\x00\x03\x00\x01\x00\x00\x00\x7f\x00\x00\x00"
        + (b"\x00" * 16)
        + (b"\x00" * 8)
        + b"\x02\x02\x10\x02\x00\x03"
    )
    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as sock:
            sock.sendall(smb2_neg)
            resp = sock.recv(2048)
            if len(resp) < 72 or resp[4:8] != b"\xfeSMB":
                return {"is_smb": False}
            sec_mode = resp[70] if len(resp) > 70 else 0
            dialect = struct.unpack("<H", resp[72:74])[0] if len(resp) >= 74 else 0
            return {
                "is_smb": True,
                "dialect_hex": f"0x{dialect:04x}",
                "signing_enabled": bool(sec_mode & 0x01),
                "signing_required": bool(sec_mode & 0x02),
            }
    except Exception as exc:
        return {"is_smb": False, "error": str(exc)}


def probe_snmp_explicit(host: str, port: int = 161, community: str = "", timeout_sec: float = 3.0) -> Dict[str, Any]:
    if not community:
        return {"checked": False, "reason": "No explicit community string provided; guessing disabled."}
    comm_b = community.encode("ascii", errors="ignore")
    varbind = bytes.fromhex("300c06082b060102010101000500")
    varbind_list = bytes([0x30, len(varbind)]) + varbind
    pdu_body = bytes.fromhex("020101020100020100") + varbind_list
    get_req = bytes([0xA0, len(pdu_body)]) + pdu_body
    msg_body = bytes.fromhex("020101") + bytes([0x04, len(comm_b)]) + comm_b + get_req
    packet = bytes([0x30, len(msg_body)]) + msg_body
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(timeout_sec)
            udp.sendto(packet, (host, port))
            data, _ = udp.recvfrom(4096)
            return {"checked": True, "responded": len(data) > 0, "response_bytes": len(data)}
    except Exception as exc:
        return {"checked": True, "responded": False, "error": str(exc)}


def probe_rdp_posture(host: str, port: int = 3389, timeout_sec: float = 4.0) -> Dict[str, Any]:
    """Send X.224 Connection Request proposing TLS (0x01) + Hybrid/NLA (0x02) and inspect server selection."""
    # Request PROTOCOL_RDP (0x00) without Hybrid support to see if legacy non-NLA is accepted
    req_legacy = bytes.fromhex("030000130ee000000000000100080000000000")
    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as sock:
            sock.sendall(req_legacy)
            resp = sock.recv(64)
            if len(resp) < 11 or resp[0] != 0x03 or resp[5] != 0xD0:
                return {"is_rdp": False}
            nla_enforced = False
            selected_proto = None
            if len(resp) >= 19 and resp[11] == 0x03:  # TYPE_RDP_NEG_FAILURE -> NLA required
                nla_enforced = True
            elif len(resp) >= 19 and resp[11] == 0x02:  # TYPE_RDP_NEG_RSP
                selected_proto = struct.unpack("<I", resp[15:19])[0]
                nla_enforced = bool(selected_proto & 0x02)
            return {"is_rdp": True, "nla_enforced": nla_enforced, "selected_protocol": selected_proto, "raw_hex": resp.hex()}
    except Exception as exc:
        return {"is_rdp": False, "error": str(exc)}


def probe_telnet_banner(host: str, port: int = 23, timeout_sec: float = 4.0) -> Dict[str, Any]:
    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as sock:
            sock.settimeout(min(timeout_sec, 2.5))
            data = b""
            try:
                data = sock.recv(512)
            except OSError:
                data = b""
            has_iac = 0xFF in data
            txt = "".join(chr(b) for b in data if 32 <= b < 127 or b in (10, 13))
            banner_matched = has_iac or any(k in txt.lower() for k in ("login:", "telnet", "username:", "password:", "welcome"))
            return {
                "is_telnet": banner_matched or port == 23,
                "tcp_open": True,
                "banner_confirmed": banner_matched,
                "banner": txt.strip()[:250] or ("Telnet TCP listener open (silent/no banner)" if port == 23 else ""),
            }
    except Exception as exc:
        return {"is_telnet": False, "tcp_open": False, "error": str(exc)}


def probe_vnc_rfb(host: str, port: int = 5900, timeout_sec: float = 4.0) -> Dict[str, Any]:
    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as sock:
            ver = sock.recv(32).decode("ascii", errors="ignore").strip()
            if not ver.startswith("RFB "):
                return {"is_vnc": False}
            sock.sendall((ver + "\n").encode("ascii"))
            sec_raw = sock.recv(64)
            sec_types: List[int] = []
            if len(sec_raw) >= 2 and sec_raw[0] > 0:
                cnt = sec_raw[0]
                sec_types = list(sec_raw[1 : 1 + cnt])
            return {"is_vnc": True, "rfb_version": ver, "security_types": sec_types, "none_auth_allowed": 1 in sec_types}
    except Exception as exc:
        return {"is_vnc": False, "error": str(exc)}


def probe_mysql_greeting(host: str, port: int = 3306, timeout_sec: float = 4.0) -> Dict[str, Any]:
    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as sock:
            pkt = sock.recv(1024)
            if len(pkt) < 15 or pkt[4] != 0x0A:
                return {"is_mysql": False}
            nul_idx = pkt.find(b"\x00", 5)
            ver_str = pkt[5:nul_idx].decode("ascii", errors="ignore") if nul_idx > 5 else ""
            # HandshakeV10: nul(1) + connection_id(4) + auth_plugin_data_part_1(8) + filler(1) = +14 to capability_flags_1
            cap_low = struct.unpack("<H", pkt[nul_idx + 14 : nul_idx + 16])[0] if nul_idx > 0 and len(pkt) >= nul_idx + 16 else 0
            ssl_supported = bool(cap_low & 0x0800)
            return {"is_mysql": True, "version": ver_str, "ssl_supported": ssl_supported}
    except Exception as exc:
        return {"is_mysql": False, "error": str(exc)}


def probe_postgresql_posture(host: str, port: int = 5432, timeout_sec: float = 4.0) -> Dict[str, Any]:
    ssl_req = struct.pack(">II", 8, 80877103)
    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as sock:
            sock.sendall(ssl_req)
            resp = sock.recv(8)
            if resp in (b"S", b"N"):
                return {"is_postgres": True, "ssl_accepted": resp == b"S", "raw": resp.decode("ascii", errors="ignore")}
            return {"is_postgres": False}
    except Exception as exc:
        return {"is_postgres": False, "error": str(exc)}


def probe_mssql_prelogin(host: str, port: int = 1433, timeout_sec: float = 4.0) -> Dict[str, Any]:
    # TDS7 PRELOGIN packet proposing VERSION + ENCRYPTION
    prelogin = bytes.fromhex("1201002f0000010000001a00060100200001020021000103002200040400260001ff0900000000000100000000000000")
    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as sock:
            sock.sendall(prelogin)
            resp = sock.recv(256)
            if len(resp) >= 8 and resp[0] == 0x04:
                return {"is_mssql": True, "response_bytes": len(resp), "raw_hex": resp[:48].hex()}
            return {"is_mssql": False}
    except Exception as exc:
        return {"is_mssql": False, "error": str(exc)}


def probe_redis_posture(host: str, port: int = 6379, timeout_sec: float = 3.5) -> Dict[str, Any]:
    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as sock:
            sock.sendall(b"PING\r\n")
            resp = sock.recv(512).decode("utf-8", errors="ignore").strip()
            if "+PONG" in resp:
                sock.sendall(b"INFO server\r\n")
                info = sock.recv(1024).decode("utf-8", errors="ignore")
                return {"is_redis": True, "unauthenticated": True, "evidence": info[:400] or resp}
            if "NOAUTH" in resp or "ERR " in resp:
                return {"is_redis": True, "unauthenticated": False, "evidence": resp}
            return {"is_redis": False}
    except Exception as exc:
        return {"is_redis": False, "error": str(exc)}


def probe_memcached_posture(host: str, port: int = 11211, timeout_sec: float = 3.5) -> Dict[str, Any]:
    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as sock:
            sock.sendall(b"version\r\n")
            resp = sock.recv(256).decode("ascii", errors="ignore").strip()
            if resp.startswith("VERSION "):
                return {"is_memcached": True, "unauthenticated": True, "version": resp}
            return {"is_memcached": False}
    except Exception as exc:
        return {"is_memcached": False, "error": str(exc)}


def probe_mongodb_posture(host: str, port: int = 27017, timeout_sec: float = 4.0) -> Dict[str, Any]:
    # Minimal BSON wire OP_QUERY admin.$cmd { listDatabases: 1 } to check unauthenticated exposure safely
    doc = b"\x00\x00\x00\x00\x10listDatabases\x00\x01\x00\x00\x00\x00"
    doc = struct.pack("<i", len(doc) + 4) + doc[4:]
    body = struct.pack("<i", 0) + b"admin.$cmd\x00" + struct.pack("<ii", 0, -1) + doc
    pkt = struct.pack("<iiii", 16 + len(body), 1, 0, 2004) + body
    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as sock:
            sock.sendall(pkt)
            resp = sock.recv(1024)
            if len(resp) >= 20:
                txt = "".join(chr(b) for b in resp if 32 <= b < 127)
                unauth = "databases" in txt and "unauthorized" not in txt.lower() and "requires authentication" not in txt.lower()
                return {"is_mongodb": True, "unauthenticated": unauth, "evidence": txt[:250]}
            return {"is_mongodb": False}
    except Exception as exc:
        return {"is_mongodb": False, "error": str(exc)}


def probe_smtp_posture(host: str, port: int = 25, timeout_sec: float = 4.0) -> Dict[str, Any]:
    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as sock:
            banner = sock.recv(512).decode("ascii", errors="ignore").strip()
            if not banner.startswith("220"):
                return {"is_smtp": False}
            sock.sendall(b"EHLO flawhawk.local\r\n")
            ehlo = sock.recv(1024).decode("ascii", errors="ignore").strip()
            has_starttls = "STARTTLS" in ehlo.upper()
            sock.sendall(b"VRFY root\r\n")
            vrfy = sock.recv(512).decode("ascii", errors="ignore").strip()
            sock.sendall(b"EXPN root\r\n")
            expn = sock.recv(512).decode("ascii", errors="ignore").strip()
            try:
                sock.sendall(b"QUIT\r\n")
            except OSError:
                pass
            return {
                "is_smtp": True,
                "banner": banner,
                "has_starttls": has_starttls,
                "vrfy_enabled": vrfy.startswith(("250", "252")),
                "expn_enabled": expn.startswith(("250", "252")),
                "raw": f"Banner: {banner}\nEHLO: {ehlo}\nVRFY: {vrfy}\nEXPN: {expn}",
            }
    except Exception as exc:
        return {"is_smtp": False, "error": str(exc)}


def probe_pop3_imap_posture(host: str, port: int, kind: str = "imap", timeout_sec: float = 4.0) -> Dict[str, Any]:
    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as sock:
            banner = sock.recv(512).decode("ascii", errors="ignore").strip()
            if kind == "imap":
                if not banner.startswith("* OK"):
                    return {"matched": False}
                sock.sendall(b"a1 CAPABILITY\r\n")
                cap = sock.recv(1024).decode("ascii", errors="ignore").strip()
                has_starttls = "STARTTLS" in cap.upper()
                cleartext_login = "LOGINDISABLED" not in cap.upper()
                sock.sendall(b"a2 LOGOUT\r\n")
                return {"matched": True, "kind": "imap", "banner": banner, "has_starttls": has_starttls, "cleartext_login": cleartext_login, "raw": cap}
            if not banner.startswith("+OK"):
                return {"matched": False}
            sock.sendall(b"CAPA\r\n")
            cap = sock.recv(1024).decode("ascii", errors="ignore").strip()
            has_stls = "STLS" in cap.upper()
            sock.sendall(b"QUIT\r\n")
            return {"matched": True, "kind": "pop3", "banner": banner, "has_starttls": has_stls, "cleartext_login": True, "raw": cap}
    except Exception as exc:
        return {"matched": False, "error": str(exc)}


def probe_mqtt_anonymous(host: str, port: int = 1883, timeout_sec: float = 4.0) -> Dict[str, Any]:
    # MQTT 3.1.1 CONNECT packet: clientId="crx_audit", CleanSession=1
    cid = b"crx_audit"
    vh = b"\x00\x04MQTT\x04\x02\x00\x0a" + struct.pack(">H", len(cid)) + cid
    pkt = bytes([0x10, len(vh)]) + vh
    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as sock:
            sock.sendall(pkt)
            resp = sock.recv(16)
            if len(resp) >= 4 and resp[0] == 0x20:
                rc = resp[3]
                try:
                    sock.sendall(b"\xe0\x00")
                except OSError:
                    pass
                return {"is_mqtt": True, "anonymous_allowed": rc == 0, "connack_rc": rc}
            return {"is_mqtt": False}
    except Exception as exc:
        return {"is_mqtt": False, "error": str(exc)}


def probe_amqp_banner(host: str, port: int = 5672, timeout_sec: float = 3.5) -> Dict[str, Any]:
    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as sock:
            sock.sendall(b"AMQP\x00\x00\x09\x01")
            resp = sock.recv(256)
            if resp.startswith(b"AMQP") or (len(resp) >= 8 and resp[0] == 1):
                return {"is_amqp": True, "raw_hex": resp[:48].hex()}
            return {"is_amqp": False}
    except Exception as exc:
        return {"is_amqp": False, "error": str(exc)}


def probe_sip_options(host: str, port: int = 5060, timeout_sec: float = 3.5) -> Dict[str, Any]:
    msg = f"OPTIONS sip:{host} SIP/2.0\r\nVia: SIP/2.0/TCP {host}:{port}\r\nMax-Forwards: 1\r\nTo: <sip:{host}>\r\nFrom: <sip:audit@flawhawk.local>;tag=1\r\nCall-ID: crx-1\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n".encode("ascii")
    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as sock:
            sock.sendall(msg)
            resp = sock.recv(1024).decode("ascii", errors="ignore")
            if "SIP/2.0" in resp:
                return {"is_sip": True, "raw": resp[:400]}
            return {"is_sip": False}
    except Exception as exc:
        return {"is_sip": False, "error": str(exc)}


def probe_http_infra_api(host: str, port: int, kind: str, timeout_sec: float = 4.0) -> Dict[str, Any]:
    """Safely check Docker API, Kubernetes API, Elasticsearch, or WinRM HTTP/HTTPS exposure."""
    scheme = "https" if (port in (2376, 5986, 6443, 10250)) else "http"
    url_base = f"{scheme}://{host}:{port}"
    path = {"docker": "/version", "kubernetes": "/version", "elasticsearch": "/_cluster/health", "winrm": "/wsman"}.get(kind, "/")
    try:
        with httpx.Client(verify=False, timeout=timeout_sec) as client:
            r = client.get(url_base + path)
            return {"responded": True, "url": url_base + path, "status_code": r.status_code, "body": r.text[:400]}
    except Exception as exc:
        return {"responded": False, "error": str(exc)}


def probe_ftps_posture(host: str, port: int = 990, timeout_sec: float = 4.0) -> Dict[str, Any]:
    """Check implicit FTPS (port 990) TLS banner without brute-forcing credentials."""
    import ssl
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout_sec) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                banner = ssock.recv(512).decode("utf-8", errors="ignore").strip()
                return {
                    "is_ftps": ("220" in banner or "ftp" in banner.lower()),
                    "tls_version": ssock.version() or "",
                    "banner": banner[:200],
                }
    except Exception as exc:
        return {"is_ftps": False, "error": str(exc)}


def probe_dns_recursion(host: str, port: int = 53, timeout_sec: float = 3.0) -> Dict[str, Any]:
    """Send a single standard DNS query with RD=1 over UDP/TCP to detect open recursion (RA bit)."""
    # Query header: ID=0x4352, RD=1 (0x0100), QDCOUNT=1, qname=example.com TYPE A IN
    q = b"\x43\x52\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout_sec)
            s.sendto(q, (host, port))
            resp, _ = s.recvfrom(512)
        if len(resp) >= 4 and resp[:2] == b"\x43\x52":
            flags = struct.unpack(">H", resp[2:4])[0]
            ra = bool(flags & 0x0080)
            rcode = flags & 0x000F
            return {"is_dns": True, "recursion_available": ra and rcode == 0, "rcode": rcode}
        return {"is_dns": False}
    except Exception as exc:
        return {"is_dns": False, "error": str(exc)}


def probe_netbios_nbns(host: str, port: int = 137, timeout_sec: float = 3.0) -> Dict[str, Any]:
    """Send NetBIOS Node Status (NBSTAT) UDP 137 request safely."""
    pkt = b"\x43\x53\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x21\x00\x01"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout_sec)
            s.sendto(pkt, (host, port))
            resp, _ = s.recvfrom(1024)
        if len(resp) > 56:
            return {"is_nbns": True, "response_bytes": len(resp), "raw_preview": resp[:96].hex()}
        return {"is_nbns": False}
    except Exception as exc:
        return {"is_nbns": False, "error": str(exc)}


def probe_kerberos_posture(host: str, port: int = 88, timeout_sec: float = 3.5) -> Dict[str, Any]:
    """Non-destructive TCP reachability & minimal length-prefixed framing check on Kerberos KDC."""
    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as sock:
            # Send empty 4-byte length prefix test safely (no auth spraying)
            sock.sendall(b"\x00\x00\x00\x02\x30\x00")
            resp = sock.recv(256)
            return {"is_kerberos_open": True, "response_bytes": len(resp)}
    except Exception as exc:
        return {"is_kerberos_open": False, "error": str(exc)}


def probe_oracle_tns(host: str, port: int = 1521, timeout_sec: float = 4.0) -> Dict[str, Any]:
    """Probe Oracle TNS Listener with minimal CONNECT/version handshake safely."""
    connect_data = b"(DESCRIPTION=(CONNECT_DATA=(COMMAND=ping)))"
    pkt_len = 58 + len(connect_data)
    hdr = struct.pack(">HHBBHH", pkt_len, 0, 1, 0, 0x0139, 0x012C) + b"\x00" * 44
    # Simpler TNS Connect header with minimal offset
    tns_data_off = 34
    simple_hdr = (
        struct.pack(">H", 34 + len(connect_data))
        + b"\x00\x00\x01\x00\x00\x00"
        + struct.pack(">HHHHH", 0x0139, 0x012C, 0x0800, 0x7FFF, 0x0800)
        + b"\x00\x00\x00\x01"
        + struct.pack(">HH", len(connect_data), tns_data_off)
        + b"\x00" * 12
    )
    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as sock:
            sock.sendall(simple_hdr + connect_data)
            resp = sock.recv(512)
            if len(resp) >= 8 and resp[4] in (2, 4, 5, 11):  # Accept / Refuse / Redirect / Resend
                return {"is_oracle_tns": True, "packet_type": resp[4], "raw_preview": resp[:120].decode("ascii", errors="ignore")}
            return {"is_oracle_tns": len(resp) > 0, "response_bytes": len(resp)}
    except Exception as exc:
        return {"is_oracle_tns": False, "error": str(exc)}


def probe_tftp_readiness(host: str, port: int = 69, timeout_sec: float = 3.0) -> Dict[str, Any]:
    """Detect exposed TFTP UDP/69 service via harmless non-existent file RRQ returning ERROR opcode 5."""
    rrq = b"\x00\x01__flawhawk_probe_nonexistent__\x00octet\x00"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout_sec)
            s.sendto(rrq, (host, port))
            resp, _ = s.recvfrom(512)
        if len(resp) >= 4 and resp[:2] == b"\x00\x05":
            return {"is_tftp": True, "error_msg": resp[4:].split(b"\x00")[0].decode("ascii", errors="ignore")}
        return {"is_tftp": False}
    except Exception as exc:
        return {"is_tftp": False, "error": str(exc)}


def probe_ike_ipsec_isakmp(host: str, port: int = 500, timeout_sec: float = 3.0) -> Dict[str, Any]:
    """Detect UDP/500 IKE/IPsec VPN endpoint cleanly via non-intrusive ISAKMP header."""
    # Initiator cookie + Responder=0 + NextPayload=0 + Ver=1.0 + Exchange=2 + Flags=0 + MsgID=0 + Len=28
    pkt = b"CYBERREC" + b"\x00" * 8 + b"\x00\x10\x02\x00" + b"\x00\x00\x00\x00" + struct.pack(">I", 28)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout_sec)
            s.sendto(pkt, (host, port))
            resp, _ = s.recvfrom(512)
        if len(resp) >= 28:
            return {"is_ike_vpn": True, "response_bytes": len(resp)}
        return {"is_ike_vpn": False}
    except Exception as exc:
        return {"is_ike_vpn": False, "error": str(exc)}


def probe_dhcp_exposure(host: str, port: int = 67, timeout_sec: float = 2.5) -> Dict[str, Any]:
    """Passive/safe UDP/67 BOOTP status check."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout_sec)
            # Minimal invalid BOOTP packet to elicit ICMP/port status only; never exhaust DHCP pool
            s.sendto(b"\x01\x01\x06\x00CYBR" + b"\x00" * 232, (host, port))
            resp, _ = s.recvfrom(512)
            return {"responded": len(resp) >= 240, "response_bytes": len(resp)}
    except Exception as exc:
        return {"responded": False, "error": str(exc)}


def probe_rsync_anonymous(host: str, port: int = 873, timeout_sec: float = 4.0) -> Dict[str, Any]:
    """Non-destructive rsync daemon greeting & anonymous module-name listing (zero file access)."""
    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as sock:
            banner = sock.recv(256).decode("ascii", errors="ignore").strip()
            if not banner.startswith("@RSYNCD:"):
                return {"is_rsync": False, "banner": banner}
            sock.sendall((banner.split()[0] + "\n").encode("ascii", errors="ignore"))
            sock.sendall(b"\n")
            chunks: List[str] = []
            for _ in range(4):
                try:
                    data = sock.recv(2048)
                    if not data:
                        break
                    txt = data.decode("ascii", errors="ignore")
                    chunks.append(txt)
                    if "@RSYNCD: EXIT" in txt:
                        break
                except OSError:
                    break
            raw = "".join(chunks)
            modules = [
                ln.split("\t", 1)[0].strip()
                for ln in raw.splitlines()
                if ln.strip() and not ln.strip().startswith("@RSYNCD")
            ]
            return {"is_rsync": True, "banner": banner, "modules": modules[:30], "anonymous_listed": len(modules) > 0, "raw": f"{banner}\n{raw}".strip()}
    except Exception as exc:
        return {"is_rsync": False, "error": str(exc)}
