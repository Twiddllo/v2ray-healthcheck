#!/usr/bin/env python3

import base64
import binascii
import json
import re
import urllib.parse
from dataclasses import dataclass
from typing import Optional, Tuple

_PROTOCOL_PREFIXES = ('vless://', 'vmess://', 'ss://', 'trojan://')
_DEFAULT_PORTS = {'vless': 443, 'vmess': 443, 'trojan': 443, 'ss': 8388}
_ALLOWED_NETWORKS = frozenset(
    {
        'tcp',
        'raw',
        'ws',
        'grpc',
        'httpupgrade',
        'xhttp',
        'splithttp',
        'kcp',
    }
)
_NETWORK_ALIASES = {'splithttp': 'xhttp'}
_ALLOWED_SECURITY = frozenset({'none', 'tls', 'xtls', 'reality'})
_DEFAULT_SECURITY = {'vless': 'none', 'vmess': 'none', 'trojan': 'tls'}
_BASE64_WHITESPACE = re.compile(r'\s+')


@dataclass
class ProxyConfig:
    protocol: str
    name: str
    server: str
    port: int
    raw_config: str
    resolved_ip: Optional[str] = None

    uuid: Optional[str] = None
    password: Optional[str] = None
    method: Optional[str] = None
    alter_id: Optional[int] = None
    network: Optional[str] = None
    security: Optional[str] = None
    path: Optional[str] = None
    host: Optional[str] = None
    tls: Optional[bool] = None
    sni: Optional[str] = None
    flow: Optional[str] = None
    pbk: Optional[str] = None
    sid: Optional[str] = None
    fp: Optional[str] = None
    encryption: Optional[str] = None
    alpn: Optional[str] = None
    header_type: Optional[str] = None
    service_name: Optional[str] = None
    mode: Optional[str] = None
    spider_x: Optional[str] = None
    vmess_security: Optional[str] = None


class ConfigParser:
    @staticmethod
    def parse_config_line(line: str) -> Optional[ProxyConfig]:
        config, _reason = ConfigParser.parse_config_line_with_reason(line)
        return config

    @staticmethod
    def parse_config_line_with_reason(
        line: str,
    ) -> Tuple[Optional[ProxyConfig], str]:
        line = line.strip().replace('\u200b', '').replace('\ufeff', '')
        if not line or line.startswith('#'):
            return None, "empty_or_comment"

        lower = line.lower()
        try:
            if lower.startswith('vless://'):
                return ConfigParser._parse_vless(line)
            if lower.startswith('vmess://'):
                return ConfigParser._parse_vmess(line)
            if lower.startswith('ss://'):
                return ConfigParser._parse_ss(line)
            if lower.startswith('trojan://'):
                return ConfigParser._parse_trojan(line)
        except (ValueError, TypeError, UnicodeError, binascii.Error, json.JSONDecodeError):
            return None, "malformed"
        return None, "unsupported_scheme"

    @staticmethod
    def _decode_base64(data: str) -> str:
        cleaned = _BASE64_WHITESPACE.sub('', data.strip())
        cleaned = cleaned.replace('-', '+').replace('_', '/')
        padding = (-len(cleaned)) % 4
        if padding:
            cleaned += '=' * padding
        return base64.b64decode(cleaned, validate=True).decode('utf-8')

    @staticmethod
    def _port_value(value: object) -> Optional[int]:
        try:
            port = int(str(value).strip())
        except (TypeError, ValueError):
            return None
        if not 1 <= port <= 65535:
            return None
        return port

    @staticmethod
    def _resolve_port(parsed: urllib.parse.ParseResult, protocol: str) -> Optional[int]:
        try:
            parsed_port = parsed.port
        except ValueError:
            return None
        if parsed_port is not None:
            return ConfigParser._port_value(parsed_port)
        return _DEFAULT_PORTS.get(protocol)

    @staticmethod
    def _clean_host(value: object) -> Optional[str]:
        if not isinstance(value, str):
            return None
        host = value.strip()
        if host.startswith('[') and host.endswith(']'):
            host = host[1:-1]
        if not host or len(host) > 253:
            return None
        if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in host):
            return None
        if any(ch in host for ch in '/\\@'):
            return None
        return host

    @staticmethod
    def _normalize_network(value: Optional[str]) -> Optional[str]:
        network = (value or 'tcp').strip().lower()
        if not network:
            network = 'tcp'
        if network not in _ALLOWED_NETWORKS:
            return None
        return _NETWORK_ALIASES.get(network, network)

    @staticmethod
    def _normalize_security(value: Optional[str], protocol: str) -> Optional[str]:
        security = (value or _DEFAULT_SECURITY.get(protocol, 'none')).strip().lower()
        if security not in _ALLOWED_SECURITY:
            return None
        return security

    @staticmethod
    def _first(params: dict, key: str, default: str = '') -> str:
        values = params.get(key)
        if not values:
            return default
        return values[0]

    @staticmethod
    def _parse_vless(url: str) -> Tuple[Optional[ProxyConfig], str]:
        parsed = urllib.parse.urlparse(url)
        uuid = urllib.parse.unquote(parsed.username or '').strip()
        server = ConfigParser._clean_host(parsed.hostname)
        port = ConfigParser._resolve_port(parsed, 'vless')
        if not uuid or not server or not port:
            return None, "invalid_vless_endpoint"

        params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        security = ConfigParser._normalize_security(
            ConfigParser._first(params, 'security', 'none'), 'vless'
        )
        network = ConfigParser._normalize_network(
            ConfigParser._first(params, 'type', 'tcp')
        )
        if security is None:
            return None, "unsupported_security"
        if network is None:
            return None, "unsupported_network"

        name = urllib.parse.unquote(parsed.fragment) if parsed.fragment else f"vless_{server}"
        return ProxyConfig(
            protocol='vless',
            name=name,
            server=server,
            port=port,
            raw_config=url,
            uuid=uuid,
            network=network,
            security=security,
            path=ConfigParser._first(params, 'path'),
            host=ConfigParser._first(params, 'host').strip(),
            sni=(
                ConfigParser._first(params, 'sni').strip()
                or ConfigParser._first(params, 'peer').strip()
            ),
            flow=ConfigParser._first(params, 'flow').strip() or None,
            pbk=ConfigParser._first(params, 'pbk').strip() or None,
            sid=ConfigParser._first(params, 'sid').strip() or None,
            fp=ConfigParser._first(params, 'fp').strip() or None,
            encryption=ConfigParser._first(params, 'encryption', 'none').strip() or 'none',
            alpn=ConfigParser._first(params, 'alpn').strip() or None,
            header_type=ConfigParser._first(params, 'headerType').strip().lower() or None,
            service_name=(
                ConfigParser._first(params, 'serviceName').strip()
                or ConfigParser._first(params, 'service_name').strip()
                or None
            ),
            mode=ConfigParser._first(params, 'mode').strip().lower() or None,
            spider_x=(
                ConfigParser._first(params, 'spx').strip()
                or ConfigParser._first(params, 'spiderX').strip()
                or None
            ),
            tls=security in ('tls', 'xtls', 'reality'),
        ), ""

    @staticmethod
    def _parse_vmess(url: str) -> Tuple[Optional[ProxyConfig], str]:
        payload = url.split('://', 1)[1]
        payload = payload.split('#', 1)[0]
        payload = payload.split('?', 1)[0]
        data = json.loads(ConfigParser._decode_base64(payload))
        if not isinstance(data, dict):
            return None, "invalid_vmess_payload"

        server = ConfigParser._clean_host(data.get('add'))
        port = ConfigParser._port_value(data.get('port', 0))
        uuid_value = data.get('id', '')
        uuid = uuid_value.strip() if isinstance(uuid_value, str) else ''
        if not server or not port or not uuid:
            return None, "invalid_vmess_endpoint"

        try:
            alter_id = int(data.get('aid', 0) or 0)
        except (TypeError, ValueError):
            return None, "invalid_vmess_alter_id"
        if alter_id < 0:
            return None, "invalid_vmess_alter_id"

        network = ConfigParser._normalize_network(
            str(data.get('net', 'tcp') or 'tcp')
        )
        if network is None:
            return None, "unsupported_network"

        tls_value = str(data.get('tls', '') or '').lower()
        security = 'tls' if tls_value in ('tls', '1', 'true') else 'none'

        name_value = data.get('ps')
        name = (
            name_value.strip()
            if isinstance(name_value, str) and name_value.strip()
            else f"vmess_{server}"
        )
        host = str(data.get('host', '') or '').strip()
        sni_value = str(data.get('sni', '') or '').strip()
        return ProxyConfig(
            protocol='vmess',
            name=name,
            server=server,
            port=port,
            raw_config=url,
            uuid=uuid,
            alter_id=alter_id,
            network=network,
            security=security,
            path=str(data.get('path', '') or ''),
            host=host,
            sni=sni_value or host,
            tls=security == 'tls',
            alpn=str(data.get('alpn', '') or '').strip() or None,
            fp=str(data.get('fp', '') or '').strip() or None,
            header_type=str(data.get('type', '') or '').strip().lower() or None,
            service_name=str(data.get('serviceName', '') or '').strip() or None,
            vmess_security=str(data.get('scy', '') or '').strip() or None,
        ), ""

    @staticmethod
    def _parse_ss(url: str) -> Tuple[Optional[ProxyConfig], str]:
        payload = url[5:]
        payload, _, fragment = payload.partition('#')
        payload, _, _ = payload.partition('?')

        name = urllib.parse.unquote(fragment) if fragment else ''
        credentials = payload
        server = None
        port = None

        if '@' in payload:
            credentials, endpoint = payload.rsplit('@', 1)
            endpoint_parsed = urllib.parse.urlsplit(f'//{endpoint}')
            server = ConfigParser._clean_host(endpoint_parsed.hostname)
            try:
                parsed_port = endpoint_parsed.port
            except ValueError:
                parsed_port = None
            port = ConfigParser._port_value(parsed_port or _DEFAULT_PORTS['ss'])

        method, password = ConfigParser._parse_ss_credentials(credentials)
        if not method or password is None:
            return None, "invalid_ss_credentials"

        if not server or not port:
            try:
                decoded_payload = ConfigParser._decode_base64(credentials)
                if '@' in decoded_payload:
                    credentials, endpoint = decoded_payload.rsplit('@', 1)
                    endpoint_parsed = urllib.parse.urlsplit(f'//{endpoint}')
                    server = ConfigParser._clean_host(endpoint_parsed.hostname)
                    try:
                        parsed_port = endpoint_parsed.port
                    except ValueError:
                        parsed_port = None
                    port = ConfigParser._port_value(parsed_port or _DEFAULT_PORTS['ss'])
                    method, password = ConfigParser._parse_ss_credentials(credentials)
            except (ValueError, UnicodeError, binascii.Error):
                pass

        if not server or not port:
            return None, "invalid_ss_endpoint"

        if not name:
            name = f"ss_{server}"

        return ProxyConfig(
            protocol='ss',
            name=name,
            server=server,
            port=port,
            raw_config=url,
            method=method or 'aes-256-gcm',
            password=password or '',
            security='none',
        ), ""

    @staticmethod
    def _parse_ss_credentials(credentials: str) -> Tuple[Optional[str], Optional[str]]:
        user_info = urllib.parse.unquote(credentials)
        if ':' in user_info:
            method, password = user_info.split(':', 1)
            if method and password:
                return method, password

        try:
            decoded = ConfigParser._decode_base64(user_info)
            if ':' in decoded:
                method, password = decoded.split(':', 1)
                if method and password:
                    return method, password
        except (ValueError, binascii.Error, UnicodeError):
            pass

        return None, None

    @staticmethod
    def _parse_trojan(url: str) -> Tuple[Optional[ProxyConfig], str]:
        parsed = urllib.parse.urlparse(url)
        password = urllib.parse.unquote(parsed.username or '')
        server = ConfigParser._clean_host(parsed.hostname)
        port = ConfigParser._resolve_port(parsed, 'trojan')
        if not password or not server or not port:
            return None, "invalid_trojan_endpoint"

        params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        security = ConfigParser._normalize_security(
            ConfigParser._first(params, 'security', 'tls'), 'trojan'
        )
        network = ConfigParser._normalize_network(
            ConfigParser._first(params, 'type', 'tcp')
        )
        if security is None:
            return None, "unsupported_security"
        if network is None:
            return None, "unsupported_network"

        name = urllib.parse.unquote(parsed.fragment) if parsed.fragment else f"trojan_{server}"
        return ProxyConfig(
            protocol='trojan',
            name=name,
            server=server,
            port=port,
            raw_config=url,
            password=password,
            network=network,
            security=security,
            path=ConfigParser._first(params, 'path'),
            host=ConfigParser._first(params, 'host').strip(),
            sni=(
                ConfigParser._first(params, 'sni').strip()
                or ConfigParser._first(params, 'peer').strip()
            ),
            flow=ConfigParser._first(params, 'flow').strip() or None,
            pbk=ConfigParser._first(params, 'pbk').strip() or None,
            sid=ConfigParser._first(params, 'sid').strip() or None,
            fp=ConfigParser._first(params, 'fp').strip() or None,
            alpn=ConfigParser._first(params, 'alpn').strip() or None,
            header_type=ConfigParser._first(params, 'headerType').strip().lower() or None,
            service_name=(
                ConfigParser._first(params, 'serviceName').strip()
                or ConfigParser._first(params, 'service_name').strip()
                or None
            ),
            mode=ConfigParser._first(params, 'mode').strip().lower() or None,
            spider_x=(
                ConfigParser._first(params, 'spx').strip()
                or ConfigParser._first(params, 'spiderX').strip()
                or None
            ),
            tls=security in ('tls', 'xtls', 'reality'),
        ), ""

    @staticmethod
    def is_config_line(line: str) -> bool:
        line = line.strip().lower()
        return any(line.startswith(prefix) for prefix in _PROTOCOL_PREFIXES)
