"""Regression tests for the built-in Clash/Mihomo dns and sniffer payload.

The EXPECTED_* values below are the payloads rendered by the pre-change code and
are kept as literals on purpose: importing the old implementation would let a
regression hide itself. sing-box and Shadowrocket output must stay byte-identical.
"""
import base64
import copy
import json
import unittest

import yaml

from spark.core import clash_config, shadowrocket_uris, singbox_config, subscription
from tests.helpers import fixture

EXPECTED_SINGBOX = {'log': {'level': 'warn'},
 'inbounds': [{'type': 'mixed', 'tag': 'local', 'listen': '127.0.0.1', 'listen_port': 2080}],
 'outbounds': [{'type': 'selector',
                'tag': 'proxy',
                'outbounds': ['auto',
                              'TEST | vless | 推荐·TCP | vless',
                              'TEST | anytls | 推荐·TCP | anytls',
                              'TEST | hysteria2 | 需UDP | hysteria2',
                              'TEST | tuic | 需UDP | tuic']},
               {'type': 'urltest',
                'tag': 'auto',
                'outbounds': ['TEST | vless | 推荐·TCP | vless',
                              'TEST | anytls | 推荐·TCP | anytls',
                              'TEST | hysteria2 | 需UDP | hysteria2',
                              'TEST | tuic | 需UDP | tuic'],
                'url': 'https://www.gstatic.com/generate_204',
                'interval': '5m'},
               {'type': 'vless',
                'tag': 'TEST | vless | 推荐·TCP | vless',
                'server': '192.0.2.1',
                'server_port': 24443,
                'uuid': '00000000-0000-4000-8000-000000000001',
                'tls': {'enabled': True,
                        'server_name': 'example.com',
                        'utls': {'enabled': True, 'fingerprint': 'chrome'},
                        'reality': {'enabled': True,
                                    'public_key': 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB',
                                    'short_id': '0123456789abcdef'}},
                'flow': 'xtls-rprx-vision'},
               {'type': 'anytls',
                'tag': 'TEST | anytls | 推荐·TCP | anytls',
                'server': '192.0.2.1',
                'server_port': 24444,
                'password': 'TEST_ONLY_NOT_A_DEPLOYMENT_PASSWORD',
                'tls': {'enabled': True, 'server_name': '192.0.2.1'}},
               {'type': 'hysteria2',
                'tag': 'TEST | hysteria2 | 需UDP | hysteria2',
                'server': '192.0.2.1',
                'server_port': 24445,
                'password': 'TEST_ONLY_NOT_A_DEPLOYMENT_PASSWORD',
                'tls': {'enabled': True, 'server_name': '192.0.2.1', 'alpn': ['h3']}},
               {'type': 'tuic',
                'tag': 'TEST | tuic | 需UDP | tuic',
                'server': '192.0.2.1',
                'server_port': 24446,
                'uuid': '00000000-0000-4000-8000-000000000001',
                'password': 'TEST_ONLY_NOT_A_DEPLOYMENT_PASSWORD',
                'tls': {'enabled': True, 'server_name': '192.0.2.1', 'alpn': ['h3']},
                'congestion_control': 'bbr'}],
 'route': {'final': 'proxy'}}

EXPECTED_SHADOWROCKET = ('vless://00000000-0000-4000-8000-000000000001@192.0.2.1:24443?sni=example.com&encryption=none&security=reality&type=tcp&flow=xtls-rprx-vision&fp=chrome&pbk=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB&sid=0123456789abcdef#TEST%20%7C%20vless%20%7C%20%E6%8E%A8%E8%8D%90%C2%B7TCP%20%7C%20vless\n'
 'anytls://TEST_ONLY_NOT_A_DEPLOYMENT_PASSWORD@192.0.2.1:24444?sni=192.0.2.1#TEST%20%7C%20anytls%20%7C%20%E6%8E%A8%E8%8D%90%C2%B7TCP%20%7C%20anytls\n'
 'hysteria2://TEST_ONLY_NOT_A_DEPLOYMENT_PASSWORD@192.0.2.1:24445?sni=192.0.2.1&alpn=h3#TEST%20%7C%20hysteria2%20%7C%20%E9%9C%80UDP%20%7C%20hysteria2\n'
 'tuic://00000000-0000-4000-8000-000000000001:TEST_ONLY_NOT_A_DEPLOYMENT_PASSWORD@192.0.2.1:24446?sni=192.0.2.1&alpn=h3&congestion_control=bbr&udp_relay_mode=native#TEST%20%7C%20tuic%20%7C%20%E9%9C%80UDP%20%7C%20tuic\n')

EXPECTED_CLASH_PROXIES = [{'name': 'TEST | vless | 推荐·TCP | vless',
  'type': 'vless',
  'server': '192.0.2.1',
  'port': 24443,
  'udp': True,
  'uuid': '00000000-0000-4000-8000-000000000001',
  'tls': True,
  'flow': 'xtls-rprx-vision',
  'servername': 'example.com',
  'client-fingerprint': 'chrome',
  'reality-opts': {'public-key': 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB',
                   'short-id': '0123456789abcdef'}},
 {'name': 'TEST | anytls | 推荐·TCP | anytls',
  'type': 'anytls',
  'server': '192.0.2.1',
  'port': 24444,
  'udp': True,
  'password': 'TEST_ONLY_NOT_A_DEPLOYMENT_PASSWORD',
  'sni': '192.0.2.1',
  'skip-cert-verify': False},
 {'name': 'TEST | hysteria2 | 需UDP | hysteria2',
  'type': 'hysteria2',
  'server': '192.0.2.1',
  'port': 24445,
  'udp': True,
  'password': 'TEST_ONLY_NOT_A_DEPLOYMENT_PASSWORD',
  'sni': '192.0.2.1',
  'skip-cert-verify': False,
  'alpn': ['h3']},
 {'name': 'TEST | tuic | 需UDP | tuic',
  'type': 'tuic',
  'server': '192.0.2.1',
  'port': 24446,
  'udp': True,
  'uuid': '00000000-0000-4000-8000-000000000001',
  'password': 'TEST_ONLY_NOT_A_DEPLOYMENT_PASSWORD',
  'sni': '192.0.2.1',
  'skip-cert-verify': False,
  'alpn': ['h3'],
  'congestion-controller': 'bbr'}]

EXPECTED_CLASH_PROXY_GROUPS = [{'name': 'Proxy',
  'type': 'select',
  'proxies': ['Auto',
              'TEST | vless | 推荐·TCP | vless',
              'TEST | anytls | 推荐·TCP | anytls',
              'TEST | hysteria2 | 需UDP | hysteria2',
              'TEST | tuic | 需UDP | tuic']},
 {'name': 'Auto',
  'type': 'url-test',
  'proxies': ['TEST | vless | 推荐·TCP | vless',
              'TEST | anytls | 推荐·TCP | anytls',
              'TEST | hysteria2 | 需UDP | hysteria2',
              'TEST | tuic | 需UDP | tuic'],
  'url': 'https://www.gstatic.com/generate_204',
  'interval': 300}]

EXPECTED_CLASH_RULES = ['MATCH,Proxy']

CLASH_TOP_LEVEL_KEYS = {"mixed-port", "allow-lan", "mode", "log-level", "dns",
                        "sniffer", "proxies", "proxy-groups", "rules"}


class ClashPayloadTests(unittest.TestCase):
    def setUp(self):
        self.m = fixture()

    def test_dns_is_fake_ip_with_public_resolvers(self):
        dns = clash_config(self.m)["dns"]
        self.assertIs(dns["enable"], True)
        self.assertIs(dns["ipv6"], False)
        self.assertEqual(dns["enhanced-mode"], "fake-ip")
        self.assertEqual(dns["fake-ip-range"], "198.18.0.1/16")
        self.assertEqual(dns["default-nameserver"], ["tls://223.5.5.5"])
        self.assertEqual(dns["nameserver"], ["https://doh.pub/dns-query"])
        self.assertEqual(dns["proxy-server-nameserver"], ["https://doh.pub/dns-query"])
        self.assertEqual(dns["nameserver-policy"], {"geosite:cn": "https://doh.pub/dns-query"})
        self.assertEqual(dns["fallback"], ["https://dns.google/dns-query"])
        self.assertEqual(dns["fallback-filter"]["geoip"], True)
        self.assertEqual(dns["fallback-filter"]["geoip-code"], "CN")
        self.assertEqual(dns["fallback-filter"]["ipcidr"], ["240.0.0.0/4", "0.0.0.0/32"])
        self.assertIn("+.google.com", dns["fallback-filter"]["domain"])
        self.assertIn("+.youtube.com", dns["fallback-filter"]["domain"])
        # mihomo requires plain IPs (optionally with a tls:// scheme) here.
        for entry in dns["default-nameserver"]:
            self.assertRegex(entry, r"^tls://(?:\d{1,3}\.){3}\d{1,3}$")

    def test_fake_ip_filter_excludes_local_names_without_disabling_fake_ip(self):
        filters = clash_config(self.m)["dns"]["fake-ip-filter"]
        for pattern in ("*.lan", "*.local", "+.local", "localhost.ptlogin2.qq.com",
                        "+.msftconnecttest.com", "+.msftncsi.com"):
            self.assertIn(pattern, filters)
        self.assertNotIn("*", filters)

    def test_sniffer_enables_http_tls_quic(self):
        sniffer = clash_config(self.m)["sniffer"]
        self.assertIs(sniffer["enable"], True)
        self.assertIs(sniffer["parse-pure-ip"], True)
        self.assertIs(sniffer["force-dns-mapping"], True)
        self.assertIs(sniffer["override-destination"], True)
        self.assertEqual(sniffer["sniff"]["HTTP"], {"ports": [80, "8080-8880"]})
        self.assertEqual(sniffer["sniff"]["TLS"], {"ports": [443, 8443]})
        self.assertEqual(sniffer["sniff"]["QUIC"], {"ports": [443, 8443]})

    def test_clash_payload_parses_and_is_idempotent(self):
        first, content_type = subscription(self.m, "clash")
        second, _ = subscription(copy.deepcopy(self.m), "clash")
        self.assertEqual(content_type, "text/yaml; charset=utf-8")
        self.assertEqual(first, second)
        payload = yaml.safe_load(first)
        self.assertEqual(set(payload), CLASH_TOP_LEVEL_KEYS)
        self.assertIs(payload["dns"]["enable"], True)
        self.assertIs(payload["sniffer"]["enable"], True)
        # The port range must survive a YAML round-trip as a string, not a number.
        self.assertEqual(payload["sniffer"]["sniff"]["HTTP"]["ports"], [80, "8080-8880"])
        self.assertEqual(payload["dns"]["default-nameserver"], ["tls://223.5.5.5"])
        self.assertEqual(payload["dns"]["nameserver-policy"]["geosite:cn"], "https://doh.pub/dns-query")

    def test_clash_payload_has_no_secrets_or_insecure_tls(self):
        data, _ = subscription(self.m, "clash")
        self.assertNotIn(b"skip-cert-verify: true", data)
        self.assertNotIn(self.m["subscription_token"].encode(), data)
        self.assertNotIn(self.m["nodes"][0]["reality_config"]["private_key"].encode(), data)

    def test_dns_and_sniffer_mutations_do_not_leak_between_renders(self):
        payload = clash_config(self.m)
        payload["dns"]["nameserver"].append("https://203.0.113.10/dns-query")
        payload["sniffer"]["sniff"].pop("QUIC")
        self.assertEqual(clash_config(self.m)["dns"]["nameserver"], ["https://doh.pub/dns-query"])
        self.assertIn("QUIC", clash_config(self.m)["sniffer"]["sniff"])

    def test_clash_nodes_groups_and_rules_unchanged(self):
        payload = clash_config(self.m)
        self.assertEqual(payload["proxies"], EXPECTED_CLASH_PROXIES)
        self.assertEqual(payload["proxy-groups"], EXPECTED_CLASH_PROXY_GROUPS)
        self.assertEqual(payload["rules"], EXPECTED_CLASH_RULES)

    def test_singbox_payload_is_byte_identical_to_baseline(self):
        self.assertEqual(singbox_config(self.m), EXPECTED_SINGBOX)
        data, content_type = subscription(self.m, "singbox")
        self.assertEqual(content_type, "application/json")
        self.assertEqual(data, json.dumps(EXPECTED_SINGBOX, ensure_ascii=False, indent=2).encode())

    def test_shadowrocket_payload_is_byte_identical_to_baseline(self):
        self.assertEqual(shadowrocket_uris(self.m), EXPECTED_SHADOWROCKET)
        data, content_type = subscription(self.m, "shadowrocket")
        self.assertEqual(content_type, "text/plain; charset=utf-8")
        self.assertEqual(data, base64.b64encode(EXPECTED_SHADOWROCKET.encode()))


if __name__ == "__main__":
    unittest.main()
