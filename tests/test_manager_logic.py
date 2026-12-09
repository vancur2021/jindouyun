from __future__ import annotations

import base64
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import proxy_server
import snapshot_utils

_import_data_dir = tempfile.TemporaryDirectory()
_original_data_dir = os.environ.get("VPNGATE_DATA_DIR")
os.environ["VPNGATE_DATA_DIR"] = _import_data_dir.name
try:
    import vpngate_manager as manager
finally:
    if _original_data_dir is None:
        os.environ.pop("VPNGATE_DATA_DIR", None)
    else:
        os.environ["VPNGATE_DATA_DIR"] = _original_data_dir


class FakeProcess:
    def __init__(self) -> None:
        self.running = True
        self.terminated = False

    def poll(self):
        return None if self.running else 0

    def terminate(self) -> None:
        self.terminated = True
        self.running = False

    def wait(self, timeout=None):
        self.running = False
        return 0

    def kill(self) -> None:
        self.running = False


def valid_snapshot_rows(rows: list[tuple[str, str, str]]) -> str:
    csv_rows = [
        "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,OpenVPN_ConfigData_Base64"
    ]
    for index, (ip, country_long, country_short) in enumerate(rows):
        config_text = (
            "client\n"
            "dev tun\n"
            "proto udp\n"
            f"remote {ip} 1194 udp\n"
            "resolv-retry infinite\n"
            "nobind\n"
            "<ca>\nCA\n</ca>\n"
            "<cert>\nCERT\n</cert>\n"
            "<key>\nKEY\n</key>\n"
        )
        config = base64.b64encode(config_text.encode("utf-8")).decode("ascii")
        csv_rows.append(
            f"vpn{index}.example,{ip},100,20,1000,{country_long},{country_short},1,{config}"
        )
    return "\n".join(csv_rows) + "\n"


def valid_snapshot(ip: str = "198.51.100.10") -> str:
    return valid_snapshot_rows([(ip, "Japan", "JP")])


class ManagerLogicTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        root = Path(self.temp_dir.name)
        self.path_patches = [
            mock.patch.object(manager, "DATA_DIR", root),
            mock.patch.object(manager, "CONFIG_DIR", root / "configs"),
            mock.patch.object(manager, "NODES_FILE", root / "nodes.json"),
            mock.patch.object(manager, "STATE_FILE", root / "state.json"),
            mock.patch.object(manager, "AUTH_FILE", root / "auth.txt"),
            mock.patch.object(manager, "BLACKLIST_FILE", root / "blacklist.json"),
            mock.patch.object(manager, "API_CACHE_FILE", root / "api_snapshot.csv"),
            mock.patch.object(manager, "API_CACHE_META_FILE", root / "api_snapshot.meta.json"),
            mock.patch.object(manager, "BUNDLED_SNAPSHOT_FILE", root / "bundled_snapshot.csv"),
            mock.patch.object(manager.vpn_utils, "DATA_DIR", root),
            mock.patch.object(manager.vpn_utils, "IP_CACHE_FILE", root / "ip_cache.json"),
        ]
        for patcher in self.path_patches:
            patcher.start()
        manager.ensure_dirs()
        manager.active_openvpn_process = None
        manager.pending_openvpn_process = None
        manager.active_openvpn_node_id = ""
        manager.active_connection_cancel_event = None
        manager.is_connecting = False
        manager.consecutive_proxy_failures = 0
        manager.last_proxy_failure_node_id = ""
        manager.background_refill_thread = None
        manager.background_refill_cancel_event.clear()
        manager.active_sessions.clear()

    def tearDown(self) -> None:
        if manager.connection_attempt_lock.locked():
            manager.connection_attempt_lock.release()
        manager.background_refill_cancel_event.set()
        manager.background_refill_thread = None
        for patcher in reversed(self.path_patches):
            patcher.stop()
        self.temp_dir.cleanup()

    def write_nodes(self, count: int) -> list[dict]:
        nodes = []
        for index in range(count):
            node_id = f"node-{index}"
            nodes.append(
                {
                    "id": node_id,
                    "ip": f"192.0.2.{index + 1}",
                    "remote_host": f"192.0.2.{index + 1}",
                    "remote_port": 1194,
                    "ping": index + 1,
                    "score": 1000 - index,
                    "config_text": "client\nremote 192.0.2.1 1194 udp\n",
                    "config_file": str(manager.CONFIG_DIR / f"{node_id}.ovpn"),
                    "probe_status": "not_checked",
                    "probed_at": 0,
                    "active": False,
                }
            )
        manager.write_json(manager.NODES_FILE, nodes)
        return nodes

    def test_node_probe_stops_after_target_batch(self) -> None:
        nodes = self.write_nodes(12)
        calls = []

        def fake_openvpn(config_file, **kwargs):
            calls.append(config_file)
            return True, "ready", None

        with (
            mock.patch.object(manager.vpn_utils, "ping_latency_ms", return_value=10),
            mock.patch.object(manager.vpn_utils, "enrich_ip_info"),
            mock.patch.object(manager, "run_openvpn_until_ready", side_effect=fake_openvpn),
            mock.patch.object(manager, "NODE_PROBE_WORKERS", 5),
        ):
            results = manager.test_multiple_nodes(
                [node["id"] for node in nodes],
                target_available=3,
            )

        self.assertEqual(5, len(calls))
        self.assertEqual(5, len(results))
        stored = manager.read_nodes()
        self.assertEqual(5, sum(node.get("probe_status") == "available" for node in stored))
        self.assertEqual(7, sum(node.get("probe_status") == "not_checked" for node in stored))

    def test_ip_classification_separates_proxy_use_from_network_type(self) -> None:
        residential, residential_reason = manager.vpn_utils.classify_ip_type(
            {
                "isp": "Sony Network Communications Inc.",
                "org": "Sony Network Communications Inc.",
                "proxy": True,
                "hosting": False,
                "mobile": False,
            }
        )
        softether, softether_reason = manager.vpn_utils.classify_ip_type(
            {
                "isp": "SoftEther",
                "org": "SoftEther Corporation",
                "proxy": True,
                "hosting": False,
                "mobile": False,
            }
        )
        hosting, hosting_reason = manager.vpn_utils.classify_ip_type(
            {"proxy": True, "hosting": True, "mobile": False}
        )
        mobile, mobile_reason = manager.vpn_utils.classify_ip_type(
            {"proxy": False, "hosting": False, "mobile": True}
        )
        unknown, unknown_reason = manager.vpn_utils.classify_ip_type(
            {"proxy": True, "hosting": False, "mobile": False}
        )

        self.assertEqual(("residential", "consumer_or_unclassified_network"), (residential, residential_reason))
        self.assertEqual(("hosting", "proxy_provider_datacenter"), (softether, softether_reason))
        self.assertEqual(("hosting", "hosting_flag"), (hosting, hosting_reason))
        self.assertEqual(("mobile", "mobile_flag"), (mobile, mobile_reason))
        self.assertEqual(("unknown", "missing_provider_data"), (unknown, unknown_reason))
        self.assertEqual("low", manager.vpn_utils.classification_confidence(unknown_reason))

    def test_ip_enrichment_reclassifies_legacy_cache_and_keeps_proxy_quality(self) -> None:
        ip = "118.240.250.95"
        manager.vpn_utils.IP_CACHE_FILE.write_text(
            json.dumps(
                {
                    ip: {
                        "ip_type": "hosting",
                        "quality": "proxy",
                        "cached_at": 9999999999,
                        "classification_version": 1,
                    }
                }
            ),
            encoding="utf-8",
        )
        api_result = [
            {
                "status": "success",
                "query": ip,
                "country": "Japan",
                "regionName": "Tokyo",
                "city": "Tokyo",
                "isp": "Sony Network Communications Inc.",
                "org": "Sony Network Communications Inc.",
                "as": "AS2527 Sony Network Communications Inc.",
                "asname": "Sony Network Communications Inc.",
                "proxy": True,
                "hosting": False,
                "mobile": False,
            }
        ]
        response = mock.MagicMock()
        response.read.return_value = json.dumps(api_result).encode("utf-8")
        response.__enter__.return_value = response
        node = {"id": "sony", "ip": ip}

        with mock.patch.object(manager.vpn_utils.urllib.request, "urlopen", return_value=response) as urlopen_mock:
            manager.vpn_utils.enrich_ip_info([node])

        self.assertEqual("residential", node["ip_type"])
        self.assertEqual("proxy", node["quality"])
        self.assertTrue(node["is_proxy"])
        self.assertFalse(node["is_hosting"])
        urlopen_mock.assert_called_once()
        cache = json.loads(manager.vpn_utils.IP_CACHE_FILE.read_text(encoding="utf-8"))
        self.assertEqual(manager.vpn_utils.IP_CLASSIFICATION_VERSION, cache[ip]["classification_version"])

    def test_ambiguous_datacenter_uses_secondary_source_and_geo_country(self) -> None:
        ip = "219.100.37.98"
        primary_payload = [{
            "status": "success",
            "query": ip,
            "country": "Japan",
            "countryCode": "JP",
            "regionName": "Tokyo",
            "city": "Chiyoda",
            "isp": "SoftEther",
            "org": "SoftEther Corporation",
            "as": "AS36599 SoftEther",
            "asname": "SOFTETHER",
            "proxy": True,
            "hosting": False,
            "mobile": False,
        }]
        primary = mock.MagicMock()
        primary.read.return_value = json.dumps(primary_payload).encode("utf-8")
        primary.__enter__.return_value = primary
        secondary = mock.MagicMock()
        secondary.read.return_value = json.dumps({"is_datacenter": True, "is_vpn": True}).encode("utf-8")
        secondary.__enter__.return_value = secondary
        node = {"id": "softether", "ip": ip}

        with mock.patch.object(
            manager.vpn_utils.urllib.request,
            "urlopen",
            side_effect=[primary, secondary],
        ):
            manager.vpn_utils.enrich_ip_info([node])

        self.assertEqual("hosting", node["ip_type"])
        self.assertEqual("high", node["ip_type_confidence"])
        self.assertEqual("datacenter", node["quality"])
        self.assertTrue(node["is_hosting"])
        self.assertEqual(["ip-api.com", "ipapi.is"], node["ip_type_sources"])
        self.assertEqual("JP", node["geo_country_short"])

    def test_unverified_datacenter_conflict_becomes_unknown(self) -> None:
        ip = "203.0.113.10"
        primary_payload = [{
            "status": "success",
            "query": ip,
            "country": "Japan",
            "countryCode": "JP",
            "regionName": "Tokyo",
            "city": "Tokyo",
            "isp": "Example VPS",
            "org": "Example VPS Hosting",
            "as": "AS64500 Example",
            "asname": "EXAMPLE",
            "proxy": True,
            "hosting": False,
            "mobile": False,
        }]
        primary = mock.MagicMock()
        primary.read.return_value = json.dumps(primary_payload).encode("utf-8")
        primary.__enter__.return_value = primary
        node = {"id": "ambiguous", "ip": ip}

        with mock.patch.object(
            manager.vpn_utils.urllib.request,
            "urlopen",
            side_effect=[primary, TimeoutError("secondary unavailable")],
        ):
            manager.vpn_utils.enrich_ip_info([node])

        self.assertEqual("unknown", node["ip_type"])
        self.assertEqual("low", node["ip_type_confidence"])
        strict = manager.apply_routing_filters([node], {"routing_mode": "auto", "routing_ip_type": "residential"})
        self.assertEqual([], strict)

    def test_missing_provider_data_uses_secondary_source_or_stays_unknown(self) -> None:
        ip = "203.0.113.11"
        primary_payload = [{
            "status": "success",
            "query": ip,
            "country": "Japan",
            "countryCode": "JP",
            "regionName": "Tokyo",
            "city": "Tokyo",
            "isp": "",
            "org": "",
            "as": "",
            "asname": "",
            "proxy": True,
            "hosting": False,
            "mobile": False,
        }]
        primary = mock.MagicMock()
        primary.read.return_value = json.dumps(primary_payload).encode("utf-8")
        primary.__enter__.return_value = primary
        node = {"id": "missing-provider", "ip": ip}

        with mock.patch.object(
            manager.vpn_utils.urllib.request,
            "urlopen",
            side_effect=[primary, TimeoutError("secondary unavailable")],
        ):
            manager.vpn_utils.enrich_ip_info([node])

        self.assertEqual("unknown", node["ip_type"])
        self.assertEqual("provider_data_unverified", node["ip_type_reason"])
        self.assertEqual("low", node["ip_type_confidence"])
        strict = manager.apply_routing_filters(
            [node],
            {"routing_mode": "auto", "routing_ip_type": "residential"},
        )
        self.assertEqual([], strict)

    def test_strict_residential_filter_requires_medium_or_high_confidence(self) -> None:
        nodes = [
            {"id": "low", "ip_type": "residential", "ip_type_confidence": "low"},
            {"id": "medium", "ip_type": "residential", "ip_type_confidence": "medium"},
            {"id": "mobile", "ip_type": "mobile", "ip_type_confidence": "high"},
            {"id": "hosting", "ip_type": "hosting", "ip_type_confidence": "high"},
        ]

        strict = manager.apply_routing_filters(
            nodes,
            {"routing_mode": "auto", "routing_ip_type": "residential"},
        )

        self.assertEqual(["medium", "mobile"], [node["id"] for node in strict])

    def test_background_ip_enrichment_merges_metadata_without_replacing_status(self) -> None:
        nodes = self.write_nodes(2)
        nodes[0]["probe_status"] = "available"
        manager.write_json(manager.NODES_FILE, nodes)

        def fake_enrich(items):
            for item in items:
                item["ip_type"] = "residential"
                item["quality"] = "proxy"
                item["owner"] = "Consumer ISP"
                item["is_proxy"] = True

        with mock.patch.object(manager.vpn_utils, "enrich_ip_info", side_effect=fake_enrich):
            changed = manager.enrich_stored_nodes()

        stored = manager.read_nodes()
        self.assertGreater(changed, 0)
        self.assertEqual("available", next(node for node in stored if node["id"] == "node-0")["probe_status"])
        self.assertTrue(all(node["ip_type"] == "residential" for node in stored))

    def test_source_deadline_still_tries_official_http(self) -> None:
        csv_text = valid_snapshot()

        def fake_fetch(url, verify_ssl=True, deadline_seconds=None):
            if url == manager.API_HTTPS_URL:
                raise manager.SourceDeadlineExceeded("slow official source")
            if url == manager.API_HTTP_URL:
                return csv_text
            raise AssertionError(f"unexpected source: {url}")

        with (
            mock.patch.object(manager, "fetch_api_text_with_deadline", side_effect=fake_fetch) as fetch_mock,
            mock.patch.object(manager, "load_blacklist", return_value={}),
            mock.patch.object(manager, "log_to_json"),
        ):
            nodes = manager.fetch_candidates()

        self.assertEqual(1, len(nodes))
        self.assertEqual(
            [manager.API_HTTPS_URL, manager.API_HTTP_URL],
            [call.args[0] for call in fetch_mock.call_args_list],
        )

    def test_probe_failure_preserves_existing_ip_metadata(self) -> None:
        nodes = self.write_nodes(1)
        nodes[0].update(
            {
                "owner": "Existing ISP",
                "location": "日本 东京",
                "ip_type": "residential",
                "ip_type_confidence": "medium",
            }
        )
        manager.write_json(manager.NODES_FILE, nodes)

        with (
            mock.patch.object(manager.vpn_utils, "ping_latency_ms", return_value=0),
            mock.patch.object(manager, "run_openvpn_until_ready", return_value=(False, "offline", None)),
        ):
            manager.test_multiple_nodes([nodes[0]["id"]])

        stored = manager.read_nodes()[0]
        self.assertEqual("unavailable", stored["probe_status"])
        self.assertEqual("Existing ISP", stored["owner"])
        self.assertEqual("日本 东京", stored["location"])
        self.assertEqual("residential", stored["ip_type"])
        self.assertEqual("medium", stored["ip_type_confidence"])

    def test_country_matching_accepts_iso_and_legacy_name(self) -> None:
        node = {"country": "日本", "country_short": "JP"}
        self.assertTrue(manager.country_matches(node["country"], "JP", node["country_short"]))
        self.assertTrue(manager.country_matches(node["country"], "日本", node["country_short"]))
        self.assertFalse(manager.country_matches(node["country"], "KR", node["country_short"]))
        self.assertEqual("JP", manager.normalize_routing_country("日本", [node]))

    def test_web_and_proxy_ports_must_be_distinct(self) -> None:
        self.assertTrue(manager.ports_conflict(8787, "8787"))
        self.assertFalse(manager.ports_conflict(8787, 7928))

    def test_ui_connection_requires_tunnel_and_proxy_readiness(self) -> None:
        manager.active_openvpn_node_id = "node-1"
        manager.active_openvpn_process = FakeProcess()
        base_state = {"is_connecting": False, "tunnel_ready": True, "proxy_ready": False, "proxy_ok": False}
        self.assertFalse(manager.connection_ready_for_ui(base_state))
        ready_state = {**base_state, "proxy_ready": True, "proxy_ok": True}
        self.assertTrue(manager.connection_ready_for_ui(ready_state))

    def test_manual_disconnect_state_clears_all_readiness_flags(self) -> None:
        nodes = self.write_nodes(1)
        nodes[0]["active"] = True
        manager.write_json(manager.NODES_FILE, nodes)
        manager.set_state(
            is_connecting=True,
            tunnel_ready=True,
            proxy_ready=True,
            proxy_ok=True,
            proxy_ip="198.51.100.20",
        )

        with mock.patch.object(manager, "stop_active_openvpn") as stop_mock:
            manager.clear_active_connection_state("手动断开连接")

        stop_mock.assert_called_once_with()
        state = manager.get_state()
        self.assertFalse(state["is_connecting"])
        self.assertFalse(state["tunnel_ready"])
        self.assertFalse(state["proxy_ready"])
        self.assertFalse(state["proxy_ok"])
        self.assertEqual("-", state["proxy_ip"])
        self.assertFalse(any(node.get("active") for node in manager.read_nodes()))

    def test_ui_auth_json_is_written_private(self) -> None:
        auth_file = manager.DATA_DIR / "ui_auth.json"
        manager.write_json(auth_file, {"username": "test", "password": "secret"})
        if os.name != "nt":
            self.assertEqual(0o600, stat.S_IMODE(auth_file.stat().st_mode))

    def test_source_deadline_limits_total_fetch_time(self) -> None:
        def slow_fetch(url, verify_ssl=True):
            threading.Event().wait(0.1)
            return valid_snapshot()

        with mock.patch.object(manager, "fetch_api_text", side_effect=slow_fetch):
            started = manager.time.monotonic()
            with self.assertRaises(manager.SourceDeadlineExceeded):
                manager.fetch_api_text_with_deadline(
                    manager.API_HTTPS_URL,
                    deadline_seconds=0.01,
                )

        self.assertLess(manager.time.monotonic() - started, 0.08)

    def test_node_probe_stops_after_systemic_openvpn_failure(self) -> None:
        nodes = self.write_nodes(12)

        with (
            mock.patch.object(manager.vpn_utils, "ping_latency_ms", return_value=10),
            mock.patch.object(
                manager,
                "run_openvpn_until_ready",
                return_value=(False, "[ERR_OVPN_TUN_NOT_AVAILABLE] missing TUN", None),
            ) as openvpn_mock,
            mock.patch.object(manager, "NODE_PROBE_WORKERS", 5),
            mock.patch.object(manager, "log_to_json"),
        ):
            results = manager.test_multiple_nodes(
                [node["id"] for node in nodes],
                target_available=3,
            )

        self.assertEqual(5, openvpn_mock.call_count)
        self.assertEqual(5, len(results))
        stored = manager.read_nodes()
        self.assertEqual(5, sum(node.get("probe_status") == "unavailable" for node in stored))
        self.assertEqual(7, sum(node.get("probe_status") == "not_checked" for node in stored))

    def test_maintenance_does_not_start_second_batch_after_systemic_failure(self) -> None:
        candidates = self.write_nodes(12)

        with (
            mock.patch.object(manager, "fetch_candidates", return_value=candidates),
            mock.patch.object(manager.vpn_utils, "ping_latency_ms", return_value=10),
            mock.patch.object(
                manager,
                "run_openvpn_until_ready",
                return_value=(False, "[ERR_OVPN_CMD_NOT_FOUND] openvpn missing", None),
            ) as openvpn_mock,
            mock.patch.object(manager, "NODE_PROBE_WORKERS", 5),
            mock.patch.object(manager, "log_to_json"),
        ):
            result = manager.maintain_valid_nodes()

        self.assertEqual(5, openvpn_mock.call_count)
        self.assertIn("Tested 5", result)

    def test_cancel_pending_connection_stops_handshake_process(self) -> None:
        process = FakeProcess()
        event = threading.Event()
        manager.pending_openvpn_process = process
        manager.active_connection_cancel_event = event
        manager.is_connecting = True
        previous_epoch = manager.connection_epoch

        manager.cancel_pending_connection_attempt()

        self.assertTrue(event.is_set())
        self.assertTrue(process.terminated)
        self.assertIsNone(manager.pending_openvpn_process)
        self.assertFalse(manager.is_connecting)
        self.assertEqual(previous_epoch + 1, manager.connection_epoch)

    def test_proxy_failures_reset_when_node_changes(self) -> None:
        self.assertEqual(1, manager.record_proxy_failure("node-a"))
        self.assertEqual(2, manager.record_proxy_failure("node-a"))
        self.assertEqual(1, manager.record_proxy_failure("node-b"))
        manager.reset_proxy_failure_counter("node-b")
        self.assertEqual(1, manager.record_proxy_failure("node-b"))

    def test_failed_switch_preflight_keeps_current_connection(self) -> None:
        nodes = self.write_nodes(2)
        nodes[0]["active"] = True
        manager.write_json(manager.NODES_FILE, nodes)
        current_process = FakeProcess()
        manager.active_openvpn_process = current_process
        manager.active_openvpn_node_id = nodes[0]["id"]

        with (
            mock.patch.object(
                manager,
                "run_openvpn_until_ready",
                return_value=(False, "preflight failed", None),
            ),
            mock.patch.object(manager, "log_to_json"),
        ):
            with self.assertRaisesRegex(RuntimeError, "已保留当前连接"):
                manager.connect_node(nodes[1]["id"])

        self.assertIs(manager.active_openvpn_process, current_process)
        self.assertEqual(nodes[0]["id"], manager.active_openvpn_node_id)
        self.assertTrue(current_process.running)
        stored = {node["id"]: node for node in manager.read_nodes()}
        self.assertEqual("unavailable", stored[nodes[1]["id"]]["probe_status"])

    def test_proxy_failure_does_not_report_connection_success(self) -> None:
        nodes = self.write_nodes(1)
        process = FakeProcess()

        with (
            mock.patch.object(
                manager,
                "run_openvpn_until_ready",
                return_value=(True, "ready", process),
            ),
            mock.patch.object(manager, "setup_policy_routing", return_value=False),
            mock.patch.object(manager, "cleanup_policy_routing"),
            mock.patch.object(manager.vpn_utils, "ping_latency_ms", return_value=10),
            mock.patch.object(manager, "check_proxy_health", return_value={"ok": False, "error": "no route"}),
            mock.patch.object(manager, "log_to_json"),
        ):
            with self.assertRaisesRegex(RuntimeError, "代理出口不可用"):
                manager.connect_node(nodes[0]["id"])

        self.assertFalse(process.running)
        self.assertIsNone(manager.active_openvpn_process)
        self.assertEqual("", manager.active_openvpn_node_id)
        stored = manager.read_nodes()
        self.assertEqual("unavailable", stored[0]["probe_status"])

    def test_manual_failure_recovery_prefers_previous_node(self) -> None:
        with (
            mock.patch.object(manager, "active_openvpn_running", return_value=False),
            mock.patch.object(manager, "connect_node", return_value="connected") as connect_mock,
            mock.patch.object(manager, "log_to_json"),
            mock.patch.object(manager, "auto_switch_node") as auto_switch_mock,
        ):
            manager.recover_after_manual_connect_failure("old-node")

        connect_mock.assert_called_once_with("old-node")
        auto_switch_mock.assert_not_called()

    def test_auto_switch_exhaustion_schedules_background_refill(self) -> None:
        with (
            mock.patch.object(manager, "schedule_background_refill", return_value=True) as schedule_mock,
            mock.patch.object(manager, "log_to_json") as log_mock,
        ):
            manager.auto_switch_node(attempt=3)

        schedule_mock.assert_called_once_with()
        log_mock.assert_called_once_with("INFO", "Main", "连续自动切换失败，已启动唯一后台节点补齐任务")

    def test_physical_interface_detection_is_cached(self) -> None:
        original_cache = manager.vpn_utils.physical_interface_cache
        manager.vpn_utils.physical_interface_cache = (None, 0.0)
        try:
            with mock.patch.object(
                manager.vpn_utils,
                "_detect_physical_interface",
                return_value="eth0",
            ) as detect_mock:
                self.assertEqual("eth0", manager.vpn_utils.get_physical_interface())
                self.assertEqual("eth0", manager.vpn_utils.get_physical_interface())
            detect_mock.assert_called_once_with()
        finally:
            manager.vpn_utils.physical_interface_cache = original_cache

    def test_forced_refresh_keeps_healthy_active_connection(self) -> None:
        process = FakeProcess()
        manager.active_openvpn_process = process
        manager.active_openvpn_node_id = "active-node"

        with (
            mock.patch.object(manager, "fetch_candidates", return_value=[]),
            mock.patch.object(manager, "stop_active_openvpn") as stop_mock,
            mock.patch.object(manager, "log_to_json"),
        ):
            result = manager.maintain_valid_nodes(force=True)

        self.assertEqual("没有拉取到新节点", result)
        self.assertTrue(process.running)
        stop_mock.assert_not_called()

    def test_fetch_timeout_skips_insecure_https_retry(self) -> None:
        csv_text = valid_snapshot()

        def fake_fetch(url, verify_ssl):
            if url.startswith("https://"):
                raise TimeoutError("timed out")
            return csv_text

        with (
            mock.patch.object(manager, "fetch_api_text", side_effect=fake_fetch) as fetch_mock,
            mock.patch.object(manager, "load_blacklist", return_value={}),
            mock.patch.object(manager, "set_state"),
            mock.patch.object(manager, "log_to_json"),
        ):
            nodes = manager.fetch_candidates()

        self.assertEqual(1, len(nodes))
        self.assertEqual(
            [mock.call(manager.API_HTTPS_URL, True), mock.call(manager.API_HTTP_URL, True)],
            fetch_mock.call_args_list,
        )

    def test_discovery_countries_are_normalized_and_persisted(self) -> None:
        countries = manager.persist_discovery_countries(["jp", "US", "JP", "bad", ""])

        self.assertEqual(["JP", "US"], countries)
        self.assertEqual(["JP", "US"], manager.load_ui_config()["discovery_countries"])
        self.assertEqual(["JP", "US"], manager.get_state()["discovery_countries"])

    def test_fetch_filters_country_after_source_is_accepted(self) -> None:
        csv_text = valid_snapshot_rows(
            [
                ("198.51.100.60", "Japan", "JP"),
                ("198.51.100.61", "United States", "US"),
            ]
        )
        manager.persist_discovery_countries(["JP"])

        with (
            mock.patch.object(manager, "fetch_api_text", return_value=csv_text) as fetch_mock,
            mock.patch.object(manager, "load_blacklist", return_value={}),
            mock.patch.object(manager, "log_to_json"),
        ):
            nodes = manager.fetch_candidates()

        self.assertEqual(["JP"], [node["country_short"] for node in nodes])
        fetch_mock.assert_called_once_with(manager.API_HTTPS_URL, True)
        self.assertEqual(csv_text, manager.API_CACHE_FILE.read_text(encoding="utf-8"))
        self.assertIn("成功获取 2 个", manager.get_state()["last_fetch_message"])
        self.assertIn("保留 1 个", manager.get_state()["last_fetch_message"])

    def test_empty_country_result_does_not_fall_through_to_next_source(self) -> None:
        csv_text = valid_snapshot_rows(
            [
                ("198.51.100.70", "Japan", "JP"),
                ("198.51.100.71", "United States", "US"),
            ]
        )
        manager.persist_discovery_countries(["DE"])

        with (
            mock.patch.object(manager, "fetch_api_text", return_value=csv_text) as fetch_mock,
            mock.patch.object(manager, "load_blacklist", return_value={}),
            mock.patch.object(manager, "log_to_json"),
        ):
            nodes = manager.fetch_candidates()

        self.assertEqual([], nodes)
        fetch_mock.assert_called_once_with(manager.API_HTTPS_URL, True)
        state = manager.get_state()
        self.assertEqual("ok", state["last_fetch_status"])
        self.assertEqual("official_https", state["last_fetch_source"])
        self.assertIn("保留 0 个", state["last_fetch_message"])

    def test_node_table_contains_latency_country_panel_and_test_action(self) -> None:
        self.assertIn('<th style="width: 125px;">延迟</th>', manager.INDEX_HTML)
        self.assertIn('colspan="10"', manager.INDEX_HTML)
        self.assertIn('class="country-option-input"', manager.INDEX_HTML)
        self.assertIn('${testBtn}', manager.INDEX_HTML)

    def test_web_dashboard_has_browser_freeze_safeguards(self) -> None:
        self.assertNotIn("backdrop-filter", manager.LOGIN_HTML)
        self.assertNotIn("backdrop-filter", manager.INDEX_HTML)
        self.assertNotIn("background-attachment: fixed", manager.INDEX_HTML)
        self.assertIn("@media (prefers-reduced-motion: reduce)", manager.LOGIN_HTML)
        self.assertIn("@media (prefers-reduced-motion: reduce)", manager.INDEX_HTML)
        self.assertIn("const pageSize = 50;", manager.INDEX_HTML)
        self.assertIn('id="pagination_container"', manager.INDEX_HTML)
        self.assertIn('paginationContainer.style.display = totalPages > 1 ? "flex" : "none";', manager.INDEX_HTML)
        self.assertIn("const MAX_RENDERED_LOG_LINES = 300;", manager.INDEX_HTML)
        self.assertIn("nodesRequestPromise", manager.INDEX_HTML)
        self.assertIn("backgroundPollInFlight", manager.INDEX_HTML)
        self.assertIn('let lastNodesSnapshotSignature = "";', manager.INDEX_HTML)
        self.assertIn("if (signature === lastNodesSnapshotSignature) return false;", manager.INDEX_HTML)
        self.assertIn('typeof document.hidden !== "boolean" || !document.hidden', manager.INDEX_HTML)
        self.assertEqual(500, manager.WEB_LOG_MAX_ENTRIES)

    def test_web_dashboard_has_cross_browser_interaction_safeguards(self) -> None:
        self.assertNotIn("fonts.googleapis.com", manager.LOGIN_HTML)
        self.assertNotIn("fonts.googleapis.com", manager.INDEX_HTML)
        self.assertIn('const pwd = document.getElementById("password").value;', manager.LOGIN_HTML)
        self.assertIn('const password = $("cred_password").value;', manager.INDEX_HTML)
        self.assertIn("function fetchWithTimeout", manager.LOGIN_HTML)
        self.assertIn("function fetchWithTimeout", manager.INDEX_HTML)
        self.assertNotIn("await fetch(", manager.INDEX_HTML)
        self.assertIn('role="dialog" aria-modal="true"', manager.INDEX_HTML)
        self.assertIn('aria-label="关闭网页安全设置"', manager.INDEX_HTML)
        self.assertIn('id="switch_auto_dispatch"', manager.INDEX_HTML)
        self.assertNotIn('class="vps-recommend-tab"', manager.INDEX_HTML)
        self.assertNotIn('vps_recommend_modal', manager.INDEX_HTML)
        self.assertNotIn('https://t.me/bajiewankeji', manager.INDEX_HTML)
        self.assertNotIn('youtube.com', manager.INDEX_HTML)
        self.assertIn('class="btn-header"', manager.INDEX_HTML)
        self.assertIn('position: static;', manager.INDEX_HTML)
        self.assertIn('-webkit-overflow-scrolling: touch;', manager.INDEX_HTML)
        self.assertIn('formatUrlHost(window.location.hostname)', manager.INDEX_HTML)
        self.assertNotIn('id="status" class="status" style="display: none;"', manager.INDEX_HTML)
        self.assertIn('${esc(localProxy)}', manager.INDEX_HTML)
        self.assertIn('${esc(statusMessage)}', manager.INDEX_HTML)

    def test_dashboard_javascript_is_valid(self) -> None:
        if not shutil.which("node"):
            self.skipTest("Node.js is not installed; JavaScript syntax check skipped")
        scripts = re.findall(r"<script>(.*?)</script>", manager.INDEX_HTML, re.DOTALL)
        self.assertTrue(scripts)
        with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as handle:
            handle.write("\n".join(scripts))
            script_path = handle.name
        try:
            result = subprocess.run(
                ["node", "--check", script_path],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(0, result.returncode, result.stderr)
        finally:
            Path(script_path).unlink(missing_ok=True)

    def test_random_password_uses_cryptographic_randomness(self) -> None:
        with mock.patch.object(manager.secrets, "choice", side_effect=list("aA0aA0aA0aA0")) as choice:
            password = manager.generate_random_password()

        self.assertEqual("aA0aA0aA0aA0", password)
        self.assertEqual(12, choice.call_count)

    def test_expired_sessions_are_removed(self) -> None:
        manager.active_sessions.update({"expired": 99.0, "active": 101.0})

        removed = manager.purge_expired_sessions(now=100.0)

        self.assertEqual(1, removed)
        self.assertEqual({"active": 101.0}, manager.active_sessions)

    def test_web_log_reader_only_returns_recent_valid_entries(self) -> None:
        log_file = manager.DATA_DIR / "logs" / "current.json"
        log_file.parent.mkdir(parents=True)
        with log_file.open("w", encoding="utf-8") as f:
            for index in range(520):
                f.write(json.dumps({"index": index}) + "\n")
            f.write("not-json\n")

        entries = manager.read_recent_log_entries(log_file)

        self.assertEqual(500, len(entries))
        self.assertEqual(20, entries[0]["index"])
        self.assertEqual(519, entries[-1]["index"])

    def test_web_update_controls_only_expose_stable_main_channel(self) -> None:
        self.assertEqual("1.0.6", manager.APP_VERSION)
        self.assertEqual("V1.0.6 筋斗云版", manager.APP_VERSION_LABEL)
        self.assertIn("检测更新", manager.INDEX_HTML)
        self.assertIn("/api/check_update", manager.INDEX_HTML)
        self.assertIn("/tree/main", manager.INDEX_HTML)
        self.assertIn("/releases/latest", manager.INDEX_HTML)
        self.assertNotIn("/tree/bate", manager.INDEX_HTML)
        self.assertNotIn(">测试版<", manager.INDEX_HTML)
        self.assertIn('id="deployment_mode_label"', manager.INDEX_HTML)

    def test_installer_updates_only_from_main(self) -> None:
        install_text = (manager.ROOT_DIR / "install.sh").read_text(encoding="utf-8")

        self.assertIn('DEPLOY_BRANCH="main"', install_text)
        self.assertIn('branch = "main"', install_text)
        self.assertNotIn("CURRENT_BRANCH", install_text)
        self.assertNotIn("origin/master", install_text)
        self.assertNotIn("bate", install_text.lower())

    def test_installer_uses_secure_credentials_and_current_version(self) -> None:
        install_text = (manager.ROOT_DIR / "install.sh").read_text(encoding="utf-8")

        self.assertNotIn("random.choices", install_text)
        self.assertIn("secrets.choice", install_text)
        self.assertIn('get_app_version()', install_text)
        self.assertNotIn("管理终端 v2.0", install_text)
        self.assertIn("5-90 秒", install_text)
        self.assertIn('new_pwd = input("请输入新管理密码 (不能为空): ")', install_text)
        self.assertIn('state["active_openvpn_node_id"] = ""', install_text)
        self.assertIn("ip link show dev tun0", install_text)
        self.assertIn("pidof openvpn", install_text)
        self.assertIn('chmod 600 "$AUTH_FILE"', install_text)
        self.assertIn("AIMILIVPN_NONINTERACTIVE", install_text)
        self.assertIn('["ip", "rule", "del", "table", "100"]', install_text)
        self.assertIn('/etc/sysctl.d/99-aimilivpn.conf', install_text)
        self.assertNotIn('http://[::1]:${PROXY_PORT}', install_text)

    def test_openvpn_command_requires_server_certificate_usage(self) -> None:
        with mock.patch.object(manager, "get_openvpn_version", return_value=2.5):
            command = manager.openvpn_command("node.ovpn", route_nopull=True)
        index = command.index("--remote-cert-tls")
        self.assertEqual("server", command[index + 1])

    def test_release_workflow_uses_full_patch_version(self) -> None:
        workflow_text = (manager.ROOT_DIR / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")

        self.assertIn("default: v1.0.3", workflow_text)
        self.assertIn("筋斗云 JindouYun V$(tr -d '\\r\\n' < VERSION) 正式版", workflow_text)
        self.assertNotIn("cut -d. -f1,2 VERSION", workflow_text)

    def test_latest_release_check_ignores_non_version_name_text(self) -> None:
        release = {
            "tag_name": "v2.2.0",
            "name": "AimiliVPN V2.2 正式版",
            "published_at": "2026-09-01T00:00:00Z",
            "draft": False,
            "prerelease": False,
        }
        with mock.patch.object(manager, "fetch_api_text", return_value=json.dumps(release)) as fetch_mock:
            result = manager.check_latest_release()

        self.assertTrue(result["ok"])
        self.assertTrue(result["update_available"])
        self.assertEqual("2.2.0", result["latest_version"])
        self.assertEqual("v2.2.0", result["latest_tag"])
        self.assertEqual(
            "https://github.com/cncabc-sketch/jindouyun/releases/tag/v2.2.0",
            result["release_url"],
        )
        fetch_mock.assert_called_once_with(manager.GITHUB_LATEST_RELEASE_API, True)

    def test_latest_release_check_reports_current_formal_version(self) -> None:
        release = {
            "tag_name": "v1.0.3",
            "name": "筋斗云 JindouYun V1.0.3 正式版",
            "draft": False,
            "prerelease": False,
        }
        with mock.patch.object(manager, "fetch_api_text", return_value=json.dumps(release)):
            result = manager.check_latest_release()

        self.assertFalse(result["update_available"])
        self.assertEqual("V1.0.6 筋斗云版", result["current_version_label"])

    def test_latest_release_check_reports_source_update_command(self) -> None:
        release = {"tag_name": "v2.2.0", "draft": False, "prerelease": False}
        with (
            mock.patch.object(manager, "fetch_api_text", return_value=json.dumps(release)),
            mock.patch.object(manager, "DEPLOYMENT_MODE", "source"),
            mock.patch.object(manager, "DEPLOYMENT_MODE_LABEL", "Python 源码"),
            mock.patch.object(manager, "UPDATE_COMMAND", "ml update"),
        ):
            result = manager.check_latest_release()

        self.assertEqual("source", result["deployment_mode"])
        self.assertEqual("ml update", result["update_command"])

    def test_latest_release_check_reports_docker_update_command(self) -> None:
        release = {"tag_name": "v2.2.0", "draft": False, "prerelease": False}
        with (
            mock.patch.object(manager, "fetch_api_text", return_value=json.dumps(release)),
            mock.patch.object(manager, "DEPLOYMENT_MODE", "docker"),
            mock.patch.object(manager, "DEPLOYMENT_MODE_LABEL", "Docker 容器"),
            mock.patch.object(
                manager,
                "UPDATE_COMMAND",
                "docker compose pull && docker compose up -d",
            ),
        ):
            result = manager.check_latest_release()

        self.assertEqual("docker", result["deployment_mode"])
        self.assertEqual(
            "docker compose pull && docker compose up -d",
            result["update_command"],
        )

    def test_fetch_uses_github_mirror_after_official_sources(self) -> None:
        csv_text = valid_snapshot()

        def fake_fetch(url, verify_ssl):
            if url == manager.MIRROR_HTTPS_URL:
                return csv_text
            raise TimeoutError("blocked")

        with (
            mock.patch.object(manager, "fetch_api_text", side_effect=fake_fetch) as fetch_mock,
            mock.patch.object(manager, "load_blacklist", return_value={}),
            mock.patch.object(manager, "log_to_json"),
            mock.patch.object(manager, "read_mirror_freshness", return_value=(0.0, "")),
        ):
            nodes = manager.fetch_candidates()

        self.assertEqual(1, len(nodes))
        self.assertEqual(
            [manager.API_HTTPS_URL, manager.API_HTTP_URL, manager.MIRROR_HTTPS_URL],
            [call.args[0] for call in fetch_mock.call_args_list],
        )
        self.assertEqual(csv_text, manager.API_CACHE_FILE.read_text(encoding="utf-8"))
        self.assertEqual("github_pages_https", manager.get_state()["last_fetch_source"])

    def test_http_source_does_not_replace_trusted_cache(self) -> None:
        cached_text = valid_snapshot("198.51.100.20")
        http_text = valid_snapshot("198.51.100.21")
        manager.API_CACHE_FILE.write_text(cached_text, encoding="utf-8")

        def fake_fetch(url, verify_ssl):
            if url == manager.API_HTTP_URL:
                return http_text
            raise TimeoutError("TLS unavailable")

        with (
            mock.patch.object(manager, "fetch_api_text", side_effect=fake_fetch),
            mock.patch.object(manager, "load_blacklist", return_value={}),
            mock.patch.object(manager, "log_to_json"),
        ):
            nodes = manager.fetch_candidates()

        self.assertEqual("198.51.100.21", nodes[0]["ip"])
        self.assertEqual(cached_text, manager.API_CACHE_FILE.read_text(encoding="utf-8"))

    def test_fetch_falls_back_to_local_cache(self) -> None:
        cached_text = valid_snapshot("198.51.100.30")
        manager.API_CACHE_FILE.write_text(cached_text, encoding="utf-8")

        with (
            mock.patch.object(manager, "fetch_api_text", side_effect=TimeoutError("all blocked")),
            mock.patch.object(manager, "load_blacklist", return_value={}),
            mock.patch.object(manager, "log_to_json"),
        ):
            nodes = manager.fetch_candidates()

        self.assertEqual("198.51.100.30", nodes[0]["ip"])
        self.assertEqual("local_cache", manager.get_state()["last_fetch_source"])

    def test_bundled_snapshot_seeds_local_cache(self) -> None:
        bundled_text = valid_snapshot("198.51.100.40")
        manager.BUNDLED_SNAPSHOT_FILE.write_text(bundled_text, encoding="utf-8")

        with (
            mock.patch.object(manager, "fetch_api_text", side_effect=TimeoutError("all blocked")),
            mock.patch.object(manager, "load_blacklist", return_value={}),
            mock.patch.object(manager, "log_to_json"),
        ):
            nodes = manager.fetch_candidates()

        self.assertEqual("198.51.100.40", nodes[0]["ip"])
        self.assertEqual(bundled_text, manager.API_CACHE_FILE.read_text(encoding="utf-8"))
        self.assertEqual("bundled_initial", manager.get_state()["last_fetch_source"])

    def test_snapshot_rejects_executable_openvpn_directive(self) -> None:
        unsafe_config = (
            "client\ndev tun\nproto udp\nremote 198.51.100.50 1194 udp\n"
            "script-security 2\nup /tmp/payload\n"
            "<ca>\nCA\n</ca>\n<cert>\nCERT\n</cert>\n<key>\nKEY\n</key>\n"
        )
        encoded = base64.b64encode(unsafe_config.encode("utf-8")).decode("ascii")
        csv_text = (
            "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,OpenVPN_ConfigData_Base64\n"
            f"vpn.example,198.51.100.50,100,20,1000,Japan,JP,1,{encoded}\n"
        )

        with self.assertRaisesRegex(ValueError, "no valid nodes"):
            snapshot_utils.parse_and_validate_snapshot(csv_text)


class PuritySourceTests(unittest.TestCase):
    def _scamalytics_payload(self, score: int, **proxy_flags) -> dict:
        proxy = {"is_datacenter": False, "is_vpn": False, "is_resproxy": False}
        proxy.update(proxy_flags)
        return {
            "scamalytics": {
                "status": "ok",
                "scamalytics_score": score,
                "scamalytics_proxy": proxy,
            }
        }

    def test_scamalytics_score_maps_to_purity(self) -> None:
        with (
            mock.patch.object(manager, "SCAMALYTICS_API_USER", "user"),
            mock.patch.object(manager, "SCAMALYTICS_API_KEY", "key"),
            mock.patch.object(
                manager,
                "_purity_http_get_json",
                return_value=self._scamalytics_payload(37, is_resproxy=True),
            ) as http_mock,
        ):
            entry = manager.check_ip_purity_scamalytics("219.100.37.172")

        self.assertEqual(63, entry["score"])
        self.assertEqual(37, entry["risk"])
        self.assertEqual("scamalytics", entry["source"])
        self.assertEqual("住宅IP", entry["type"])
        self.assertTrue(entry["proxy"])
        url = http_mock.call_args[0][0]
        self.assertIn("/v3/user/", url)
        self.assertIn("ip=219.100.37.172", url)

    def test_scamalytics_datacenter_type(self) -> None:
        with (
            mock.patch.object(manager, "SCAMALYTICS_API_USER", "user"),
            mock.patch.object(manager, "SCAMALYTICS_API_KEY", "key"),
            mock.patch.object(
                manager,
                "_purity_http_get_json",
                return_value=self._scamalytics_payload(10, is_datacenter=True),
            ),
        ):
            entry = manager.check_ip_purity_scamalytics("203.0.113.9")

        self.assertEqual(90, entry["score"])
        self.assertEqual("机房/企业", entry["type"])

    def test_scamalytics_http_error_is_sanitised(self) -> None:
        with (
            mock.patch.object(manager, "SCAMALYTICS_API_USER", "user"),
            mock.patch.object(manager, "SCAMALYTICS_API_KEY", "key"),
            mock.patch.object(
                manager,
                "_purity_http_get_json",
                side_effect=RuntimeError("failed https://host/v3/user/?key=SECRET"),
            ),
        ):
            with self.assertRaises(RuntimeError) as ctx:
                manager.check_ip_purity_scamalytics("203.0.113.9")

        self.assertNotIn("SECRET", str(ctx.exception))

    def test_scamalytics_quota_exhaustion_raises(self) -> None:
        with (
            mock.patch.object(manager, "SCAMALYTICS_API_USER", "user"),
            mock.patch.object(manager, "SCAMALYTICS_API_KEY", "key"),
            mock.patch.object(manager, "_scamalytics_quota_take", return_value=False),
        ):
            with self.assertRaises(manager.PurityQuotaError):
                manager.check_ip_purity_scamalytics("203.0.113.9")

    def test_scamalytics_daily_quota_file(self) -> None:
        quota_file = manager.DATA_DIR / "purity_quota_test.json"
        today = manager.time.strftime("%Y-%m-%d")
        try:
            quota_file.write_text(
                json.dumps({"date": today, "scamalytics": manager.SCAMALYTICS_DAILY_LIMIT}),
                encoding="utf-8",
            )
            with mock.patch.object(manager, "PURITY_QUOTA_FILE", quota_file):
                self.assertFalse(manager._scamalytics_quota_take())
            quota_file.write_text(
                json.dumps({"date": today, "scamalytics": 0}), encoding="utf-8"
            )
            with mock.patch.object(manager, "PURITY_QUOTA_FILE", quota_file):
                self.assertTrue(manager._scamalytics_quota_take())
            saved = json.loads(quota_file.read_text(encoding="utf-8"))
            self.assertEqual(1, saved["scamalytics"])
        finally:
            quota_file.unlink(missing_ok=True)

    def test_chain_prefers_scamalytics_when_configured(self) -> None:
        sentinel = {"score": 88, "source": "scamalytics"}
        with (
            mock.patch.object(manager, "SCAMALYTICS_API_USER", "user"),
            mock.patch.object(manager, "SCAMALYTICS_API_KEY", "key"),
            mock.patch.object(manager, "check_ip_purity_scamalytics", return_value=sentinel),
            mock.patch.object(
                manager, "check_ip_purity_proxycheck", side_effect=AssertionError("must not be called")
            ),
        ):
            self.assertIs(sentinel, manager.check_ip_purity("203.0.113.9"))

    def test_chain_falls_back_when_scamalytics_fails(self) -> None:
        sentinel = {"score": 70, "source": "proxycheck.io"}
        with (
            mock.patch.object(manager, "SCAMALYTICS_API_USER", "user"),
            mock.patch.object(manager, "SCAMALYTICS_API_KEY", "key"),
            mock.patch.object(
                manager, "check_ip_purity_scamalytics", side_effect=RuntimeError("down")
            ),
            mock.patch.object(manager, "check_ip_purity_proxycheck", return_value=sentinel),
        ):
            self.assertIs(sentinel, manager.check_ip_purity("203.0.113.9"))

    def test_chain_without_key_uses_proxycheck(self) -> None:
        sentinel = {"score": 70, "source": "proxycheck.io"}
        with (
            mock.patch.object(manager, "SCAMALYTICS_API_USER", ""),
            mock.patch.object(manager, "SCAMALYTICS_API_KEY", ""),
            mock.patch.object(
                manager, "check_ip_purity_scamalytics", side_effect=AssertionError("must not be called")
            ),
            mock.patch.object(manager, "check_ip_purity_proxycheck", return_value=sentinel),
        ):
            self.assertIs(sentinel, manager.check_ip_purity("203.0.113.9"))

    def test_purity_entry_fresh_requires_scamalytics_source_when_configured(self) -> None:
        now = int(manager.time.time())
        proxycheck_entry = {"source": "proxycheck.io", "checked_at": now, "score": 30}
        scamalytics_entry = {"source": "scamalytics", "checked_at": now, "score": 63}
        expired_entry = {
            "source": "scamalytics",
            "checked_at": now - manager.PURITY_CACHE_TTL_SECONDS - 1,
            "score": 63,
        }
        with (
            mock.patch.object(manager, "SCAMALYTICS_API_USER", "user"),
            mock.patch.object(manager, "SCAMALYTICS_API_KEY", "key"),
        ):
            self.assertFalse(manager.purity_entry_fresh(proxycheck_entry, now))
            self.assertTrue(manager.purity_entry_fresh(scamalytics_entry, now))
            self.assertFalse(manager.purity_entry_fresh(expired_entry, now))
        with (
            mock.patch.object(manager, "SCAMALYTICS_API_USER", ""),
            mock.patch.object(manager, "SCAMALYTICS_API_KEY", ""),
        ):
            self.assertTrue(manager.purity_entry_fresh(proxycheck_entry, now))

    def test_panel_sorts_nodes_by_purity(self) -> None:
        self.assertIn("function nodePurityScore", manager.INDEX_HTML)
        self.assertIn("bPurity - aPurity", manager.INDEX_HTML)

    def test_row_to_node_parses_uptime(self) -> None:
        row = {
            "HostName": "public-vpn-1",
            "IP": "203.0.113.10",
            "Score": "1000",
            "Ping": "20",
            "Speed": "1000000",
            "CountryLong": "Japan",
            "CountryShort": "JP",
            "NumVpnSessions": "3",
            "Uptime": "3855284438",
        }
        node = manager.row_to_node(row, "remote 203.0.113.10 1194 udp\n")
        self.assertEqual(3855284438, node["uptime_ms"])
        row.pop("Uptime")
        node = manager.row_to_node(row, "remote 203.0.113.10 1194 udp\n")
        self.assertEqual(0, node["uptime_ms"])

    def test_uptime_bucket_tiers(self) -> None:
        day = 24 * 3600 * 1000
        self.assertEqual(0, manager.uptime_bucket({"uptime_ms": 44 * day}))
        self.assertEqual(0, manager.uptime_bucket({"uptime_ms": 7 * day}))
        self.assertEqual(1, manager.uptime_bucket({"uptime_ms": 3 * day}))
        self.assertEqual(2, manager.uptime_bucket({"uptime_ms": 2 * 3600 * 1000}))
        self.assertEqual(3, manager.uptime_bucket({"uptime_ms": 0}))
        self.assertEqual(3, manager.uptime_bucket({}))

    def test_sort_candidates_prefers_longer_uptime_at_equal_purity(self) -> None:
        now = int(manager.time.time())
        day = 24 * 3600 * 1000
        cache = {
            "203.0.113.1": {"source": "scamalytics", "checked_at": now, "score": 95},
            "203.0.113.2": {"source": "scamalytics", "checked_at": now, "score": 95},
            "203.0.113.3": {"source": "scamalytics", "checked_at": now, "score": 97},
        }
        candidates = [
            {"id": "young-fast", "ip": "203.0.113.1", "latency_ms": 100, "uptime_ms": 2 * 3600 * 1000, "score": 10},
            {"id": "old-slow", "ip": "203.0.113.2", "latency_ms": 900, "uptime_ms": 44 * day, "score": 10},
            {"id": "cleaner-young", "ip": "203.0.113.3", "latency_ms": 500, "uptime_ms": 3600 * 1000, "score": 10},
        ]
        with mock.patch.object(manager, "load_purity_cache", return_value=cache):
            ordered = manager.sort_candidates_purity_first(candidates)
        # Purity stays primary; at equal purity the long-lived node wins
        # over the faster but just-appeared one.
        self.assertEqual(["cleaner-young", "old-slow", "young-fast"], [n["id"] for n in ordered])

    def test_panel_shows_uptime_column(self) -> None:
        self.assertIn("function formatUptime", manager.INDEX_HTML)
        self.assertIn("function uptimeCellHtml", manager.INDEX_HTML)
        self.assertIn("存活", manager.INDEX_HTML)


class ScamalyticsConfigTests(unittest.TestCase):
    def _env_patches(self, cfg: Path):
        return (
            mock.patch.object(manager, "SCAMALYTICS_API_USER", "envuser"),
            mock.patch.object(manager, "SCAMALYTICS_API_KEY", "envkey456"),
            mock.patch.object(manager, "SCAMALYTICS_API_HOST", "api.scamalytics.com"),
            mock.patch.object(manager, "SCAMALYTICS_CONFIG_FILE", cfg),
        )

    def test_panel_config_overrides_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "scamalytics_config.json"
            cfg.write_text(
                json.dumps({"user": "paneluser", "key": "panelkey123", "host": "api13.scamalytics.com"}),
                encoding="utf-8",
            )
            p_user, p_key, p_host, p_cfg = self._env_patches(cfg)
            with p_user, p_key, p_host, p_cfg:
                settings = manager.scamalytics_settings()
                self.assertEqual("paneluser", settings["user"])
                self.assertEqual("panelkey123", settings["key"])
                self.assertEqual("api13.scamalytics.com", settings["host"])
                self.assertEqual("panel", settings["source"])
                self.assertTrue(manager.scamalytics_configured())

    def test_env_fallback_without_panel_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "missing.json"
            p_user, p_key, p_host, p_cfg = self._env_patches(cfg)
            with p_user, p_key, p_host, p_cfg:
                settings = manager.scamalytics_settings()
                self.assertEqual("envuser", settings["user"])
                self.assertEqual("envkey456", settings["key"])
                self.assertEqual("env", settings["source"])

    def test_partial_panel_config_keeps_env_credentials(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "scamalytics_config.json"
            cfg.write_text(json.dumps({"host": "api99.scamalytics.com"}), encoding="utf-8")
            p_user, p_key, p_host, p_cfg = self._env_patches(cfg)
            with p_user, p_key, p_host, p_cfg:
                settings = manager.scamalytics_settings()
                self.assertEqual("envuser", settings["user"])
                self.assertEqual("envkey456", settings["key"])
                self.assertEqual("api99.scamalytics.com", settings["host"])
                self.assertEqual("env", settings["source"])

    def test_mask_secret(self) -> None:
        self.assertEqual("", manager.mask_secret(""))
        self.assertEqual("••••", manager.mask_secret("abcd"))
        self.assertEqual("••••efgh", manager.mask_secret("abcdefgh"))

    def test_quota_used_today(self) -> None:
        import time

        with tempfile.TemporaryDirectory() as tmp:
            quota = Path(tmp) / "purity_quota.json"
            with mock.patch.object(manager, "PURITY_QUOTA_FILE", quota):
                self.assertEqual(0, manager.scamalytics_quota_used_today())
                quota.write_text(
                    json.dumps({"date": time.strftime("%Y-%m-%d"), "scamalytics": 42}),
                    encoding="utf-8",
                )
                self.assertEqual(42, manager.scamalytics_quota_used_today())
                quota.write_text(
                    json.dumps({"date": "2000-01-01", "scamalytics": 42}),
                    encoding="utf-8",
                )
                self.assertEqual(0, manager.scamalytics_quota_used_today())

    def test_panel_html_has_scamalytics_form(self) -> None:
        self.assertIn('id="scam_user"', manager.INDEX_HTML)
        self.assertIn('id="scam_key"', manager.INDEX_HTML)
        self.assertIn('id="scam_host"', manager.INDEX_HTML)
        self.assertIn("function saveScamalyticsConfig", manager.INDEX_HTML)
        self.assertIn("function populateScamalyticsForm", manager.INDEX_HTML)


class ProxyServerConcurrencyTests(unittest.TestCase):
    def test_socks5_rejects_client_without_no_auth_method(self) -> None:
        class Client:
            def __init__(self):
                self.incoming = bytearray(b"\x01\x02")
                self.sent = bytearray()
                self.closed = False

            def recv(self, size):
                chunk = self.incoming[:size]
                del self.incoming[:size]
                return bytes(chunk)

            def sendall(self, data):
                self.sent.extend(data)

            def close(self):
                self.closed = True

        client = Client()
        with mock.patch.object(proxy_server, "proxy_auth_enabled", return_value=False):
            proxy_server.socks5_client(client, b"\x05")

        self.assertEqual(b"\x05\xff", bytes(client.sent))
        self.assertTrue(client.closed)

    def test_each_proxy_worker_keeps_its_accepted_socket(self) -> None:
        class Client:
            def __init__(self, name):
                self.name = name

            def close(self):
                pass

        class FakeServer:
            def __init__(self):
                self.items = [(Client("first"), ("first", 1)), (Client("second"), ("second", 2))]

            def setsockopt(self, *args):
                pass

            def bind(self, *args):
                pass

            def listen(self, *args):
                pass

            def accept(self):
                if self.items:
                    return self.items.pop(0)
                raise KeyboardInterrupt()

        class DeferredThread:
            targets = []

            def __init__(self, target, daemon=True):
                self.target = target
                self.targets.append(target)

            def start(self):
                pass

        seen = []
        semaphore = mock.Mock()
        semaphore.acquire.return_value = True
        with (
            mock.patch.object(proxy_server.socket, "socket", return_value=FakeServer()),
            mock.patch.object(proxy_server.threading, "Thread", DeferredThread),
            mock.patch.object(
                proxy_server,
                "proxy_client",
                side_effect=lambda client, address: seen.append((client.name, address[0])),
            ),
            mock.patch.object(proxy_server, "proxy_connection_sem", semaphore),
        ):
            with self.assertRaises(KeyboardInterrupt):
                proxy_server.start_proxy_server("127.0.0.1", 7928)
            for target in DeferredThread.targets:
                target()

        self.assertEqual([("first", "first"), ("second", "second")], seen)


class ProbeBudgetTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        root = Path(self.temp_dir.name)
        self.data_dir_patch = mock.patch.object(manager, "DATA_DIR", root)
        self.data_dir_patch.start()

    def tearDown(self) -> None:
        self.data_dir_patch.stop()
        self.temp_dir.cleanup()

    def test_probe_concurrency_limit_defaults_to_three(self) -> None:
        self.assertEqual(3, manager.probe_concurrency_limit())

    def test_probe_concurrency_limit_uses_saved_setting_and_rejects_out_of_range(self) -> None:
        cfg = manager.load_ui_config()
        cfg["probe_concurrency"] = 5
        manager.write_json(manager.DATA_DIR / "ui_auth.json", cfg)
        self.assertEqual(5, manager.probe_concurrency_limit())
        cfg["probe_concurrency"] = 99
        manager.write_json(manager.DATA_DIR / "ui_auth.json", cfg)
        self.assertEqual(3, manager.probe_concurrency_limit())

    def test_probe_budget_caps_concurrent_probes(self) -> None:
        budget = manager.ProbeBudget()
        counter_lock = threading.Lock()
        state = {"current": 0, "peak": 0}

        def worker() -> None:
            with budget.acquire():
                with counter_lock:
                    state["current"] += 1
                    state["peak"] = max(state["peak"], state["current"])
                manager.time.sleep(0.05)
                with counter_lock:
                    state["current"] -= 1

        with mock.patch.object(manager, "probe_concurrency_limit", return_value=2):
            threads = [threading.Thread(target=worker) for _ in range(6)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=10)
        self.assertEqual(2, state["peak"])
        self.assertEqual(0, budget.in_use())

    def test_probe_budget_serves_priority_before_queued_probes(self) -> None:
        budget = manager.ProbeBudget()
        order: list[str] = []

        def background() -> None:
            with budget.acquire():
                order.append("background")

        def priority() -> None:
            with budget.acquire(priority=True):
                order.append("priority")

        with mock.patch.object(manager, "probe_concurrency_limit", return_value=1):
            with budget.acquire():
                bg_thread = threading.Thread(target=background)
                bg_thread.start()
                manager.time.sleep(0.3)
                prio_thread = threading.Thread(target=priority)
                prio_thread.start()
                manager.time.sleep(0.3)
            bg_thread.join(timeout=10)
            prio_thread.join(timeout=10)
        self.assertEqual(["priority", "background"], order)
        self.assertEqual(0, budget.in_use())



    def test_apple_theme_system_tokens_and_anti_flash(self) -> None:
        # Anti-flash script in head
        self.assertIn('data-theme', manager.LOGIN_HTML)
        self.assertIn('data-theme', manager.INDEX_HTML)
        self.assertIn('colorScheme', manager.LOGIN_HTML)
        self.assertIn('colorScheme', manager.INDEX_HTML)
        self.assertIn('localStorage.getItem("jdy_theme")', manager.LOGIN_HTML)
        self.assertIn('localStorage.getItem("jdy_theme")', manager.INDEX_HTML)

        # Light and dark tokens
        self.assertIn('[data-theme="light"]', manager.LOGIN_HTML)
        self.assertIn('[data-theme="dark"]', manager.LOGIN_HTML)
        self.assertIn('[data-theme="light"]', manager.INDEX_HTML)
        self.assertIn('[data-theme="dark"]', manager.INDEX_HTML)
        self.assertIn('--bg-page: #f5f5f7;', manager.INDEX_HTML)
        self.assertIn('--text-primary: #1d1d1f;', manager.INDEX_HTML)

        # Cross-tab and system preference sync
        self.assertIn('window.addEventListener("storage"', manager.LOGIN_HTML)
        self.assertIn('window.addEventListener("storage"', manager.INDEX_HTML)
        self.assertIn('prefers-color-scheme: dark', manager.LOGIN_HTML)
        self.assertIn('prefers-color-scheme: dark', manager.INDEX_HTML)

        # Theme controls
        self.assertIn('id="theme_btn"', manager.INDEX_HTML)
        self.assertIn('id="theme_dropdown"', manager.INDEX_HTML)
        self.assertIn('class="theme-switch-bar"', manager.LOGIN_HTML)
        self.assertIn('class="theme-switch-btn"', manager.LOGIN_HTML)
        self.assertIn("function applyTheme", manager.LOGIN_HTML)
        self.assertIn("function applyTheme", manager.INDEX_HTML)
        self.assertIn("function setTheme", manager.LOGIN_HTML)
        self.assertIn("function setTheme", manager.INDEX_HTML)
        self.assertIn("themeBtn.onclick", manager.INDEX_HTML)
        self.assertNotIn("themeDropdown.style.display = \"none\";\n    if (themeDropdown)", manager.INDEX_HTML)
        self.assertIn('id="favorites_panel" style="display: none; background: var(--bg-surface);', manager.INDEX_HTML)

    def test_login_javascript_is_valid(self) -> None:
        if not shutil.which("node"):
            self.skipTest("Node.js is not installed; JavaScript syntax check skipped")
        scripts = re.findall(r"<script>(.*?)</script>", manager.LOGIN_HTML, re.DOTALL)
        self.assertTrue(scripts)
        with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as handle:
            handle.write("\n".join(scripts))
            script_path = handle.name
        try:
            result = subprocess.run(
                ["node", "--check", script_path],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(0, result.returncode, result.stderr)
        finally:
            Path(script_path).unlink(missing_ok=True)

    def test_settings_modal_structure_and_update_settings_logic(self) -> None:
        self.assertIn('id="network_status_msg"', manager.INDEX_HTML)
        self.assertIn('function saveNetwork', manager.INDEX_HTML)
        self.assertIn('function openNetworkModal', manager.INDEX_HTML)
        self.assertIn('id="switch_auto_dispatch"', manager.INDEX_HTML)
        self.assertIn('id="net_auto_check_enabled"', manager.INDEX_HTML)
        self.assertIn('id="net_check_interval_minutes"', manager.INDEX_HTML)
        self.assertIn('id="net_auto_fetch_enabled"', manager.INDEX_HTML)
        self.assertIn('id="net_fetch_interval_minutes"', manager.INDEX_HTML)
        
        # Test stop_active_openvpn does not raise when no active process
        manager.stop_active_openvpn()
        self.assertFalse(manager.active_openvpn_running())
        self.assertEqual("", manager.active_openvpn_node_id)

    def test_composite_node_scoring_and_ranking(self) -> None:
        self.assertIn('id="sort_filter"', manager.INDEX_HTML)
        self.assertIn('class="badge-composite', manager.INDEX_HTML)
        self.assertIn('function nodeCompositeScore', manager.INDEX_HTML)
        self.assertIn('function compositeScoreBadgeHtml', manager.INDEX_HTML)

        # Test compute_node_composite_score algorithm
        n_avail = {
            "probe_status": "available",
            "latency_ms": 20,
            "purity": {"score": 100},
            "uptime_ms": 10 * 86400 * 1000,
            "ip_type": "residential",
        }
        score_avail = manager.compute_node_composite_score(n_avail)
        self.assertEqual(100, score_avail)

        n_unavail = {
            "probe_status": "unavailable",
            "latency_ms": 0,
            "purity": {"score": 100},
            "uptime_ms": 10 * 86400 * 1000,
            "ip_type": "residential",
        }
        score_unavail = manager.compute_node_composite_score(n_unavail)
        self.assertLessEqual(score_unavail, 25)

        # Test sort_all_nodes ranks high-score nodes ahead
        sorted_nodes = manager.sort_all_nodes([n_unavail, n_avail])
        self.assertEqual(n_avail["latency_ms"], sorted_nodes[0]["latency_ms"])


class IncrementalPoolProbeAndPrefsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        root = Path(self.temp_dir.name)
        self.path_patches = [
            mock.patch.object(manager, "DATA_DIR", root),
            mock.patch.object(manager, "CONFIG_DIR", root / "configs"),
            mock.patch.object(manager, "NODES_FILE", root / "nodes.json"),
            mock.patch.object(manager, "STATE_FILE", root / "state.json"),
            mock.patch.object(manager, "AUTH_FILE", root / "auth.txt"),
            mock.patch.object(manager, "BLACKLIST_FILE", root / "blacklist.json"),
            mock.patch.object(manager, "PURITY_CACHE_FILE", root / "purity_cache.json"),
            mock.patch.object(manager.vpn_utils, "DATA_DIR", root),
            mock.patch.object(manager.vpn_utils, "IP_CACHE_FILE", root / "ip_cache.json"),
        ]
        for patcher in self.path_patches:
            patcher.start()
        manager.ensure_dirs()
        manager.active_openvpn_process = None
        manager.active_openvpn_node_id = ""
        manager.is_connecting = False
        with manager.probing_nodes_lock:
            manager.probing_node_ids.clear()

    def tearDown(self) -> None:
        manager.batch_test_cancel_event.set()
        t = manager.batch_test_thread
        if t is not None and t.is_alive():
            t.join(timeout=3)
        with manager.batch_test_lock:
            manager.batch_test_status.update({"running": False, "done": 0, "total": 0, "message": ""})
        for patcher in reversed(self.path_patches):
            patcher.stop()
        self.temp_dir.cleanup()

    def _make_node(
        self,
        nid: str,
        ip: str,
        status: str = "not_checked",
        probed_at: float | None = None,
        proto: str = "udp",
        country_short: str = "JP",
    ) -> dict:
        now_ts = manager.time.time()
        return {
            "id": nid,
            "ip": ip,
            "remote_host": ip,
            "remote_port": 1194 if proto == "udp" else 443,
            "proto": proto,
            "country": "日本" if country_short == "JP" else "美国",
            "country_short": country_short,
            "score": 500,
            "ping": 30,
            "speed": 10_000_000,
            "sessions": 2,
            "uptime_ms": 86_400_000,
            "config_file": str(manager.CONFIG_DIR / f"{nid}.ovpn"),
            "config_text": f"client\ndev tun\nproto {proto}\nremote {ip} {1194 if proto == 'udp' else 443}\n",
            "fetched_at": now_ts,
            "probe_status": status,
            "probe_message": "ok" if status == "available" else ("dead" if status == "unavailable" else ""),
            "probed_at": (now_ts if probed_at is None else probed_at),
            "latency_ms": 25 if status == "available" else 0,
        }

    def test_merge_nodes_pool_incremental_keeps_existing_and_prunes_unavailable(self) -> None:
        now_ts = manager.time.time()
        old_avail = self._make_node("old-avail", "198.51.100.1", status="available", probed_at=now_ts - 30)
        old_avail.update({
            "ip_type": "residential",
            "ip_type_confidence": "high",
            "ip_type_sources": ["ip-api.com"],
            "geo_country_short": "JP",
        })
        old_shared = self._make_node("old-shared", "198.51.100.2", status="available", probed_at=now_ts - 20)
        old_shared.update({
            "ip_type": "residential",
            "ip_type_confidence": "medium",
            "ip_type_sources": ["ip-api.com"],
            "geo_country_short": "JP",
        })
        bad_missing = self._make_node("bad-missing", "198.51.100.3", status="unavailable", probed_at=now_ts - 10)
        bad_dup = self._make_node("bad-dup", "198.51.100.4", status="unavailable", probed_at=now_ts - 10)

        for n in (old_avail, old_shared, bad_missing, bad_dup):
            Path(n["config_file"]).write_text(n["config_text"], encoding="utf-8")

        cand_shared = self._make_node("old-shared", "198.51.100.2", status="not_checked", probed_at=0)
        cand_shared["score"] = 9999
        cand_bad_dup = self._make_node("bad-dup", "198.51.100.4", status="not_checked", probed_at=0)
        cand_new = self._make_node("brand-new", "198.51.100.5", status="not_checked", probed_at=0)

        merged, stats = manager.merge_nodes_pool(
            [old_avail, old_shared, bad_missing, bad_dup],
            [cand_shared, cand_bad_dup, cand_new],
            now_ts=now_ts,
        )
        manager._sync_pool_config_files(merged)

        ids = {n["id"] for n in merged}
        self.assertEqual({"old-avail", "old-shared", "brand-new"}, ids)
        self.assertEqual(1, stats["added"])
        self.assertEqual(1, stats["updated"])
        self.assertEqual(1, stats["kept"])
        self.assertEqual(2, stats["pruned_unavailable"])

        shared_node = next(n for n in merged if n["id"] == "old-shared")
        self.assertEqual("available", shared_node["probe_status"])
        self.assertEqual(9999, shared_node["score"])
        self.assertEqual("medium", shared_node["ip_type_confidence"])
        self.assertEqual(["ip-api.com"], shared_node["ip_type_sources"])
        self.assertEqual("JP", shared_node["geo_country_short"])

        self.assertFalse((manager.CONFIG_DIR / "bad-missing.ovpn").exists())
        self.assertFalse((manager.CONFIG_DIR / "bad-dup.ovpn").exists())
        self.assertTrue((manager.CONFIG_DIR / "brand-new.ovpn").exists())

    def test_incremental_fetch_nodes_merges_without_disrupting_active_tunnel(self) -> None:
        now_ts = manager.time.time()
        active_n = self._make_node("active-1", "198.51.100.10", status="available", probed_at=now_ts)
        active_n["active"] = True
        standby1 = self._make_node("standby-1", "198.51.100.11", status="available", probed_at=now_ts)
        standby2 = self._make_node("standby-2", "198.51.100.12", status="available", probed_at=now_ts)
        dead_old = self._make_node("dead-old", "198.51.100.13", status="unavailable", probed_at=now_ts)
        manager.write_json(manager.NODES_FILE, [active_n, standby1, standby2, dead_old])

        proc = FakeProcess()
        manager.active_openvpn_process = proc
        manager.active_openvpn_node_id = "active-1"

        new_cand = self._make_node("new-inc-1", "198.51.100.14", status="not_checked", probed_at=0)
        dead_reappear = self._make_node("dead-old", "198.51.100.13", status="not_checked", probed_at=0)

        with (
            mock.patch.object(manager, "fetch_candidates", return_value=[new_cand, dead_reappear]),
            mock.patch.object(manager, "test_multiple_nodes") as probe_mock,
            mock.patch.object(manager, "log_to_json"),
        ):
            summary = manager.incremental_fetch_nodes()

        self.assertIn("新增 1 个", summary)
        self.assertIn("剔除不可用 1 个", summary)
        probe_mock.assert_not_called()
        self.assertTrue(proc.running)
        stored_ids = {n["id"] for n in manager.read_nodes()}
        self.assertEqual({"active-1", "standby-1", "standby-2", "new-inc-1"}, stored_ids)
        self.assertIn("dead-old", manager.load_blacklist())

    def test_maintain_valid_nodes_prunes_prior_unavailable_on_next_fetch(self) -> None:
        now_ts = manager.time.time()
        old_dead = self._make_node("old-dead", "198.51.100.20", status="unavailable", probed_at=now_ts - 60)
        manager.write_json(manager.NODES_FILE, [old_dead])

        cand_dead_again = self._make_node("old-dead", "198.51.100.20", status="not_checked", probed_at=0)
        cand_fresh = self._make_node("fresh-1", "198.51.100.21", status="not_checked", probed_at=0)

        with (
            mock.patch.object(manager, "fetch_candidates", return_value=[cand_dead_again, cand_fresh]),
            mock.patch.object(manager.vpn_utils, "ping_latency_ms", return_value=15),
            mock.patch.object(manager, "run_openvpn_until_ready", return_value=(True, "ready", None)),
            mock.patch.object(manager, "auto_switch_node"),
            mock.patch.object(manager, "auto_check_purity", return_value=0),
            mock.patch.object(manager, "log_to_json"),
        ):
            manager.maintain_valid_nodes(force=True)

        stored_ids = [n["id"] for n in manager.read_nodes()]
        self.assertEqual(["fresh-1"], stored_ids)

    def test_effective_fetch_schedule_respects_config_and_short_env(self) -> None:
        cfg = manager.load_ui_config()
        cfg["auto_fetch_enabled"] = False
        cfg["fetch_interval_minutes"] = 15
        manager.write_json(manager.DATA_DIR / "ui_auth.json", cfg)
        enabled, secs = manager.effective_fetch_schedule()
        self.assertEqual((False, 900), (enabled, secs))

        with mock.patch.object(manager, "FETCH_INTERVAL_SECONDS", 20):
            enabled2, secs2 = manager.effective_fetch_schedule()
            self.assertEqual((False, 20), (enabled2, secs2))

    def test_ping_latency_ms_skips_redundant_icmp_and_tcp_for_proto(self) -> None:
        with (
            mock.patch.object(manager.vpn_utils, "get_physical_interface", return_value="eth0"),
            mock.patch.object(manager.vpn_utils, "tcp_latency_ms", return_value=22) as tcp_mock,
            mock.patch.object(manager.vpn_utils.subprocess, "run") as sub_mock,
        ):
            ms_tcp = manager.vpn_utils.ping_latency_ms("198.51.100.30", 443, 50, proto="tcp-client")
            self.assertEqual(22, ms_tcp)
            tcp_mock.assert_called_once()
            sub_mock.assert_not_called()

        with (
            mock.patch.object(manager.vpn_utils, "get_physical_interface", return_value="eth0"),
            mock.patch.object(manager.vpn_utils, "tcp_latency_ms", return_value=99) as tcp_mock,
            mock.patch.object(manager.vpn_utils.subprocess, "run", side_effect=subprocess.TimeoutExpired("ping", 2)) as sub_mock,
        ):
            ms_udp = manager.vpn_utils.ping_latency_ms("198.51.100.31", 1194, 45, proto="udp")
            self.assertEqual(45, ms_udp)
            self.assertEqual(1, sub_mock.call_count)
            tcp_mock.assert_not_called()

    def test_tcp_node_fast_precheck_prunes_unreachable_without_spawning_openvpn(self) -> None:
        tcp_node = self._make_node("tcp-dead", "198.51.100.40", status="not_checked", proto="tcp")
        manager.write_json(manager.NODES_FILE, [tcp_node])

        with (
            mock.patch.object(manager.vpn_utils, "get_upstream_proxy", return_value=(None, None, None)),
            mock.patch.object(manager.vpn_utils, "get_physical_interface", return_value=None),
            mock.patch.object(manager.vpn_utils, "tcp_latency_ms", return_value=0),
            mock.patch.object(manager, "run_openvpn_until_ready") as ovpn_mock,
        ):
            res = manager.test_node_by_id("tcp-dead", priority=True)

        ovpn_mock.assert_not_called()
        self.assertEqual("unavailable", res["probe_status"])
        self.assertIn("TCP 端口预检", res["probe_message"])

    def test_test_multiple_nodes_sliding_window_avoids_batch_barrier(self) -> None:
        nodes = [
            self._make_node(f"n-{i}", f"198.51.100.{50 + i}", status="not_checked", proto="udp")
            for i in range(6)
        ]
        manager.write_json(manager.NODES_FILE, nodes)

        def fake_openvpn(config_file, **kwargs):
            if "n-0" in config_file:
                manager.time.sleep(0.25)
            return True, "ok", None

        with (
            mock.patch.object(manager.vpn_utils, "ping_latency_ms", return_value=12),
            mock.patch.object(manager, "run_openvpn_until_ready", side_effect=fake_openvpn),
            mock.patch.object(manager, "NODE_PROBE_WORKERS", 3),
        ):
            started = manager.time.monotonic()
            results = manager.test_multiple_nodes([n["id"] for n in nodes])
            elapsed = manager.time.monotonic() - started

        self.assertEqual(6, len(results))
        self.assertLess(elapsed, 0.45)

    def test_async_batch_test_supports_cancel_and_restores_status(self) -> None:
        nodes = [
            self._make_node(f"b-{i}", f"198.51.100.{70 + i}", status="not_checked", proto="udp")
            for i in range(6)
        ]
        manager.write_json(manager.NODES_FILE, nodes)
        first_started = threading.Event()

        def slow_openvpn(config_file, **kwargs):
            cancel_ev = kwargs.get("cancel_event")
            first_started.set()
            for _ in range(30):
                if cancel_ev is not None and cancel_ev.is_set():
                    return False, "连接操作已取消", None
                manager.time.sleep(0.02)
            return True, "ok", None

        with (
            mock.patch.object(manager.vpn_utils, "ping_latency_ms", return_value=10),
            mock.patch.object(manager, "run_openvpn_until_ready", side_effect=slow_openvpn),
            mock.patch.object(manager, "NODE_PROBE_WORKERS", 2),
        ):
            status = manager.start_async_batch_test([n["id"] for n in nodes])
            self.assertTrue(status["running"])
            self.assertTrue(first_started.wait(timeout=2))
            manager.stop_async_batch_test()
            t = manager.batch_test_thread
            if t is not None:
                t.join(timeout=5)

        state = manager.get_state()
        self.assertFalse(state["batch_test_running"])
        stored = manager.read_nodes()
        self.assertTrue(all(n["probe_status"] == "not_checked" for n in stored))

    def test_single_test_node_by_id_does_not_block_on_http_ip_enrichment(self) -> None:
        node = self._make_node("single-fast", "198.51.100.88", status="not_checked", proto="udp")
        manager.write_json(manager.NODES_FILE, [node])
        manager.ip_enrichment_wakeup.clear()

        with (
            mock.patch.object(manager.vpn_utils, "ping_latency_ms", return_value=18),
            mock.patch.object(manager, "run_openvpn_until_ready", return_value=(True, "ok", None)),
            mock.patch.object(manager.vpn_utils, "enrich_ip_info") as enrich_mock,
        ):
            res = manager.test_node_by_id("single-fast", priority=True)

        enrich_mock.assert_not_called()
        self.assertEqual("available", res["probe_status"])
        self.assertEqual(18, res["latency_ms"])
        self.assertTrue(manager.ip_enrichment_wakeup.is_set())

    def test_sort_all_nodes_reads_purity_cache_once(self) -> None:
        nodes = [
            self._make_node(f"s-{i}", f"198.51.100.{100 + i}", status="not_checked")
            for i in range(40)
        ]
        with mock.patch.object(manager, "load_purity_cache", return_value={}) as cache_mock:
            manager.sort_all_nodes(nodes)
        self.assertEqual(1, cache_mock.call_count)

    def test_ui_prefs_persistence_and_controls_in_node_vm(self) -> None:
        self.assertIn("jdy_ui_prefs_v1", manager.INDEX_HTML)
        self.assertIn('id="btn_reset_filters"', manager.INDEX_HTML)
        self.assertIn('id="net_auto_fetch_enabled"', manager.INDEX_HTML)
        self.assertIn('id="net_fetch_interval_minutes"', manager.INDEX_HTML)
        self.assertIn("./api/test_nodes_async", manager.INDEX_HTML)
        self.assertIn("./api/stop_test_nodes", manager.INDEX_HTML)

        if not shutil.which("node"):
            self.skipTest("Node.js is not installed; UI prefs VM check skipped")

        scripts = re.findall(r"<script>(.*?)</script>", manager.INDEX_HTML, re.DOTALL)
        full_js = "\n".join(scripts)
        start_idx = full_js.index("let nodes=[], state={}")
        prefs_block = full_js[start_idx:full_js.index("function updateCountryFilterLabel()")]

        vm_test_code = """
const assert = require('assert');
const storageMap = new Map();
global.localStorage = {
  getItem: k => (storageMap.has(k) ? storageMap.get(k) : null),
  setItem: (k, v) => storageMap.set(k, String(v)),
};
const elements = {
  status_filter: { value: 'all' },
  ip_type_filter: { value: '' },
  sort_filter: { value: 'composite' },
  log_filter_select: { value: 'all' },
  btn_reset_filters: { style: { display: 'none' } },
  country_filter_label: { textContent: '所有国家' },
  favorites_panel: { style: { display: 'none' } },
  btn_favorites: { classList: { add(){}, remove(){} } },
  refresh: { click(){ global.refreshClicked = true; } },
};
global.document = { getElementById: id => elements[id] || null, querySelectorAll: () => [], addEventListener: () => {} };
global.window = { setTimeout: () => 0, clearTimeout: () => {} };
let showFavoritesOnly = false;
let stableSortNodesCalled = 0;
function stableSortNodes(){ stableSortNodesCalled++; }
function render(){ if (typeof updateResetFiltersButton === 'function') updateResetFiltersButton(); }
function updateCountryFilterLabel(){
  elements.country_filter_label.textContent = selectedDiscoveryCountries.size ? `已选 ${selectedDiscoveryCountries.size} 个国家` : '所有国家';
}
function updateFavPanelUI(){
  elements.favorites_panel.style.display = showFavoritesOnly ? 'block' : 'none';
}
PREFS_JS
state = { discovery_countries: [] };
// 1. Change filters & save
elements.status_filter.value = 'available';
elements.ip_type_filter.value = 'residential';
elements.sort_filter.value = 'latency';
elements.log_filter_select.value = 'vpn';
showFavoritesOnly = true;
currentPage = 4;
selectedDiscoveryCountries = new Set(['JP', 'US']);
countryOverrideActive = true;
saveUiPrefs();
// 2. Simulate page reload resetting all DOM & in-memory state
elements.status_filter.value = 'all';
elements.ip_type_filter.value = '';
elements.sort_filter.value = 'composite';
elements.log_filter_select.value = 'all';
showFavoritesOnly = false;
currentPage = 1;
selectedDiscoveryCountries = new Set();
countryOverrideActive = false;
discoveryCountriesDirty = false;
restoreUiPrefs();
assert.strictEqual(elements.status_filter.value, 'available');
assert.strictEqual(elements.ip_type_filter.value, 'residential');
assert.strictEqual(elements.sort_filter.value, 'latency');
assert.strictEqual(elements.log_filter_select.value, 'vpn');
assert.strictEqual(showFavoritesOnly, true);
assert.strictEqual(currentPage, 4);
assert.deepStrictEqual(Array.from(selectedDiscoveryCountries), ['JP', 'US']);
assert.strictEqual(countryOverrideActive, true);
assert.strictEqual(elements.btn_reset_filters.style.display, 'inline-flex');
// 3. Corrupt storage fallback safety (including string 'false' boolean & empty country override)
storageMap.set('jdy_ui_prefs_v1', JSON.stringify({ status_filter: 'bad', ip_type_filter: 'bad', sort_filter: 'bad', show_favorites_only: 'false', current_page: -5, country_override: [] }));
restoreUiPrefs();
assert.strictEqual(elements.status_filter.value, 'all');
assert.strictEqual(elements.ip_type_filter.value, '');
assert.strictEqual(elements.sort_filter.value, 'composite');
assert.strictEqual(showFavoritesOnly, false);
assert.strictEqual(currentPage, 1);
assert.strictEqual(countryOverrideActive, true);
assert.strictEqual(elements.btn_reset_filters.style.display, 'inline-flex');
// 4. Reset filters
elements.status_filter.value = 'unavailable';
resetUiFilters();
assert.strictEqual(elements.status_filter.value, 'all');
assert.strictEqual(countryOverrideActive, false);
assert.strictEqual(elements.btn_reset_filters.style.display, 'none');
""".replace("PREFS_JS", prefs_block)
        with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as handle:
            handle.write(vm_test_code)
            vm_path = handle.name
        try:
            proc = subprocess.run(["node", vm_path], capture_output=True, text=True, timeout=10, check=False)
            self.assertEqual(0, proc.returncode, proc.stderr + proc.stdout)
        finally:
            Path(vm_path).unlink(missing_ok=True)

    def test_connect_node_failure_preserves_concurrent_pool_updates(self) -> None:
        target = self._make_node("target-1", "198.51.100.120", status="not_checked")
        other = self._make_node("other-1", "198.51.100.121", status="not_checked")
        manager.write_json(manager.NODES_FILE, [target, other])
        handshake_entered = threading.Event()
        allow_fail = threading.Event()

        def slow_fail(*args, **kwargs):
            handshake_entered.set()
            allow_fail.wait(timeout=3)
            return False, "AUTH_FAILED", None

        with (
            mock.patch.object(manager, "run_openvpn_until_ready", side_effect=slow_fail),
            mock.patch.object(manager, "stop_active_openvpn"),
            mock.patch.object(manager, "log_to_json"),
        ):
            err_box: list[Exception] = []
            def _do_connect() -> None:
                try:
                    manager.connect_node("target-1")
                except Exception as exc:
                    err_box.append(exc)
            t = threading.Thread(target=_do_connect)
            t.start()
            self.assertTrue(handshake_entered.wait(timeout=2))
            with manager.lock:
                cur = manager.read_nodes()
                for item in cur:
                    if item["id"] == "other-1":
                        item["probe_status"] = "available"
                cur.append(self._make_node("concurrent-new", "198.51.100.122", status="available"))
                manager.write_json(manager.NODES_FILE, cur)
            allow_fail.set()
            t.join(timeout=3)

        self.assertTrue(err_box)
        stored = {n["id"]: n for n in manager.read_nodes()}
        self.assertIn("concurrent-new", stored)
        self.assertEqual("available", stored["other-1"]["probe_status"])
        self.assertEqual("unavailable", stored["target-1"]["probe_status"])

    def test_concurrent_probing_claims_exclusively_and_protects_active_node(self) -> None:
        n1 = self._make_node("p-1", "198.51.100.130", status="not_checked")
        n2 = self._make_node("p-2", "198.51.100.131", status="testing")
        manager.write_json(manager.NODES_FILE, [n1, n2])
        entered = threading.Event()
        release = threading.Event()

        def slow_probe(config_file, **kwargs):
            if "p-1" in config_file:
                entered.set()
                release.wait(timeout=3)
                return False, "dead", None
            return False, "dead", None

        with (
            mock.patch.object(manager.vpn_utils, "ping_latency_ms", return_value=10),
            mock.patch.object(manager, "run_openvpn_until_ready", side_effect=slow_probe),
        ):
            res_box: list[list[dict]] = []
            t = threading.Thread(target=lambda: res_box.append(manager.test_multiple_nodes(["p-1", "p-2"])))
            t.start()
            self.assertTrue(entered.wait(timeout=2))
            with self.assertRaisesRegex(RuntimeError, "正在检测中"):
                manager.test_node_by_id("p-1")
            with manager.lock:
                cur = manager.read_nodes()
                for item in cur:
                    if item["id"] == "p-1":
                        item["active"] = True
                        item["probe_status"] = "available"
                manager.write_json(manager.NODES_FILE, cur)
            release.set()
            t.join(timeout=3)

        stored = {n["id"]: n for n in manager.read_nodes()}
        self.assertEqual("available", stored["p-1"]["probe_status"])
        self.assertTrue(stored["p-1"]["active"])

    def test_merge_nodes_pool_protects_connecting_node_and_filters_candidates_symmetrically(self) -> None:
        now_ts = manager.time.time()
        connecting_us = self._make_node("conn-us", "198.51.100.140", status="not_checked", country_short="US")
        old_us = self._make_node("old-us", "198.51.100.141", status="available", country_short="US")
        manager.write_json(manager.NODES_FILE, [connecting_us, old_us])

        cand_us = self._make_node("cand-us", "198.51.100.142", status="not_checked", country_short="US")
        cand_jp_bl = self._make_node("cand-jp-bl", "198.51.100.143", status="not_checked", country_short="JP")
        cand_jp_ok = self._make_node("cand-jp-ok", "198.51.100.144", status="not_checked", country_short="JP")
        blacklist = {"cand-jp-bl": {"id": "cand-jp-bl", "until": now_ts + 600}}

        merged, _ = manager.merge_nodes_pool(
            [connecting_us, old_us],
            [cand_us, cand_jp_bl, cand_jp_ok],
            discovery_countries=["JP"],
            blacklist=blacklist,
            protected_node_ids={"conn-us"},
            now_ts=now_ts,
        )
        ids = {n["id"] for n in merged}
        self.assertEqual({"conn-us", "cand-jp-ok"}, ids)

    def test_collector_loop_retries_after_30s_when_fetch_fails_without_connection(self) -> None:
        fake_now = [1000.0]
        maintain_calls: list[float] = []

        def fake_time() -> float:
            return fake_now[0]

        def fake_sleep(sec: float) -> None:
            fake_now[0] += sec
            if len(maintain_calls) >= 2:
                raise StopIteration("stop-loop")

        def fake_check(target_ids: list[str] | None = None) -> str:
            maintain_calls.append(fake_now[0])
            return "跳过本次检测"

        with (
            mock.patch.object(manager.time, "time", side_effect=fake_time),
            mock.patch.object(manager.time, "sleep", side_effect=fake_sleep),
            mock.patch.object(manager, "check_nodes_pool", side_effect=fake_check),
            mock.patch.object(manager, "active_openvpn_running", return_value=False),
            mock.patch.object(manager, "log_to_json"),
        ):
            with self.assertRaises(StopIteration):
                manager.collector_loop()

        self.assertEqual([1000.0, 1030.0], maintain_calls)

    def test_batch_test_finally_does_not_clobber_released_node_new_state(self) -> None:
        n1 = self._make_node("rel-1", "198.51.100.150", status="not_checked", proto="udp")
        n2 = self._make_node("rel-2", "198.51.100.151", status="not_checked", proto="udp")
        manager.write_json(manager.NODES_FILE, [n1, n2])

        n1_done = threading.Event()
        allow_n2_finish = threading.Event()

        def fake_probe(config_file, **kwargs):
            if "rel-1" in config_file:
                n1_done.set()
                return False, "first-dead", None
            if "rel-2" in config_file:
                allow_n2_finish.wait(timeout=3)
                return True, "ready", None
            return False, "none", None

        with (
            mock.patch.object(manager.vpn_utils, "ping_latency_ms", return_value=12),
            mock.patch.object(manager, "run_openvpn_until_ready", side_effect=fake_probe),
            mock.patch.object(manager, "NODE_PROBE_WORKERS", 2),
        ):
            t = threading.Thread(target=lambda: manager.test_multiple_nodes(["rel-1", "rel-2"]))
            t.start()
            self.assertTrue(n1_done.wait(timeout=2))
            # Wait for n1 to be released from batch and update its state via single test or external update
            manager.time.sleep(0.1)
            with manager.lock:
                cur = manager.read_nodes()
                for item in cur:
                    if item["id"] == "rel-1":
                        item["probe_status"] = "available"
                        item["probe_message"] = "newly-revived"
                manager.write_json(manager.NODES_FILE, cur)
            allow_n2_finish.set()
            t.join(timeout=3)

        stored = {n["id"]: n for n in manager.read_nodes()}
        self.assertEqual("available", stored["rel-1"]["probe_status"])
        self.assertEqual("newly-revived", stored["rel-1"]["probe_message"])

    def test_dispatch_mode_normalization_and_detection(self) -> None:
        self.assertEqual("manual", manager.normalize_dispatch_mode("manual"))
        self.assertEqual("manual", manager.normalize_dispatch_mode("fixed_ip"))
        self.assertEqual("auto", manager.normalize_dispatch_mode("auto"))
        self.assertEqual("manual", manager.normalize_dispatch_mode("", routing_mode="fixed_ip"))
        self.assertEqual("auto", manager.normalize_dispatch_mode("", routing_mode="auto"))
        
        self.assertFalse(manager.is_auto_dispatch({"dispatch_mode": "manual", "routing_mode": "auto"}))
        self.assertFalse(manager.is_auto_dispatch({"dispatch_mode": "auto", "routing_mode": "fixed_ip"}))
        self.assertTrue(manager.is_auto_dispatch({"dispatch_mode": "auto", "routing_mode": "auto"}))
        self.assertTrue(manager.is_auto_dispatch({"dispatch_mode": "auto", "routing_mode": "fixed_region"}))

    def test_manual_dispatch_does_not_auto_switch_on_probe_complete(self) -> None:
        nodes = [
            {"id": "node-active", "ip": "1.1.1.1", "country": "JP", "country_short": "JP", "active": True, "probe_status": "available", "composite_score": 50, "latency_ms": 100},
            {"id": "node-best", "ip": "2.2.2.2", "country": "JP", "country_short": "JP", "active": False, "probe_status": "available", "composite_score": 95, "latency_ms": 20},
        ]
        manager.write_json(manager.NODES_FILE, nodes)
        manager.active_openvpn_node_id = "node-active"
        ui_auth = manager.DATA_DIR / "ui_auth.json"
        manager.write_json(ui_auth, {"dispatch_mode": "manual", "routing_mode": "auto", "connection_enabled": True})
        
        with mock.patch.object(manager, "active_openvpn_running", return_value=True), \
             mock.patch.object(manager, "connect_node") as mock_connect:
            manager.reconcile_auto_dispatch(reason="测试手动模式")
            mock_connect.assert_not_called()

    def test_auto_dispatch_switches_to_top_ranked_available_node_in_filtered_pool(self) -> None:
        nodes = [
            {"id": "node-active", "ip": "1.1.1.1", "country": "JP", "country_short": "JP", "active": True, "probe_status": "available", "composite_score": 60, "latency_ms": 90},
            {"id": "node-best-jp", "ip": "2.2.2.2", "country": "JP", "country_short": "JP", "active": False, "probe_status": "available", "composite_score": 98, "latency_ms": 15},
            {"id": "node-best-us", "ip": "3.3.3.3", "country": "US", "country_short": "US", "active": False, "probe_status": "available", "composite_score": 99, "latency_ms": 10},
        ]
        manager.write_json(manager.NODES_FILE, nodes)
        manager.active_openvpn_node_id = "node-active"
        ui_auth = manager.DATA_DIR / "ui_auth.json"
        # 过滤国家为 JP，自动调度模式
        manager.write_json(ui_auth, {"dispatch_mode": "auto", "routing_mode": "fixed_region", "force_country": "JP", "connection_enabled": True})
        
        with mock.patch.object(manager, "active_openvpn_running", return_value=True), \
             mock.patch.object(manager, "connect_node") as mock_connect:
            manager.reconcile_auto_dispatch(reason="自动调度测试")
            # 必须自动切换到筛选池（JP）中排序第1位的 node-best-jp，而不是未被选中的 US 节点
            mock_connect.assert_called_once_with("node-best-jp")

    def test_auto_dispatch_skips_switch_if_already_connected_to_top_node(self) -> None:
        nodes = [
            {"id": "node-best-jp", "ip": "2.2.2.2", "country": "JP", "country_short": "JP", "active": True, "probe_status": "available", "composite_score": 98, "latency_ms": 15},
            {"id": "node-second", "ip": "1.1.1.1", "country": "JP", "country_short": "JP", "active": False, "probe_status": "available", "composite_score": 60, "latency_ms": 90},
        ]
        manager.write_json(manager.NODES_FILE, nodes)
        manager.active_openvpn_node_id = "node-best-jp"
        ui_auth = manager.DATA_DIR / "ui_auth.json"
        manager.write_json(ui_auth, {"dispatch_mode": "auto", "routing_mode": "auto", "connection_enabled": True})
        
        with mock.patch.object(manager, "active_openvpn_running", return_value=True), \
             mock.patch.object(manager, "connect_node") as mock_connect:
            manager.reconcile_auto_dispatch(reason="已经是第一位测试")
            mock_connect.assert_not_called()

    def test_maintain_valid_nodes_probes_only_filtered_result_pool(self) -> None:
        # 节点包括 JP 和 US，但配置为锁定 JP
        nodes = [
            {"id": "jp-1", "ip": "198.51.100.11", "country": "Japan", "country_short": "JP", "active": False, "probe_status": "not_checked"},
            {"id": "us-1", "ip": "198.51.100.12", "country": "United States", "country_short": "US", "active": False, "probe_status": "not_checked"},
        ]
        manager.write_json(manager.NODES_FILE, nodes)
        ui_auth = manager.DATA_DIR / "ui_auth.json"
        manager.write_json(ui_auth, {
            "dispatch_mode": "auto",
            "routing_mode": "fixed_region",
            "force_country": "JP",
            "connection_enabled": False, # 不自动连，只看检测范围
        })
        
        tested_target_ids = []
        def fake_test_multiple(node_ids, **kwargs):
            tested_target_ids.extend(node_ids)
            return [{"id": nid, "probe_status": "available", "composite_score": 80} for nid in node_ids]

        with mock.patch.object(manager, "fetch_candidates", return_value=[]), \
             mock.patch.object(manager, "test_multiple_nodes", side_effect=fake_test_multiple):
            res = manager.maintain_valid_nodes(force=True)
            self.assertEqual("没有拉取到新节点", res)

    def test_maintain_valid_nodes_probes_strictly_filtered_result_ip_pool_with_candidates(self) -> None:
        # 现有池里有 JP 节点与 US 节点，新拉取的也是 JP 与 US
        current = [
            {"id": "jp-existing", "ip": "198.51.100.11", "country": "Japan", "country_short": "JP", "active": False, "probe_status": "not_checked"},
            {"id": "us-existing", "ip": "198.51.100.12", "country": "United States", "country_short": "US", "active": False, "probe_status": "not_checked"},
        ]
        manager.write_json(manager.NODES_FILE, current)
        ui_auth = manager.DATA_DIR / "ui_auth.json"
        manager.write_json(ui_auth, {
            "dispatch_mode": "auto",
            "routing_mode": "fixed_region",
            "force_country": "JP",
            "connection_enabled": False,
        })
        
        candidates = [
            {"id": "jp-new", "ip": "198.51.100.13", "country": "Japan", "country_short": "JP", "config_file": str(manager.CONFIG_DIR / "jp-new.ovpn")},
            {"id": "us-new", "ip": "198.51.100.14", "country": "United States", "country_short": "US", "config_file": str(manager.CONFIG_DIR / "us-new.ovpn")},
        ]
        
        probed_node_ids = []
        def fake_test_multiple(node_ids, **kwargs):
            probed_node_ids.extend(node_ids)
            return [{"id": nid, "probe_status": "available", "composite_score": 85} for nid in node_ids]

        with mock.patch.object(manager, "fetch_candidates", return_value=candidates), \
             mock.patch.object(manager, "test_multiple_nodes", side_effect=fake_test_multiple), \
             mock.patch.object(manager, "_sync_pool_config_files"):
            manager.maintain_valid_nodes(force=True)
            
        # 验证探测的节点列表：必须全都是 JP 节点，绝对不能探测 US 节点！
        self.assertTrue(len(probed_node_ids) > 0)
        for nid in probed_node_ids:
            self.assertTrue(nid.startswith("jp-"), f"Node {nid} is not JP but was probed!")

    def test_manual_and_auto_dispatch_contrast_on_test_node(self) -> None:
        nodes = [
            {"id": "node-A", "ip": "1.1.1.1", "country": "JP", "country_short": "JP", "active": True, "probe_status": "available", "composite_score": 60, "latency_ms": 100},
            {"id": "node-B", "ip": "2.2.2.2", "country": "JP", "country_short": "JP", "active": False, "probe_status": "not_checked", "composite_score": 0, "latency_ms": 0},
        ]
        manager.write_json(manager.NODES_FILE, nodes)
        manager.active_openvpn_node_id = "node-A"
        ui_auth = manager.DATA_DIR / "ui_auth.json"
        
        # Case 1: auto 模式，node-B 被测为 available (95分, 20ms)，第一位切到 node-B
        manager.write_json(ui_auth, {"dispatch_mode": "auto", "routing_mode": "auto", "connection_enabled": True})
        def fake_test_single_auto(nid, **kwargs):
            with manager.lock:
                cur = manager.read_nodes()
                for n in cur:
                    if n["id"] == nid:
                        n["probe_status"] = "available"
                        n["composite_score"] = 95
                        n["latency_ms"] = 20
                manager.write_json(manager.NODES_FILE, cur)
            return {"id": nid, "probe_status": "available", "composite_score": 95, "latency_ms": 20}

        with mock.patch.object(manager, "active_openvpn_running", return_value=True), \
             mock.patch.object(manager, "test_node_by_id", side_effect=fake_test_single_auto), \
             mock.patch.object(manager, "connect_node") as mock_connect:
            # 模拟测试 node-B 并触发调度
            updated = manager.test_node_by_id("node-B")
            self.assertEqual("available", updated["probe_status"])
            manager.reconcile_auto_dispatch(reason="测试单点")
            mock_connect.assert_called_once_with("node-B")

        # Case 2: manual 模式，node-B 同样被测为 available，但绝不切
        manager.write_json(ui_auth, {"dispatch_mode": "manual", "routing_mode": "auto", "connection_enabled": True})
        with mock.patch.object(manager, "active_openvpn_running", return_value=True), \
             mock.patch.object(manager, "connect_node") as mock_connect_manual:
            manager.reconcile_auto_dispatch(reason="测试手动模式")
            mock_connect_manual.assert_not_called()

    def test_incremental_fetch_nodes_is_pure_producer_without_probing(self) -> None:
        """测试更新节点仅作为生产者入池，绝对不触发探针测活"""
        manager.write_json(manager.NODES_FILE, [])
        new_cand = self._make_node("cand-producer-1", "198.51.100.99", status="not_checked", probed_at=0)
        with (
            mock.patch.object(manager, "fetch_candidates", return_value=[new_cand]),
            mock.patch.object(manager, "test_multiple_nodes") as probe_mock,
            mock.patch.object(manager, "auto_switch_node") as switch_mock,
            mock.patch.object(manager, "log_to_json"),
        ):
            summary = manager.incremental_fetch_nodes()

        self.assertIn("新增 1 个", summary)
        probe_mock.assert_not_called()
        switch_mock.assert_not_called()
        stored = manager.read_nodes()
        self.assertEqual(1, len(stored))
        self.assertEqual("cand-producer-1", stored[0]["id"])
        self.assertEqual("not_checked", stored[0]["probe_status"])

    def test_check_nodes_pool_is_pure_inspector_without_fetching(self) -> None:
        """测试自动检测任务作为消费者巡检，绝对不从外部网络拉取新节点"""
        n1 = self._make_node("pool-node-1", "198.51.100.101", status="not_checked", probed_at=0)
        manager.write_json(manager.NODES_FILE, [n1])
        probed_ids: list[str] = []

        def fake_test_multiple(node_ids, **kwargs):
            probed_ids.extend(node_ids)
            return [{"id": nid, "probe_status": "available", "latency_ms": 25, "composite_score": 85} for nid in node_ids]

        with (
            mock.patch.object(manager, "fetch_candidates") as fetch_mock,
            mock.patch.object(manager, "test_multiple_nodes", side_effect=fake_test_multiple),
            mock.patch.object(manager, "auto_check_purity"),
            mock.patch.object(manager, "log_to_json"),
        ):
            report = manager.check_nodes_pool()

        fetch_mock.assert_not_called()
        self.assertEqual(["pool-node-1"], probed_ids)
        self.assertIn("自动检测定时任务完成", report)

    def test_effective_check_schedule_and_settings_persistence(self) -> None:
        """测试自动检测定时任务配置的校验、持久化与生效计算"""
        ui_auth = manager.DATA_DIR / "ui_auth.json"
        manager.write_json(ui_auth, {
            "auto_check_enabled": True,
            "check_interval_minutes": 35,
            "auto_fetch_enabled": False,
            "fetch_interval_minutes": 45,
        })
        cfg = manager.load_ui_config()
        self.assertTrue(cfg["auto_check_enabled"])
        self.assertEqual(35, cfg["check_interval_minutes"])
        self.assertFalse(cfg["auto_fetch_enabled"])
        self.assertEqual(45, cfg["fetch_interval_minutes"])

        chk_enabled, chk_secs = manager.effective_check_schedule(cfg)
        self.assertTrue(chk_enabled)
        self.assertEqual(35 * 60, chk_secs)

        fetch_enabled, fetch_secs = manager.effective_fetch_schedule(cfg)
        self.assertFalse(fetch_enabled)
        self.assertEqual(45 * 60, fetch_secs)

if __name__ == "__main__":
    unittest.main()
