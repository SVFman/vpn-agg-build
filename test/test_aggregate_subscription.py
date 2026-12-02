"""Юнит-тесты aggregate_subscription.py (без сети: urllib и сон замокаются).

Запуск:  python3 -m unittest discover -s tests -v
Стабильная семантика, которую не должны ломать доработки:
декодирование, парсеры, дедуп-ключ, загрузка источников, формат сохранения.
"""
import base64
import datetime
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))

import aggregate_subscription as agg  # noqa: E402
import weekly_report as wr  # noqa: E402


UUID = "11111111-2222-3333-4444-555555555555"


def vless(extra="", host="93.184.216.34", port="443", uuid=UUID, remark="N"):
    return f"vless://{uuid}@{host}:{port}?{extra}#{remark}"


class TestDecode(unittest.TestCase):
    def test_base64_roundtrip(self):
        text = "vless://x\nss://y\n"
        enc = base64.b64encode(text.encode()).decode()
        self.assertEqual(agg.try_base64_decode(enc), text)

    def test_urlsafe_variant(self):
        text = "vmess://test-line_*_\n"
        enc = base64.urlsafe_b64encode(text.encode()).decode()
        self.assertEqual(agg.try_base64_decode(enc), text)

    def test_garbage_is_none(self):
        self.assertIsNone(agg.try_base64_decode("это не base64 !!!"))
        self.assertIsNone(agg.try_base64_decode(""))

    def test_scan_lines(self):
        text = "vless://a\n# comment\nss://b\ntrash\n"
        self.assertEqual(agg.scan_lines(text), ["vless://a", "ss://b"])

    def test_extract_configs_direct_and_b64(self):
        direct = agg.extract_configs("vless://a\n")
        self.assertEqual(direct, ["vless://a"])
        enc = base64.b64encode(b"ss://b\n").decode()
        self.assertEqual(agg.extract_configs(enc), ["ss://b"])
        self.assertEqual(agg.extract_configs("<html>error</html>"), [])


class TestSafeAddress(unittest.TestCase):
    def test_public_ip_ok(self):
        self.assertTrue(agg.is_safe_address("93.184.216.34"))
        self.assertTrue(agg.is_safe_address("2606:2800:220:1:248:1893:25c8:1946"))

    def test_gray_and_local_ip_rejected(self):
        for bad in ("10.0.0.1", "192.168.1.1", "172.16.0.9", "127.0.0.1", "::1",
                    "169.254.1.1", "224.0.0.1", "0.0.0.0"):
            self.assertFalse(agg.is_safe_address(bad), bad)

    def test_hostname_ok(self):
        self.assertTrue(agg.is_safe_address("example.com"))

    def test_local_hostnames_rejected(self):
        for bad in ("localhost", "LOCALHOST", "mypc.local", "foo.localhost", "localhost."):
            self.assertFalse(agg.is_safe_address(bad), bad)

    def test_trailing_dot_hostname_ok(self):
        self.assertTrue(agg.is_safe_address("example.com."))


class TestParseVless(unittest.TestCase):
    def test_full_reality(self):
        line = vless("security=reality&sni=a.com&pbk=KEY1&sid=01ab&flow=xtls-rprx-vision&type=tcp")
        p = agg.parse_vless(line)
        self.assertIsNotNone(p)
        self.assertEqual(p["protocol"], "vless")
        self.assertEqual(p["address"], "93.184.216.34")
        self.assertEqual(p["port"], 443)
        self.assertEqual(p["security"], "reality")
        self.assertEqual(p["pbk"], "KEY1")
        self.assertEqual(p["sid"], "01ab")
        self.assertEqual(p["sni"], "a.com")
        self.assertEqual(p["net"], "tcp")

    def test_sni_fallback_to_peer_then_host(self):
        p = agg.parse_vless(vless("security=tls&peer=peer.com"))
        self.assertEqual(p["sni"], "peer.com")
        # fallback на host работает для строк без tls-дефекта (security не tls)
        p = agg.parse_vless(vless("type=ws"))
        self.assertEqual(p["sni"], "93.184.216.34")

    def test_unsafe_ip_rejected(self):
        self.assertIsNone(agg.parse_vless(vless("security=tls", host="10.0.0.5")))

    def test_missing_fields_rejected(self):
        self.assertIsNone(agg.parse_vless("vless://@host:443?#x"))
        self.assertIsNone(agg.parse_vless("vless://zzz"))


class TestVlessDefect(unittest.TestCase):
    """№5: битые vless отбрасываются по СЫРЫМ query-параметрам."""

    def test_invalid_uuid(self):
        line = vless("security=tls&sni=a.com", uuid="not-a-uuid")
        self.assertEqual(agg.vless_defect(line), "vless: невалидный UUID")
        self.assertIsNone(agg.parse_vless(line))

    def test_valid_uuid_ok(self):
        self.assertIsNone(agg.vless_defect(vless("security=tls&sni=a.com")))

    def test_uppercase_uuid_ok(self):
        self.assertIsNone(agg.vless_defect(vless("security=tls&sni=a.com", uuid=UUID.upper())))

    def test_reality_without_pbk(self):
        line = vless("security=reality&sni=a.com")
        self.assertEqual(agg.vless_defect(line), "vless: reality без pbk")
        self.assertIsNone(agg.parse_vless(line))

    def test_reality_without_sni(self):
        line = vless("security=reality&pbk=K")
        self.assertEqual(agg.vless_defect(line), "vless: reality без sni")
        self.assertIsNone(agg.parse_vless(line))

    def test_reality_full_ok(self):
        self.assertIsNone(agg.vless_defect(vless("security=reality&sni=a.com&pbk=K")))

    def test_tls_without_any_sni_source(self):
        # суть сужённой редакции: parse_vless подставляет sni из host, поэтому
        # проверять надо сырые query — строка без sni/peer/host должна отбрасываться
        line = vless("security=tls")
        self.assertEqual(agg.vless_defect(line), "vless: tls без sni/peer/host")
        self.assertIsNone(agg.parse_vless(line))

    def test_tls_with_peer_only_ok(self):
        self.assertIsNone(agg.vless_defect(vless("security=tls&peer=p.com")))

    def test_tls_with_host_param_only_ok(self):
        self.assertIsNone(agg.vless_defect(vless("security=tls&host=h.com")))

    def test_security_none_not_checked(self):
        self.assertIsNone(agg.vless_defect(vless("type=ws")))


class TestOtherSchemeSafety(unittest.TestCase):
    """№4: единая проверка адреса для остальных протоколов."""

    SS_SIP002 = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@{host}:8388#P"  # aes-256-gcm:password

    def test_trojan_local_rejected(self):
        parsed, reason = agg.process_line("trojan://pass@localhost:443?sni=a.com#T")
        self.assertIsNone(parsed)
        self.assertEqual(reason, "trojan: серый/локальный IP")

    def test_trojan_gray_ip_rejected(self):
        parsed, reason = agg.process_line("trojan://pass@192.168.1.3:443#T")
        self.assertEqual(reason, "trojan: серый/локальный IP")

    def test_trojan_ok(self):
        parsed, reason = agg.process_line("trojan://pass@example.com:443?sni=a.com#T")
        self.assertIsNone(parsed)
        self.assertIsNone(reason)

    def test_ss_sip002_rejected_and_kept(self):
        parsed, reason = agg.process_line(self.SS_SIP002.format(host="10.0.0.9"))
        self.assertEqual(reason, "ss: серый/локальный IP")
        parsed, reason = agg.process_line(self.SS_SIP002.format(host="93.184.216.34"))
        self.assertIsNone(reason)

    def test_ss_legacy_base64_rejected_and_kept(self):
        for host, expected_reason in (("127.0.0.1", "ss: серый/локальный IP"), ("93.184.216.34", None)):
            line = "ss://" + base64.b64encode(f"aes-256-gcm:pass@{host}:8388".encode()).decode()
            parsed, reason = agg.process_line(line)
            self.assertEqual(reason, expected_reason, line)

    def test_ss_unparseable_kept(self):
        parsed, reason = agg.process_line("ss://!!!not-base64!!!")
        self.assertIsNone(reason)

    def test_hysteria2_tuic_wireguard_rejected(self):
        for scheme in ("hy2", "hysteria2", "tuic", "wireguard"):
            parsed, reason = agg.process_line(f"{scheme}://pass@10.1.2.3:443#X")
            self.assertEqual(reason, f"{scheme}: серый/локальный IP", scheme)

    def test_hysteria2_ok(self):
        parsed, reason = agg.process_line("hysteria2://pass@hy2.example.com:443#X")
        self.assertIsNone(reason)

    def test_vless_rejected_reason_counted(self):
        parsed, reason = agg.process_line("vless://bad@93.184.216.34:443?security=tls&sni=a.com#X")
        self.assertIsNone(parsed)
        self.assertEqual(reason, "vless: невалидный UUID")


class TestParseVmess(unittest.TestCase):
    def vmess(self, **over):
        data = {"add": "93.184.216.34", "port": 443, "id": UUID,
                "net": "ws", "tls": "tls", "sni": "a.com", "path": "/p"}
        data.update(over)
        raw = base64.b64encode(json.dumps(data).encode()).decode()
        return "vmess://" + raw

    def test_good(self):
        p = agg.parse_vmess(self.vmess())
        self.assertIsNotNone(p)
        self.assertEqual(p["protocol"], "vmess")
        self.assertEqual(p["net"], "ws")
        self.assertEqual(p["security"], "tls")
        self.assertEqual(p["sni"], "a.com")

    def test_unsafe_rejected(self):
        self.assertIsNone(agg.parse_vmess(self.vmess(add="192.168.0.1")))

    def test_broken_rejected(self):
        self.assertIsNone(agg.parse_vmess("vmess://not_base64!!!"))
        self.assertIsNone(agg.parse_vmess("vmess://" + base64.b64encode(b"[1,2,3]").decode()))

    def test_tls_flag_variants(self):
        self.assertEqual(agg.parse_vmess(self.vmess(tls=""))["security"], "none")
        self.assertEqual(agg.parse_vmess(self.vmess(tls="1"))["security"], "tls")


class TestDedupKey(unittest.TestCase):
    def test_same_node_differs_only_by_remark(self):
        a = agg.make_dedup_key(vless("security=reality&sni=a.com&pbk=K&sid=1", remark="A"))
        b = agg.make_dedup_key(vless("security=reality&sni=a.com&pbk=K&sid=1", remark="B"))
        self.assertEqual(a, b)

    def test_differs_by_reality_params(self):
        a = agg.make_dedup_key(vless("security=reality&sni=a.com&pbk=K1&sid=1"))
        b = agg.make_dedup_key(vless("security=reality&sni=a.com&pbk=K2&sid=1"))
        self.assertNotEqual(a, b)

    def test_differs_by_transport(self):
        a = agg.make_dedup_key(vless("security=tls&sni=a.com&type=ws"))
        b = agg.make_dedup_key(vless("security=tls&sni=a.com&type=grpc"))
        self.assertNotEqual(a, b)

    def test_raw_key_for_other_schemes(self):
        line = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@93.184.216.34:8388#SS1"
        key = agg.make_dedup_key(line)
        self.assertEqual(key, ("raw", line.split("#", 1)[0]))
        self.assertEqual(key, agg.make_dedup_key(line + "-remark"))


class TestSources(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, "sources.txt")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_markers_and_comments(self):
        with open(self.path, "w", encoding="utf-8") as f:
            f.write(
                "# комментарий\n"
                "!https://a/1.txt\n"
                "@https://b/2.txt\n"
                "https://c/3.txt\n"
                "\n"
                "!file:mirrors/KvRuVPN.txt\n"
            )
        old_cwd = os.getcwd()
        os.chdir(self.tmp)
        try:
            trusted, cepreu54, checked = agg.load_sources("sources.txt")
        finally:
            os.chdir(old_cwd)
        self.assertEqual(trusted, ["https://a/1.txt", "file://" + os.path.join(self.tmp, "mirrors/KvRuVPN.txt")])
        self.assertEqual(cepreu54, ["https://b/2.txt"])
        self.assertEqual(checked, ["https://c/3.txt"])


class TestSave(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.old_out = agg.OUT_DIR
        agg.OUT_DIR = os.path.join(self.tmp, "subscription")

    def tearDown(self):
        agg.OUT_DIR = self.old_out
        shutil.rmtree(self.tmp)

    def read(self, name):
        with open(os.path.join(agg.OUT_DIR, name), encoding="utf-8") as f:
            return f.read()

    def test_pair_written(self):
        agg.save_subscription(["a", "b"], "grp")
        self.assertEqual(self.read("grp.txt"), "a\nb\n")
        raw = self.read("grp_base64.txt")
        self.assertEqual(base64.b64decode(raw).decode(), "a\r\nb")

    def test_empty_raises_and_writes_nothing(self):
        with self.assertRaises(agg.AggregationError):
            agg.save_subscription([], "grp")
        self.assertFalse(os.path.exists(os.path.join(agg.OUT_DIR, "grp.txt")))

    def test_no_tmp_leftover_after_save(self):
        agg.save_subscription(["a"], "grp")
        files = os.listdir(agg.OUT_DIR)
        self.assertEqual(sorted(files), ["grp.txt", "grp_base64.txt"])

    def _plant_old(self, prefix, count):
        os.makedirs(agg.OUT_DIR, exist_ok=True)
        old = [f"ss://old-{i}" for i in range(count)]
        with open(os.path.join(agg.OUT_DIR, f"{prefix}.txt"), "w") as f:
            f.write("\n".join(old) + "\n")
        return "\n".join(old) + "\n"

    def test_shrink_rejected_files_untouched(self):
        old = self._plant_old("grp", 100)
        with self.assertRaises(agg.ShrinkRejected):
            agg.save_subscription([f"ss://new-{i}" for i in range(30)], "grp")
        self.assertEqual(self.read("grp.txt"), old)  # прежний файл не тронут
        self.assertEqual(sorted(os.listdir(agg.OUT_DIR)), ["grp.txt"])  # .tmp не осталось, base64 не появился

    def test_shrink_boundary_50_percent_allowed(self):
        self._plant_old("grp", 100)
        agg.save_subscription([f"ss://n{i}" for i in range(50)], "grp")  # ровно 50% — это не деградация
        self.assertEqual(len(self.read("grp.txt").splitlines()), 50)

    def test_small_baseline_not_protected(self):
        self._plant_old("grp", agg.SHRINK_BASELINE_MIN - 1)
        agg.save_subscription(["ss://a"], "grp")  # 19 -> 1 строка: защита не включается
        self.assertEqual(self.read("grp.txt"), "ss://a\n")

    def test_allow_shrink_forces_write(self):
        self._plant_old("grp", 100)
        agg.save_subscription([f"ss://n{i}" for i in range(30)], "grp", allow_shrink=True)
        self.assertEqual(len(self.read("grp.txt").splitlines()), 30)
        self.assertTrue(os.path.exists(os.path.join(agg.OUT_DIR, "grp_base64.txt")))

    def test_igareck_ratio_allows_cycle_swing(self):
        # Шестая ревизия: генератор автора «дышит» (176–1369 конфигов между циклами),
        # поэтому 495 из 1067 (46%) — штатная просадка igareck-группы, не деградация.
        self._plant_old("grp", 1067)
        agg.save_subscription([f"ss://n{i}" for i in range(495)], "grp",
                              shrink_ratio=agg.SHRINK_RATIO_IGARECK)
        self.assertEqual(len(self.read("grp.txt").splitlines()), 495)

    def test_igareck_ratio_still_rejects_collapse(self):
        # Коллапс источника (перемещён/заменён/обрезан): 100 из 1067 (9%) ниже порога 15%.
        self._plant_old("grp", 1067)
        with self.assertRaises(agg.ShrinkRejected):
            agg.save_subscription([f"ss://n{i}" for i in range(100)], "grp",
                                  shrink_ratio=agg.SHRINK_RATIO_IGARECK)
        self.assertEqual(len(self.read("grp.txt").splitlines()), 1067)  # прежний файл цел

    # ---- правка 9.3-1: порог cepreu54 15% (clean-2 «дышит» 266–996 строк) ----

    def test_cepreu_ratio_allows_cycle_swing(self):
        # clean-2 — авто-срез живых серверов, по журналу 266–996 строк (x3,8):
        # файл записан на пике (812), спад к норме — 275 (34%) — штатная
        # просадка cepreu54-группы, не деградация (шаблон #24/#28/#29/#30).
        self._plant_old("grp", 812)
        agg.save_subscription([f"ss://n{i}" for i in range(275)], "grp",
                              shrink_ratio=agg.SHRINK_RATIO_CEPREU)
        self.assertEqual(len(self.read("grp.txt").splitlines()), 275)

    def test_cepreu_ratio_still_rejects_collapse(self):
        # Коллапс: clean-2 исчез — остаются clean+clean-3 (~28 из 812, 3,4%),
        # ниже порога 15% — красный прогон, прежний файл цел.
        self._plant_old("grp", 812)
        with self.assertRaises(agg.ShrinkRejected):
            agg.save_subscription([f"ss://n{i}" for i in range(28)], "grp",
                                  shrink_ratio=agg.SHRINK_RATIO_CEPREU)
        self.assertEqual(len(self.read("grp.txt").splitlines()), 812)

    def test_cepreu_ratio_boundary_15_percent_allowed(self):
        # Ровно 15% — не деградация: отказ только при строгом < old * ratio.
        self._plant_old("grp", 200)
        agg.save_subscription([f"ss://n{i}" for i in range(30)], "grp",
                              shrink_ratio=agg.SHRINK_RATIO_CEPREU)
        self.assertEqual(len(self.read("grp.txt").splitlines()), 30)

    def test_max_lines_trim(self):
        agg.save_subscription([f"ss://{i}" for i in range(agg.MAX_LINES + 5)], "grp")
        self.assertEqual(len(self.read("grp.txt").splitlines()), agg.MAX_LINES)


class TestFetchSource(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        # общий дедлайн (№1) — глобальное состояние модуля: сбрасываем, чтобы
        # тесты не зависели от порядка выполнения
        agg._global_deadline = None
        # глушим троттлинг домена: он использует тот же time.sleep и
        # хранит состояние в глобальном реестре, что мешает точным проверкам
        patcher = mock.patch.object(agg, "_wait_slot")
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        agg._domain_last_req.clear()
        shutil.rmtree(self.tmp)

    def test_success(self):
        resp = mock.MagicMock()
        resp.read.return_value = b"vless://a\n"
        resp.__enter__.return_value = resp
        with mock.patch("urllib.request.urlopen", return_value=resp):
            self.assertEqual(agg.fetch_source("https://x/1.txt"), "vless://a\n")

    def test_file_url(self):
        path = os.path.join(self.tmp, "src.txt")
        with open(path, "w") as f:
            f.write("ss://b\n")
        self.assertEqual(agg.fetch_source("file://" + path), "ss://b\n")

    @staticmethod
    def _http_error(code, retry_after=None):
        headers = {"Retry-After": str(retry_after)} if retry_after else {}
        return urllib.error.HTTPError("u", code, "e", headers, None)

    def test_meta_records_status_bytes_ms(self):
        """Восьмая ревизия: телеметрия загрузки пишется в _fetch_meta."""
        resp = mock.MagicMock()
        resp.status = 200
        resp.read.return_value = b"vless://a\n"
        resp.__enter__.return_value = resp
        with mock.patch("urllib.request.urlopen", return_value=resp):
            agg.fetch_with_cache("https://x/meta1.txt")
        meta = agg._fetch_meta["https://x/meta1.txt"]
        self.assertEqual(meta["status"], 200)
        self.assertEqual(meta["bytes"], 10)
        self.assertGreaterEqual(meta["ms"], 0)

    def test_meta_keeps_http_code_on_404(self):
        """Код отказа виден в телеметрии — 403/404 отличимы от таймаута."""
        with mock.patch("urllib.request.urlopen", side_effect=self._http_error(404)), \
             mock.patch("time.sleep"):
            with self.assertRaises(urllib.error.HTTPError):
                agg.fetch_source("https://x/meta404.txt")
        self.assertEqual(agg._fetch_meta["https://x/meta404.txt"]["status"], 404)

    def test_file_url_meta(self):
        path = os.path.join(self.tmp, "src_meta.txt")
        with open(path, "w") as f:
            f.write("ss://b\n")
        agg.fetch_source("file://" + path)
        meta = agg._fetch_meta["file://" + path]
        self.assertEqual(meta["status"], "file")
        self.assertEqual(meta["bytes"], len("ss://b\n"))

    def test_retry_then_success(self):
        err = self._http_error(429, retry_after=1)
        ok = mock.MagicMock()
        ok.read.return_value = b"data"
        ok.__enter__.return_value = ok
        sleeps = []
        with mock.patch("urllib.request.urlopen", side_effect=[err, ok]), \
             mock.patch("time.sleep", side_effect=sleeps.append):
            self.assertEqual(agg.fetch_source("https://x/1.txt"), "data")
        self.assertEqual(len(sleeps), 1)  # одна пауза ретрая, без бэкоффов и троттлинга
        self.assertGreaterEqual(sleeps[0], 1.0)   # Retry-After = 1
        self.assertLessEqual(sleeps[0], 4.0)      # + jitter

    def test_no_retry_on_404(self):
        with mock.patch("urllib.request.urlopen", side_effect=self._http_error(404)), \
             mock.patch("time.sleep") as ms:
            with self.assertRaises(urllib.error.HTTPError):
                agg.fetch_source("https://x/1.txt")
            ms.assert_not_called()

    def test_exhausted_retries_raise(self):
        with mock.patch("urllib.request.urlopen", side_effect=self._http_error(429, 1)), \
             mock.patch("time.sleep"):
            with self.assertRaises(urllib.error.HTTPError):
                agg.fetch_source("https://x/1.txt")

    def test_retry_after_capped_at_60(self):
        sleeps = []
        ok = mock.MagicMock()
        ok.read.return_value = b"data"
        ok.__enter__.return_value = ok
        with mock.patch("urllib.request.urlopen",
                        side_effect=[self._http_error(429, retry_after=600), ok]), \
             mock.patch("time.sleep", side_effect=sleeps.append):
            self.assertEqual(agg.fetch_source("https://x/1.txt"), "data")
        self.assertEqual(len(sleeps), 1)
        self.assertLessEqual(sleeps[0], agg.RETRY_AFTER_CAP)
        self.assertGreaterEqual(sleeps[0], agg.RETRY_AFTER_CAP - 1)

    def test_zero_deadline_refuses_to_start(self):
        with mock.patch.object(agg, "FETCH_DEADLINE_SECS", 0), \
             mock.patch("urllib.request.urlopen") as urlopen, \
             mock.patch("time.sleep"):
            with self.assertRaises(TimeoutError):
                agg.fetch_source("https://x/1.txt")
            urlopen.assert_not_called()

    def test_deadline_blocks_useless_retry_sleep(self):
        # Дедлайн почти исчерпан: злой Retry-After не должен приводить к бесполезному сну
        with mock.patch.object(agg, "FETCH_DEADLINE_SECS", 10), \
             mock.patch("urllib.request.urlopen",
                        side_effect=self._http_error(429, retry_after=600)), \
             mock.patch("time.sleep") as ms:
            with self.assertRaises(TimeoutError):
                agg.fetch_source("https://x/1.txt")
            ms.assert_not_called()

    def test_process_deadline_lazy_init(self):
        """№1: общий дедлайн лениво привязывается к моменту первого вызова."""
        agg._global_deadline = None
        self.addCleanup(setattr, agg, "_global_deadline", None)
        before = time.monotonic()
        deadline = agg._process_deadline()
        self.assertAlmostEqual(
            deadline - before, agg.FETCH_DEADLINE_SECS, delta=1.0)

    def test_global_deadline_shared_between_sources(self):
        """№1: бюджет общий — исчерпанный дедлайн останавливает и второй источник.

        Новая «волна» (вторая порция источников при переполнении пула потоков,
        а также cepreu54/checked после igareck) свежие 180 с не получает: при
        массовом сбое сборка падает быстро сама, а не убивается по timeout.
        """
        agg._global_deadline = time.monotonic() - 1  # бюджет исчерпан «первой волной»
        self.addCleanup(setattr, agg, "_global_deadline", None)
        with mock.patch("urllib.request.urlopen") as urlopen, \
             mock.patch("time.sleep"):
            with self.assertRaises(TimeoutError):
                agg.fetch_source("https://x/2.txt")
            urlopen.assert_not_called()


class TestFetchBatch(unittest.TestCase):
    def test_partial_failure_ok(self):
        """№9: fetch_batch возвращает per-source статистику в порядке urls."""
        with mock.patch.object(agg, "fetch_source",
                               side_effect=["vless://a\nss://b\n", RuntimeError("boom")]):
            sources = agg.fetch_batch(["https://ok/1", "https://bad/2"], "T")
        self.assertEqual([s["url"] for s in sources], ["https://ok/1", "https://bad/2"])
        self.assertEqual(sources[0]["raw_count"], 2)
        # vless://a отклоняется парсером (невалидный UUID), ss://b принимается
        self.assertEqual([ln for ln, _ in sources[0]["records"]], ["ss://b"])
        self.assertEqual(sources[0]["rejects"], {"vless: невалидный UUID": 1})
        self.assertIsNone(sources[0]["error"])
        self.assertEqual(sources[1]["error"], "boom")
        self.assertEqual(sources[1]["records"], [])

    def test_rejects_attributed_to_source(self):
        """№9: каждый отброс привязан к своему источнику (разбор на стадии загрузки)."""
        bad_vless = "vless://bad@93.184.216.34:443?security=tls&sni=a.com#X"
        gray_ss = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@10.0.0.9:8388#GRAY"
        good = vless("security=tls&sni=a.com")
        with mock.patch.object(agg, "fetch_source",
                               side_effect=[good + "\n" + bad_vless + "\n", gray_ss + "\n"]):
            sources = agg.fetch_batch(["https://a/1", "https://b/2"], "T")
        self.assertEqual(sources[0]["rejects"], {"vless: невалидный UUID": 1})
        self.assertEqual(sources[0]["raw_count"], 2)
        self.assertEqual(sources[1]["rejects"], {"ss: серый/локальный IP": 1})

    def test_zero_lines_marked(self):
        with mock.patch.object(agg, "fetch_source", return_value="<html>err</html>"):
            sources = agg.fetch_batch(["https://a/1"], "T")
        self.assertEqual(sources[0]["raw_count"], 0)
        self.assertIsNone(sources[0]["error"])

    def test_all_failed_raises(self):
        with mock.patch.object(agg, "fetch_source", side_effect=RuntimeError("down")):
            with self.assertRaises(agg.AggregationError):
                agg.fetch_batch(["https://a/1", "https://b/2"], "T")

    def test_batch_records_telemetry(self):
        """Восьмая ревизия: fetch_batch заполняет http/ms/bytes на источник."""
        text = "vless://a\nss://b\n"
        with mock.patch.object(agg, "fetch_source", return_value=text):
            sources = agg.fetch_batch(["https://ok/tele"], "T")
        s = sources[0]
        self.assertEqual(s["bytes"], len(text))
        self.assertEqual(s["http"], "")            # fetch_source замокан — meta нет
        self.assertGreaterEqual(s["ms"], 0)        # fetch_with_cache мерит длительность

    def test_batch_error_keeps_http_from_meta(self):
        """Код отказа из телеметрии попадает в статистику источника."""
        bad = "https://bad/tele"
        agg._fetch_meta[bad] = {"status": 403, "ctype": None, "bytes": 0}
        self.addCleanup(agg._fetch_meta.pop, bad, None)
        with mock.patch.object(agg, "fetch_source",
                               side_effect=["vless://a\n", RuntimeError("HTTP Error 403")]):
            sources = agg.fetch_batch(["https://ok/tele", bad], "T")
        self.assertEqual(sources[1]["error"], "HTTP Error 403")
        self.assertEqual(sources[1]["http"], "403")
        self.assertIsNone(sources[1]["bytes"])


class TestRunGroup(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.old_out = agg.OUT_DIR
        agg.OUT_DIR = os.path.join(self.tmp, "subscription")
        self.old_stats = agg.STATS_LOG
        agg.STATS_LOG = os.path.join(self.tmp, "stats", "sources_log.csv")

    def tearDown(self):
        agg.STATS_LOG = self.old_stats
        agg.OUT_DIR = self.old_out
        shutil.rmtree(self.tmp)

    def read(self, name):
        with open(os.path.join(agg.OUT_DIR, name), encoding="utf-8") as f:
            return f.read()

    def test_dedup_drops_broken_and_duplicates(self):
        raw = "\n".join([
            vless("security=reality&sni=a.com&pbk=K1&sid=1&type=tcp", remark="A"),
            vless("security=reality&sni=a.com&pbk=K1&sid=1&type=tcp", remark="A-dup"),
            "vless://zzz",  # битая строка vless
            "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@93.184.216.34:8388#SS1",
        ])
        with mock.patch.object(agg, "fetch_source", return_value=raw):
            agg.run_group(["https://x/1"], "G", "grp", dedup=True)
        content = self.read("grp.txt").splitlines()
        self.assertEqual(len(content), 2)
        self.assertIn(vless("security=reality&sni=a.com&pbk=K1&sid=1&type=tcp", remark="A"), content)
        self.assertIn("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@93.184.216.34:8388#SS1", content)

    def test_no_dedup_keeps_all(self):
        raw = vless("security=tls&sni=a.com") + "\n" + vless("security=tls&sni=a.com")
        with mock.patch.object(agg, "fetch_source", return_value=raw):
            agg.run_group(["https://x/1"], "G", "grp", dedup=False)
        self.assertEqual(len(self.read("grp.txt").splitlines()), 2)

    def test_safety_filter_applies_in_dedup_mode(self):
        raw = "\n".join([
            self.SS_SAFE,
            "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@10.0.0.9:8388#GRAY",
            vless("security=reality&sni=a.com"),  # reality без pbk
        ])
        with mock.patch.object(agg, "fetch_source", return_value=raw):
            agg.run_group(["https://x/1"], "G", "grp", dedup=True)
        content = self.read("grp.txt").splitlines()
        self.assertEqual(content, [self.SS_SAFE])

    SS_SAFE = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@93.184.216.34:8388#SS1"

    def test_dedup_stats_intra_cross(self):
        """№9: дубли внутри источника и между источниками считаются раздельно."""
        line_x = vless("security=tls&sni=a.com")
        line_y = vless("security=tls&sni=b.com")
        src_a = line_x + "\n" + line_x + "\n" + line_y       # дубль внутри A
        src_b = line_x + "\n" + vless("security=tls&sni=c.com")  # X перекрыт источником A
        with mock.patch.object(agg, "fetch_source", side_effect=[src_a, src_b]):
            stats = agg.run_group(["https://a/1", "https://b/2"], "G", "grp", dedup=True)
        self.assertEqual(stats["kept"], 3)          # X(A), Y(A), C(B)
        self.assertEqual(stats["intra"], [1, 0])
        self.assertEqual(stats["cross"], [0, 1])
        self.assertEqual(stats["contribution"], [2, 1])

    def test_unique_counts_in_stats(self):
        """Восьмая ревизия: uniq — серверы, которых нет ни в одном другом источнике."""
        x = vless("security=tls&sni=a.com")
        y = vless("security=tls&sni=b.com")
        z = vless("security=tls&sni=c.com")
        with mock.patch.object(agg, "fetch_source",
                               side_effect=[x + "\n" + y + "\n" + x, y + "\n" + z]):
            stats = agg.run_group(["https://a/1", "https://b/2"], "G", "grp", dedup=True)
        self.assertEqual(stats["uniq"], [1, 1])     # a — только у A, c — только у B
        self.assertEqual(stats["names"], ["1", "2"])
        self.assertEqual(len(stats["hashes"]), 2)

    def test_tcp_raw_classes_counted(self):
        """№9: счётчик tcp/raw (reality отдельно), другие транспорты не считаются."""
        r = vless("security=reality&sni=a.com&pbk=K&type=tcp")
        t1 = vless("security=tls&sni=a.com&type=tcp")
        t2 = vless("security=tls&sni=b.com&type=raw")
        w = vless("security=tls&sni=a.com&type=ws")
        with mock.patch.object(agg, "fetch_source", return_value="\n".join([r, t1, t2, w])):
            stats = agg.run_group(["https://a/1"], "G", "grp", dedup=True)
        self.assertEqual(stats["raw_classes"], {"reality": 1, "other": 2})

    def test_all_sources_down_leaves_files(self):
        with mock.patch.object(agg, "fetch_source", side_effect=RuntimeError("down")):
            with self.assertRaises(agg.AggregationError):
                agg.run_group(["https://x/1"], "G", "grp", dedup=True)
        self.assertFalse(os.path.exists(os.path.join(agg.OUT_DIR, "grp.txt")))

    def test_empty_urls_skips(self):
        self.assertFalse(agg.run_group([], "G", "grp", dedup=True))
        self.assertFalse(os.path.exists(os.path.join(agg.OUT_DIR, "grp.txt")))

    def test_shrink_rejection_propagates(self):
        os.makedirs(agg.OUT_DIR, exist_ok=True)
        old = "\n".join(f"ss://old-{i}" for i in range(100)) + "\n"
        with open(os.path.join(agg.OUT_DIR, "grp.txt"), "w") as f:
            f.write(old)
        with mock.patch.object(agg, "fetch_source", return_value="ss://one\n"):
            with self.assertRaises(agg.ShrinkRejected):
                agg.run_group(["https://x/1"], "G", "grp", dedup=True)
        self.assertEqual(self.read("grp.txt"), old)

    # ---- правка 9.2-1: dup_inside по локальному множеству ключей источника ----

    def test_dup_inside_independent_of_source_order(self):
        """Два идентичных источника — dup_inside одинаков (было 1 и 0)."""
        line_x = vless("security=tls&sni=a.com")
        line_y = vless("security=tls&sni=b.com")
        src = line_x + "\n" + line_x + "\n" + line_y
        with mock.patch.object(agg, "fetch_source", side_effect=[src, src]):
            stats = agg.run_group(["https://a/1", "https://b/2"], "G", "grp", dedup=True)
        self.assertEqual(stats["intra"], [1, 1])
        self.assertEqual(stats["cross"], [0, 2])
        self.assertEqual(stats["contribution"], [2, 0])
        self.assertEqual(stats["kept"], 2)

    def test_late_source_local_repeats_counted_intra(self):
        """Повтор общих ключей у позднего источника — intra, не cross."""
        x = vless("security=tls&sni=a.com")
        y = vless("security=tls&sni=b.com")
        with mock.patch.object(agg, "fetch_source",
                               side_effect=[x + "\n" + y, x + "\n" + x + "\n" + x]):
            stats = agg.run_group(["https://a/1", "https://b/2"], "G", "grp", dedup=True)
        self.assertEqual(stats["intra"], [0, 2])    # два повтора X внутри B
        self.assertEqual(stats["cross"], [0, 1])    # только первое появление X
        self.assertEqual(stats["contribution"], [2, 0])
        self.assertEqual(stats["kept"], 2)

    def test_dedup_identity_and_output_unchanged(self):
        """Тождество строк = вклад + intra + cross; вывод не зависит от правки."""
        x = vless("security=tls&sni=a.com")
        y = vless("security=tls&sni=b.com")
        z = vless("security=tls&sni=c.com")
        with mock.patch.object(agg, "fetch_source",
                               side_effect=[x + "\n" + x + "\n" + y,
                                            y + "\n" + z + "\n" + z]):
            stats = agg.run_group(["https://a/1", "https://b/2"], "G", "grp", dedup=True)
        raws = [3, 3]
        for i in (0, 1):
            self.assertEqual(
                raws[i],
                stats["contribution"][i] + stats["intra"][i] + stats["cross"][i])
        self.assertEqual(sum(stats["intra"]) + sum(stats["cross"]),
                         sum(raws) - stats["kept"])
        self.assertEqual(sorted(self.read("grp.txt").splitlines()),
                         sorted([x, y, z]))


class TestSummary(unittest.TestCase):
    """№9: markdown-сводка по источникам в $GITHUB_STEP_SUMMARY."""

    @staticmethod
    def _stats():
        line = vless("security=tls&sni=a.com")
        src_ok = {"url": "https://a/1.txt", "raw_count": 3,
                  "records": [(line, agg.parse_config_line(line))],
                  "rejects": {"vless: невалидный UUID": 2}, "error": None,
                  "http": "200", "ms": 412, "bytes": 900}
        src_zero = {"url": "https://z/0.txt", "raw_count": 0, "records": [], "rejects": {}, "error": None,
                    "http": "200", "ms": 55, "bytes": 12}
        src_err = {"url": "https://e/1|pipe.txt", "raw_count": 0, "records": [], "rejects": {},
                   "error": "HTTP Error 429", "http": "429", "ms": None, "bytes": None}
        return {
            "label": "G", "prefix": "grp", "sources": [src_ok, src_zero, src_err],
            "names": ["a/1", "z/0", "e/1"],
            "hashes": ["abcd1234", "eeee1111", ""],
            "uniq": [1, 0, 0],
            "intra": [1, 0, 0], "cross": [0, 0, 0],
            "contribution": [1, 0, 0], "kept": 1,
            "raw_classes": {"reality": 1, "other": 2},
        }

    def test_table_rows(self):
        md = agg.format_summary([self._stats()])
        self.assertIn("| Источник | Строк | Откл. при разборе | Дублей внутри | Перекрыт др. ист. | В файле | КПД | Уник | Хеш | Дата автора | HTTP | мс | Статус |", md)
        self.assertIn("| https://a/1.txt | 3 | 2 (uuid 2) | 1 | 0 | 1 | 33% | 1 | abcd1234 | — | 200 | 412 | ok |", md)
        self.assertIn("| https://z/0.txt | 0 | 0 | 0 | 0 | 0 | — | 0 | eeee1111 | — | 200 | 55 | **0 строк** |", md)
        self.assertIn("| https://e/1\\|pipe.txt | — | — | — | — | — | — | — | — | — | 429 | — | ERR: HTTP Error 429 |", md)
        self.assertIn("| **Итого grp** | 3 | 2 | 1 | 0 | 1 | 33% | 1 | — |  |  |  | |", md)
        self.assertIn("| tcp/raw + reality (блокируемый ТСПУ) | 1 |", md)
        self.assertIn("| tcp/raw прочие | 2 |", md)

    def test_author_date_column(self):
        """Девятая ревизия: дата из шапки источника видна в сводке."""
        st = self._stats()
        st["sources"][0]["src_ts"] = "2026-11-26T09:59:00+03:00"
        md = agg.format_summary([st])
        self.assertIn("| https://a/1.txt | 3 | 2 (uuid 2) | 1 | 0 | 1 | 33% | 1 | abcd1234 | 2026-11-26 | 200 | 412 | ok |", md)

    def test_stats_without_eighth_fields_render(self):
        """Восьмая ревизия: сводка не падает без names/hashes/uniq и телеметрии."""
        st = self._stats()
        for k in ("names", "hashes", "uniq"):
            st.pop(k)
        for s in st["sources"]:
            for k in ("http", "ms", "bytes", "src_ts"):
                s.pop(k, None)
        md = agg.format_summary([st])
        self.assertIn("| https://a/1.txt | 3 | 2 (uuid 2) | 1 | 0 | 1 | 33% | 0 | — | — | — | — | ok |", md)

    def test_pipe_in_url_escaped(self):
        md = agg.format_summary([self._stats()])
        self.assertIn("https://e/1\\|pipe.txt", md)

    def test_write_summary_to_env_file(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        path = os.path.join(tmp, "summary.md")
        with mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": path}):
            agg.write_summary("## t\n| a | b |\n")
        with open(path, encoding="utf-8") as f:
            self.assertIn("| a | b |", f.read())

    def test_write_summary_without_env_ok(self):
        env = {k: v for k, v in os.environ.items() if k != "GITHUB_STEP_SUMMARY"}
        with mock.patch.dict(os.environ, env, clear=True):
            agg.write_summary("x")  # не падает и ничего не пишет


class TestXhttpSubscription(unittest.TestCase):
    """№6: отдельные подписки только из xhttp/grpc (splithttp = синоним xhttp)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.old_out = agg.OUT_DIR
        agg.OUT_DIR = os.path.join(self.tmp, "subscription")
        self.old_stats = agg.STATS_LOG
        agg.STATS_LOG = os.path.join(self.tmp, "stats", "sources_log.csv")

    def tearDown(self):
        agg.STATS_LOG = self.old_stats
        agg.OUT_DIR = self.old_out
        shutil.rmtree(self.tmp)

    def read(self, name):
        with open(os.path.join(agg.OUT_DIR, name), encoding="utf-8") as f:
            return f.read()

    XHTTP = vless("security=reality&sni=a.com&pbk=K&type=xhttp")
    GRPC = vless("security=tls&sni=a.com&type=grpc")
    SPLIT = vless("security=tls&sni=b.com&type=splithttp")
    WS = vless("security=tls&sni=a.com&type=ws")
    SS = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@93.184.216.34:8388#SS1"

    def test_transport_of(self):
        self.assertEqual(agg.transport_of(self.XHTTP), "xhttp")
        self.assertEqual(agg.transport_of(self.GRPC), "grpc")
        self.assertEqual(agg.transport_of(self.SPLIT), "xhttp")  # синоним
        self.assertEqual(agg.transport_of(self.WS), "ws")
        self.assertEqual(agg.transport_of(self.SS), "")
        vmess = agg.parse_vmess("vmess://" + base64.b64encode(json.dumps(
            {"add": "1.2.3.4", "port": 443, "id": UUID, "net": "xhttp"}).encode()).decode())
        self.assertEqual(agg.transport_of("vmess://x", vmess), "xhttp")

    def test_pair_written_only_xhttp_grpc(self):
        n = agg.save_xhttp_subscription([self.XHTTP, self.WS, self.GRPC, self.SPLIT, self.SS], "grp")
        self.assertEqual(n, 3)
        self.assertEqual(sorted(os.listdir(agg.OUT_DIR)),
                         ["grp_xhttp.txt", "grp_xhttp_base64.txt"])
        self.assertEqual(self.read("grp_xhttp.txt").splitlines(), [self.XHTTP, self.GRPC, self.SPLIT])
        decoded = base64.b64decode(self.read("grp_xhttp_base64.txt")).decode()
        self.assertEqual(decoded, "\r\n".join([self.XHTTP, self.GRPC, self.SPLIT]))

    def test_empty_result_touches_nothing(self):
        n = agg.save_xhttp_subscription([self.WS, self.SS], "grp")
        self.assertEqual(n, 0)
        self.assertFalse(os.path.exists(os.path.join(agg.OUT_DIR)))

    def test_run_group_writes_xhttp_outputs(self):
        raw = "\n".join([self.XHTTP, self.WS, self.XHTTP])  # дубль xhttp убирается дедупом
        with mock.patch.object(agg, "fetch_source", return_value=raw):
            agg.run_group(["https://x/1"], "G", "grp", dedup=True, also_xhttp=True)
        self.assertEqual(sorted(os.listdir(agg.OUT_DIR)),
                         ["grp.txt", "grp_base64.txt", "grp_xhttp.txt", "grp_xhttp_base64.txt"])
        self.assertEqual(self.read("grp_xhttp.txt").splitlines(), [self.XHTTP])


class TestSourceJournal(unittest.TestCase):
    """Седьмая ревизия: хеш источников, журнал sources_log.csv, раздел сводки."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.old_out, self.old_stats = agg.OUT_DIR, agg.STATS_LOG
        agg.OUT_DIR = os.path.join(self.tmp, "subscription")
        agg.STATS_LOG = os.path.join(self.tmp, "stats", "sources_log.csv")
        self.keys = []

    def tearDown(self):
        agg.OUT_DIR, agg.STATS_LOG = self.old_out, self.old_stats
        shutil.rmtree(self.tmp)

    def rows(self):
        return agg._journal_read(agg.STATS_LOG)[0]

    @staticmethod
    def _src(lines, error=None):
        return {"url": "https://x/1", "raw_count": len(lines),
                "records": [(l, None) for l in lines], "rejects": {},
                "error": error, "cache": None}

    def test_source_hash_ignores_names_order_duplicates(self):
        a = self._src([vless("security=tls&sni=a.com", remark="Alpha"),
                       "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@93.184.216.34:8388#SS1"])
        b = self._src(["ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@93.184.216.34:8388#Другое",
                       vless("security=tls&sni=a.com", remark="Beta"),
                       vless("security=tls&sni=a.com", remark="Beta-дубль")])
        self.assertEqual(agg.source_hash(a["records"]), agg.source_hash(b["records"]))
        self.assertEqual(len(agg.source_hash(a["records"])), 8)   # короткий, 8 символов

    def test_source_hash_tracks_server_set(self):
        a = self._src([vless("security=tls&sni=a.com")])
        b = self._src([vless("security=tls&sni=b.com")])
        self.assertNotEqual(agg.source_hash(a["records"]), agg.source_hash(b["records"]))
        self.assertEqual(agg.source_hash([]), "")                 # пустой набор — пустой хеш

    def test_short_source_names(self):
        urls = [
            "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_VLESS_RUS.txt",
            "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_SS%2BAll_RUS.txt",
            "https://raw.githubusercontent.com/zieng2/wl/main/vless_universal.txt",
            "https://gist.githubusercontent.com/skysph-dev/abc/raw/v2ray.txt",
            "https://gist.githubusercontent.com/st0rer/def/raw/v2ray.txt",
            "https://raw.githubusercontent.com/Cepreu54/vless-clean/refs/heads/main/clean.txt",
            "https://raw.githubusercontent.com/Cepreu54/vless-clean-2/refs/heads/main/clean.txt",
            "https://raw.githubusercontent.com/Cepreu54/vless-clean-3/refs/heads/main/clean.txt",
            "https://sub.wt419.site/wt/wtpn.pro",
        ]
        self.assertEqual(agg.short_source_names(urls), [
            "BLACK_VLESS_RUS", "BLACK_SS+All_RUS", "vless_universal",
            "skysph-dev/v2ray", "st0rer/v2ray",
            "vless-clean/clean", "vless-clean-2/clean", "vless-clean-3/clean",
            "wtpn.pro",
        ])

    def test_first_run_writes_row_per_source(self):
        agg.journal_update("igareck", ["A", "B"],
                           [self._src(["vless://" + UUID + "@93.184.216.34:443?security=tls&sni=a.com"]),
                            self._src([])],
                           ["aaaa1111", ""], {0: 3})
        rows = self.rows()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0][1:4], ["igareck", "A", "1"])
        self.assertEqual(rows[0][4:7], ["aaaa1111", "3", "ok"])
        self.assertEqual(rows[1][4:7], ["", "0", "0"])          # 0 конфигов — статус "0"

    def test_no_new_row_without_change_within_24h(self):
        now = agg._utc_now()
        agg.journal_update("igareck", ["A"], [self._src([vless("security=tls&sni=a.com")])],
                           ["h1"], {0: 1}, now=now)
        agg.journal_update("igareck", ["A"], [self._src([vless("security=tls&sni=a.com")])],
                           ["h1"], {0: 1}, now=now + datetime.timedelta(hours=3))
        self.assertEqual(len(self.rows()), 1)

    def test_row_on_hash_change(self):
        now = agg._utc_now()
        agg.journal_update("igareck", ["A"], [self._src([vless("security=tls&sni=a.com")])],
                           ["h1"], {0: 1}, now=now)
        agg.journal_update("igareck", ["A"], [self._src([vless("security=tls&sni=b.com")])],
                           ["h2"], {0: 1}, now=now + datetime.timedelta(hours=3))
        rows = self.rows()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1][4], "h2")

    def test_row_on_status_change(self):
        now = agg._utc_now()
        agg.journal_update("cepreu54", ["A"], [self._src([vless("security=tls&sni=a.com")])],
                           ["h1"], {0: 1}, now=now)
        agg.journal_update("cepreu54", ["A"], [self._src([], error="boom")],
                           ["h1"], {}, now=now + datetime.timedelta(hours=1))
        rows = self.rows()
        self.assertEqual(len(rows), 2)
        self.assertEqual((rows[1][4], rows[1][5], rows[1][6]), ("", "0", "ERR"))

    def test_telemetry_columns_written(self):
        """Восьмая ревизия: http/ms/bytes/uniq попадают в журнал.

        Девятая: после uniq добавлены src_ts/rejected/dup_inside — проверяем
        срез до uniq, чтобы тест не зависел от хвоста.
        """
        src = self._src([vless("security=tls&sni=a.com")])
        src.update({"http": "200", "ms": 423, "bytes": 512})
        agg.journal_update("igareck", ["A"], [src], ["h1"], {0: 1}, [7])
        rows = self.rows()
        self.assertEqual(rows[0][7:11], ["200", "423", "512", "7"])

    def test_error_row_keeps_http_and_empty_bytes(self):
        src = self._src([], error="HTTP Error 403")
        src.update({"http": "403", "ms": 88, "bytes": None})
        agg.journal_update("igareck", ["A"], [src], [""], {})
        r = self.rows()[0]
        self.assertEqual((r[4], r[5], r[6], r[7], r[8], r[9], r[10]),
                         ("", "0", "ERR", "403", "88", "", "0"))

    def test_old_seven_column_rows_survive_and_header_migrates(self):
        """Старый журнал (7 колонок) читается и дополняется, заголовок мигрирует."""
        os.makedirs(os.path.dirname(agg.STATS_LOG), exist_ok=True)
        with open(agg.STATS_LOG, "w", encoding="utf-8") as f:
            f.write("utc,group,source,lines,hash,in_file,status\n"
                    "2026-11-25T12:47:47Z,igareck,OLD,117,c1ee7419,0,ok\n")
        agg.journal_update("igareck", ["NEW"],
                           [self._src([vless("security=tls&sni=a.com")])], ["hnew"], {0: 1})
        with open(agg.STATS_LOG, encoding="utf-8") as f:
            header = f.readline().strip()
        self.assertEqual(header, ",".join(agg.JOURNAL_HEADER))
        rows = self.rows()
        self.assertEqual(len(rows[0]), len(agg.JOURNAL_HEADER))  # OLD дополнен пустыми
        self.assertEqual(rows[0][2], "OLD")
        self.assertEqual(rows[1][2], "NEW")

    def test_daily_snapshot_writes_whole_group(self):
        """Восьмая ревизия: контрольная точка пишет строку ВСЕЙ группе.

        Иначе in_file у стабильных источников устаревал бы из-за меняющегося
        дедупа соседей, и суточная сумма вкладов была бы неточной.
        """
        now = agg._utc_now()
        t_old = now - datetime.timedelta(hours=25)
        agg.journal_update("igareck", ["OLD", "FRESH"],
                           [self._src([vless("security=tls&sni=a.com")]),
                            self._src([vless("security=tls&sni=b.com")])],
                           ["h1", "g1"], {0: 1, 1: 1}, now=t_old)
        # 25 ч спустя: сутки «истекли» только у OLD, но строку получает и FRESH
        agg.journal_update("igareck", ["OLD", "FRESH"],
                           [self._src([vless("security=tls&sni=a.com")]),
                            self._src([vless("security=tls&sni=b.com")])],
                           ["h1", "g1"], {0: 1, 1: 1}, now=now)
        rows = self.rows()
        self.assertEqual(len(rows), 4)
        self.assertEqual([r[2] for r in rows], ["OLD", "FRESH", "OLD", "FRESH"])
        self.assertEqual([r[4] for r in rows], ["h1", "g1", "h1", "g1"])

    def test_gap_note_silent_when_fresh_or_disabled(self):
        self.assertEqual(agg.journal_gap_note(path=""), "")   # журнал выключен
        self.assertEqual(agg.journal_gap_note(path=os.path.join(self.tmp, "nope.csv")), "")
        now = agg._utc_now()
        agg.journal_update("igareck", ["A"], [self._src([vless("security=tls&sni=a.com")])],
                           ["h1"], {0: 1}, now=now)
        self.assertEqual(agg.journal_gap_note(now=now + datetime.timedelta(hours=1)), "")
        note = agg.journal_gap_note(now=now + datetime.timedelta(hours=30))
        self.assertIn("30.0 ч назад", note)
        self.assertIn(str(agg.STATS_GAP_WARN_HOURS), note)
        # Связка main(): примечание снимается ДО записи строк текущего запуска,
        # поэтому свежие записи сбрасывают его для следующего раза.
        agg.journal_update("igareck", ["A"], [self._src([vless("security=tls&sni=a.com")])],
                           ["h1"], {0: 1}, now=now + datetime.timedelta(hours=30))
        self.assertEqual(agg.journal_gap_note(now=now + datetime.timedelta(hours=30)), "")

    def test_checkpoint_after_24h(self):
        now = agg._utc_now()
        agg.journal_update("igareck", ["A"], [self._src([vless("security=tls&sni=a.com")])],
                           ["h1"], {0: 1}, now=now)
        agg.journal_update("igareck", ["A"], [self._src([vless("security=tls&sni=a.com")])],
                           ["h1"], {0: 1}, now=now + datetime.timedelta(hours=23))
        self.assertEqual(len(self.rows()), 1)               # суток ещё нет — строки нет
        agg.journal_update("igareck", ["A"], [self._src([vless("security=tls&sni=a.com")])],
                           ["h1"], {0: 1}, now=now + datetime.timedelta(hours=25))
        self.assertEqual(len(self.rows()), 2)               # контрольная точка — вся группа
        agg.journal_update("igareck", ["A"], [self._src([vless("security=tls&sni=a.com")])],
                           ["h1"], {0: 1}, now=now + datetime.timedelta(hours=28))
        self.assertEqual(len(self.rows()), 2)               # следующая ждёт свои сутки

    def test_damaged_csv_healed(self):
        good = "2026-11-20T10:00:00Z,igareck,OLD,10,abcd1234,7,ok\n"
        junk = "мусорная строка\n2026-11-20T99:99:99Z,igareck,BAD,1,x,y,ok\n"
        os.makedirs(os.path.dirname(agg.STATS_LOG), exist_ok=True)
        with open(agg.STATS_LOG, "w", encoding="utf-8") as f:
            f.write("utc,group,source,lines,hash,in_file,status\n" + good + junk)
        agg.journal_update("igareck", ["NEW"],
                           [self._src([vless("security=tls&sni=a.com")])], ["hnew"], {0: 1})
        rows = self.rows()
        self.assertEqual(len(rows), 2)                       # OLD выжил, мусор выброшен
        self.assertEqual(rows[0][2], "OLD")
        self.assertEqual(rows[1][2], "NEW")

    def test_journal_failure_does_not_break_run(self):
        blocker = os.path.join(self.tmp, "blocker")
        with open(blocker, "w") as f:
            f.write("x")
        bad = os.path.join(blocker, "stats", "log.csv")      # родитель — файл, запись невозможна
        keys = agg.journal_update("igareck", ["A"],
                                  [self._src([vless("security=tls&sni=a.com")])],
                                  ["h1"], {0: 1}, path=bad)
        self.assertEqual(keys, [("igareck", "A")])           # сборке ничего не мешает

    def test_empty_stats_log_disables_journal(self):
        keys = agg.journal_update("igareck", ["A"],
                                  [self._src([vless("security=tls&sni=a.com")])],
                                  ["h1"], {0: 1}, path="")
        self.assertEqual(keys, [])
        self.assertFalse(os.path.exists(agg.STATS_LOG))

    def test_stale_days_and_section(self):
        now = agg._utc_now()
        t0 = now - datetime.timedelta(days=9)
        agg.journal_update("igareck", ["OLD", "FRESH"],
                           [self._src([vless("security=tls&sni=a.com")]),
                            self._src([vless("security=tls&sni=b.com")])],
                           ["h1", "g1"], {0: 1, 1: 1}, now=t0)
        agg.journal_update("igareck", ["OLD", "FRESH"],
                           [self._src([vless("security=tls&sni=a.com")]),
                            self._src([vless("security=tls&sni=b.com")])],
                           ["h1", "g2"], {0: 1, 1: 1}, now=now - datetime.timedelta(days=1))
        days = agg.stale_days_by_key([("igareck", "OLD"), ("igareck", "FRESH")], now=now)
        self.assertEqual(days, {("igareck", "OLD"): 9, ("igareck", "FRESH"): 1})
        section = agg.format_stale_section(days, threshold=7)
        self.assertIn("OLD", section)
        self.assertIn("| igareck | OLD | 9.0 |", section)   # 9.2-5: дробные сутки
        self.assertNotIn("| igareck | FRESH |", section)

    def test_stale_ignores_empty_hashes_of_err_rows(self):
        """Правка 9.1 (T-04): ERR-строки (пустой хеш) не сбрасывают якорь застоя."""
        now = datetime.datetime(2026, 11, 24, tzinfo=datetime.timezone.utc)
        t0 = datetime.datetime(2026, 11, 20, tzinfo=datetime.timezone.utc)
        ok = self._src([vless("security=tls&sni=a.com")])
        err = self._src([], error="timeout")
        h = agg.source_hash(ok["records"])
        for day, s in ((20, ok), (21, err), (22, err), (23, ok)):
            agg.journal_update("G", ["s"], [s], [h], {},
                               now=t0 + datetime.timedelta(days=day - 20))
        days = agg.stale_days_by_key([("G", "s")], now=now)
        self.assertEqual(days[("G", "s")], 4)   # якорь 20.11 — возврат того же хеша его не сдвинул

    def test_run_group_feeds_journal_and_dedups_rows(self):
        with mock.patch.object(agg, "fetch_source",
                               return_value=vless("security=tls&sni=a.com", remark="N") + "\n"):
            agg.run_group(["https://x/1.txt"], "G", "grp", dedup=True, journal_keys=self.keys)
            self.assertEqual(len(self.rows()), 1)
            agg.run_group(["https://x/1.txt"], "G", "grp", dedup=True, journal_keys=self.keys)
        self.assertEqual(len(self.rows()), 1)   # без изменений и без суток — строки нет
        self.assertEqual(self.keys, [("grp", "1"), ("grp", "1")])


class TestZeroLinesDiagnostics(unittest.TestCase):
    def test_diag_printed_for_zero_configs(self):
        import contextlib, io
        url = "https://sub.example/x"
        agg._fetch_meta[url] = {"status": 200, "ctype": "text/html"}
        buf = io.StringIO()
        with mock.patch.object(agg, "fetch_source", return_value="<html>\n  nope </html>"), \
             contextlib.redirect_stdout(buf):
            res = agg.fetch_batch([url], "T")
        out = buf.getvalue()
        self.assertIn("DIAG", out)
        self.assertIn("HTTP 200", out)
        self.assertIn("text/html", out)
        self.assertIn("<html> nope </html>", out)
        self.assertEqual(res[0]["raw_count"], 0)

    def test_diag_truncates_and_handles_empty(self):
        long = agg._zero_lines_diagnostics("u", "x" * 5000)
        self.assertLess(len(long), 400)
        self.assertIn("пустой ответ", agg._zero_lines_diagnostics("u", ""))

    def test_no_diag_when_configs_found(self):
        import contextlib, io
        buf = io.StringIO()
        with mock.patch.object(agg, "fetch_source", return_value=vless("security=none")), \
             contextlib.redirect_stdout(buf):
            agg.fetch_batch(["https://ok/1"], "T")
        self.assertNotIn("DIAG", buf.getvalue())

    def test_domain_user_agent_override(self):
        seen = {}
        class R:
            status = 200
            headers = {"Content-Type": "text/plain"}
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self, n): return b"vless://x"
        def fake_open(req, timeout=None):
            seen["ua"] = req.get_header("User-agent")
            return R()
        with mock.patch.dict(agg.DOMAIN_USER_AGENTS, {"sub.example": "Happ/1.0"}), \
             mock.patch.object(agg, "_global_deadline", None), \
             mock.patch("urllib.request.urlopen", side_effect=fake_open):
            agg.fetch_source("https://sub.example/x")
        self.assertEqual(seen["ua"], "Happ/1.0")


class TestMissingMirror(unittest.TestCase):
    def test_clear_error_for_missing_mirror(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        url = agg._normalize_url("file:" + os.path.join(tmp, "mirrors", "RosTun.txt"))
        with self.assertRaises(FileNotFoundError) as ctx:
            agg.fetch_source(url)
        # Сообщение должно говорить, ЧТО сделать (положить файл по пути),
        # и не ссылаться на удалённый scripts/mirror_sources.py.
        self.assertIn("зеркала нет", str(ctx.exception))
        self.assertIn("RosTun.txt", str(ctx.exception))
        self.assertNotIn("mirror_sources.py", str(ctx.exception))


class TestMirrorReport(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.d = os.path.join(self.tmp, "mirrors")
        os.makedirs(self.d)

    def _mirror(self, name, lines=3):
        path = os.path.join(self.d, name)
        with open(path, "w") as f:
            f.write("vless://x\n" * lines)
        return agg._normalize_url("file:" + path)

    def _status(self, data):
        with open(os.path.join(self.d, "status.json"), "w") as f:
            json.dump(data, f)

    @staticmethod
    def _ts(days_ago):
        t = agg._utc_now() - __import__("datetime").timedelta(days=days_ago)
        return t.strftime("%Y-%m-%dT%H:%M:%SZ")

    def test_fresh_stale_unknown_missing(self):
        fresh, stale = self._mirror("fresh.txt"), self._mirror("stale.txt")
        unknown = self._mirror("unknown.txt")
        missing = agg._normalize_url("file:" + os.path.join(self.d, "gone.txt"))
        self._status({"fresh.txt": {"updated": self._ts(1)}, "stale.txt": {"updated": self._ts(10)}})
        rows = {r["name"]: r for r in agg.mirror_report([fresh, stale, unknown, missing, "https://x/1"])}
        self.assertEqual(set(rows), {"fresh.txt", "stale.txt", "unknown.txt", "gone.txt"})
        self.assertEqual(rows["fresh.txt"]["status"], "ok")
        self.assertTrue(rows["stale.txt"]["status"].startswith("WARN: старше"))
        self.assertIn("неизвестна", rows["unknown.txt"]["status"])
        self.assertIn("файла нет", rows["gone.txt"]["status"])
        self.assertEqual(rows["fresh.txt"]["lines"], 3)

    def test_broken_status_file_means_unknown(self):
        url = self._mirror("a.txt")
        with open(os.path.join(self.d, "status.json"), "w") as f:
            f.write("{мусор")
        self.assertIn("неизвестна", agg.mirror_report([url])[0]["status"])

    def test_no_file_sources_no_section(self):
        self.assertEqual(agg.mirror_report(["https://x/1"]), [])
        self.assertEqual(agg.format_mirror_section([]), "")

    def test_section_markdown(self):
        url = self._mirror("a.txt")
        self._status({"a.txt": {"updated": self._ts(0.5)}})
        md = agg.format_mirror_section(agg.mirror_report([url]))
        self.assertIn("## Кеш источников и локальные зеркала", md)
        self.assertIn("| a.txt | 3 |", md)
        self.assertIn("| ok |", md)


class TestSourceCache(unittest.TestCase):
    URL = "https://gitverse.example/list.txt"

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.path = os.path.join(self.tmp, "mirrors", "list.txt")
        p = mock.patch.dict(agg.CACHE_PATHS, {self.URL: self.path}, clear=True)
        p.start()
        self.addCleanup(p.stop)
        agg._cache_events.clear()

    GOOD = "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls&sni=x.com#a\n"

    def test_load_sources_parses_cache_token(self):
        f = os.path.join(self.tmp, "src.txt")
        with open(f, "w", encoding="utf-8") as fh:
            fh.write("!https://a/1 cache=mirrors/a.txt\n@https://b/2\nhttps://c/3 cache=mirrors/c.txt\n"
                     "!https://d/4 bogus=1\n")
        t, c, k = agg.load_sources(f)
        self.assertEqual(t, ["https://a/1", "https://d/4"])
        self.assertEqual(c, ["https://b/2"])
        self.assertEqual(k, ["https://c/3"])
        self.assertEqual(agg.CACHE_PATHS, {"https://a/1": "mirrors/a.txt", "https://c/3": "mirrors/c.txt"})

    def test_live_success_saves_cache(self):
        with mock.patch.object(agg, "fetch_source", return_value=self.GOOD):
            self.assertEqual(agg.fetch_with_cache(self.URL), self.GOOD)
        self.assertEqual(open(self.path, encoding="utf-8").read(), self.GOOD)
        ev = agg._cache_events[self.URL]
        self.assertEqual((ev["mode"], ev["changed"], ev["lines"]), ("live", True, 1))
        # повтор с тем же содержимым: changed=False
        with mock.patch.object(agg, "fetch_source", return_value=self.GOOD):
            agg.fetch_with_cache(self.URL)
        self.assertFalse(agg._cache_events[self.URL]["changed"])

    def test_failure_falls_back_to_cache(self):
        os.makedirs(os.path.dirname(self.path))
        open(self.path, "w", encoding="utf-8").write(self.GOOD)
        with mock.patch.object(agg, "fetch_source", side_effect=OSError("HTTP Error 429")):
            self.assertEqual(agg.fetch_with_cache(self.URL), self.GOOD)
        ev = agg._cache_events[self.URL]
        self.assertEqual(ev["mode"], "cache")
        self.assertIn("429", ev["reason"])

    def test_zero_configs_falls_back_and_keeps_cache(self):
        os.makedirs(os.path.dirname(self.path))
        open(self.path, "w", encoding="utf-8").write(self.GOOD)
        with mock.patch.object(agg, "fetch_source", return_value="<html>captcha</html>"):
            self.assertEqual(agg.fetch_with_cache(self.URL), self.GOOD)
        self.assertEqual(open(self.path, encoding="utf-8").read(), self.GOOD)
        self.assertEqual(agg._cache_events[self.URL]["mode"], "cache")

    def test_failure_without_cache_raises(self):
        with mock.patch.object(agg, "fetch_source", side_effect=OSError("HTTP Error 429")):
            with self.assertRaises(OSError):
                agg.fetch_with_cache(self.URL)
        self.assertFalse(os.path.exists(self.path))

    def test_garbage_cache_is_not_used(self):
        os.makedirs(os.path.dirname(self.path))
        open(self.path, "w", encoding="utf-8").write("<html>old error page</html>")
        with mock.patch.object(agg, "fetch_source", side_effect=OSError("boom")):
            with self.assertRaises(OSError):
                agg.fetch_with_cache(self.URL)

    def test_source_without_cache_is_plain(self):
        with mock.patch.object(agg, "fetch_source", return_value=self.GOOD) as fs:
            agg.fetch_with_cache("https://other/1")
        fs.assert_called_once_with("https://other/1")
        self.assertEqual(agg._cache_events, {})

    def test_batch_uses_cache_and_summary_marks_it(self):
        os.makedirs(os.path.dirname(self.path))
        open(self.path, "w", encoding="utf-8").write(self.GOOD)
        import contextlib, io
        buf = io.StringIO()
        with mock.patch.object(agg, "fetch_source", side_effect=OSError("HTTP Error 429")), \
             contextlib.redirect_stdout(buf):
            res = agg.fetch_batch([self.URL], "T")
        self.assertIsNone(res[0]["error"])
        self.assertEqual(res[0]["raw_count"], 1)
        self.assertEqual(len(res[0]["records"]), 1)
        self.assertEqual(res[0]["http"], "cache")   # восьмая ревизия: кеш виден в телеметрии
        self.assertIn("[из кеша:", buf.getvalue())

    def _status(self):
        with open(os.path.join(self.tmp, "mirrors", "status.json"), encoding="utf-8") as f:
            return json.load(f)

    def _src(self, **ev):
        base = {"path": self.path, "mode": "live", "reason": None, "changed": True, "lines": 5}
        base.update(ev)
        return [{"cache": base}]

    def test_status_written_on_live_change(self):
        agg.update_cache_status(self._src())
        self.assertEqual(self._status()["list.txt"]["lines"], 5)

    def test_status_not_rewritten_when_fresh_and_unchanged(self):
        agg.update_cache_status(self._src())
        first = self._status()["list.txt"]["updated"]
        with mock.patch.object(agg, "_utc_now",
                               return_value=agg._utc_now() + __import__("datetime").timedelta(hours=3)):
            agg.update_cache_status(self._src(changed=False))
        self.assertEqual(self._status()["list.txt"]["updated"], first)

    def test_status_refreshed_after_a_day_even_if_unchanged(self):
        agg.update_cache_status(self._src())
        first = self._status()["list.txt"]["updated"]
        with mock.patch.object(agg, "_utc_now",
                               return_value=agg._utc_now() + __import__("datetime").timedelta(hours=25)):
            agg.update_cache_status(self._src(changed=False))
        self.assertNotEqual(self._status()["list.txt"]["updated"], first)

    def test_status_not_touched_when_served_from_cache(self):
        agg.update_cache_status(self._src(mode="cache", changed=False))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "mirrors", "status.json")))

    def test_report_covers_cache_paths(self):
        os.makedirs(os.path.dirname(self.path))
        open(self.path, "w", encoding="utf-8").write(self.GOOD)
        agg.update_cache_status(self._src())
        rows = agg.mirror_report([self.URL, "https://not-cached/1"])
        self.assertEqual([r["name"] for r in rows], ["list.txt"])
        self.assertEqual(rows[0]["status"], "ok")
        self.assertEqual(rows[0]["lines"], 1)


class TestTwinsSection(unittest.TestCase):
    """Восьмая ревизия: «двойники» — источники с одинаковым набором серверов."""

    @staticmethod
    def _gs(hashes, errors=()):
        sources = [{"url": f"https://x/{i}.txt", "raw_count": 2, "records": [],
                    "rejects": {}, "error": ("ERR" if i in errors else None)}
                   for i in range(len(hashes))]
        return {"label": "G", "prefix": "grp", "sources": sources,
                "names": [f"s{i}" for i in range(len(hashes))],
                "hashes": list(hashes), "uniq": [0] * len(hashes),
                "intra": [0] * len(hashes), "cross": [0] * len(hashes),
                "contribution": [0] * len(hashes), "kept": 0,
                "raw_classes": {"reality": 0, "other": 0}}

    def test_twins_found_errors_and_empty_excluded(self):
        gs = self._gs(["aaaa1111", "aaaa1111", "bbbb2222", "", ""])
        self.assertEqual(agg.twins_by_hash([gs]),
                         [("grp", "aaaa1111", ["s0", "s1"])])

    def test_error_sources_not_twins(self):
        """Ошибочный источник не участвует: его хеш мог быть от прошлого ответа."""
        gs = self._gs(["aaaa1111", "aaaa1111"], errors=(1,))
        self.assertEqual(agg.twins_by_hash([gs]), [])

    def test_section_rendered_only_when_twins(self):
        self.assertEqual(agg.format_twins_section([]), "")
        md = agg.format_twins_section([("grp", "aaaa1111", ["s0", "s1"])])
        self.assertIn("## Источники с одинаковым набором серверов", md)
        self.assertIn("| grp | `aaaa1111` | s0, s1 |", md)
        self.assertIn("Уник = 0", md)


class TestCheckPublished(unittest.TestCase):
    """Восьмая ревизия: проверка опубликованных подписок по raw-ссылкам без токена."""

    def setUp(self):
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
        import check_published as chk
        self.chk = chk

    def test_build_raw_url_quotes_ref_and_name(self):
        self.assertEqual(
            self.chk.build_raw_url("user/repo", "main", "igareck.txt"),
            "https://raw.githubusercontent.com/user/repo/main/subscription/igareck.txt")
        self.assertEqual(
            self.chk.build_raw_url("user/repo", "feature/x", "a b.txt"),
            "https://raw.githubusercontent.com/user/repo/feature%2Fx/subscription/a%20b.txt")

    def test_classify_plain_base64_and_problems(self):
        good = "vless://x\nss://y\n"
        self.assertEqual(self.chk.classify("a.txt", 200, good), ("ok", "строк конфигов: 2"))
        b64 = base64.b64encode(good.encode()).decode()
        self.assertEqual(self.chk.classify("a_base64.txt", 200, b64),
                         ("ok", "base64, строк конфигов: 2"))
        self.assertEqual(self.chk.classify("a.txt", 404, None)[0], "WARN")
        self.assertEqual(self.chk.classify("a.txt", 200, "")[0], "WARN")
        self.assertEqual(self.chk.classify("a.txt", 200, "<html></html>")[0], "WARN")
        self.assertEqual(self.chk.classify("a.txt", None, None)[0], "WARN")

    def test_main_writes_summary_and_skips_outside_actions(self):
        import contextlib, io
        buf = io.StringIO()
        env = {k: v for k, v in os.environ.items()
               if k not in ("GITHUB_REPOSITORY", "GITHUB_REF_NAME", "GITHUB_STEP_SUMMARY")}
        with mock.patch.dict(os.environ, env, clear=True), contextlib.redirect_stdout(buf):
            self.chk.main()                      # вне Actions — просто пропуск, без падения
        self.assertIn("проверка пропущена", buf.getvalue())

    def test_main_checks_files_and_writes_env_summary(self):
        import contextlib, io
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        sub = os.path.join(tmp, "subscription")
        os.makedirs(sub)
        with open(os.path.join(sub, "a.txt"), "w") as f:
            f.write("vless://x\n")
        summary_path = os.path.join(tmp, "summary.md")
        resp = mock.MagicMock()
        resp.status = 200
        resp.read.return_value = b"vless://x\n"
        resp.__enter__.return_value = resp
        buf = io.StringIO()
        env = {"GITHUB_REPOSITORY": "u/r", "GITHUB_REF_NAME": "main",
               "GITHUB_STEP_SUMMARY": summary_path}
        with mock.patch.dict(os.environ, env, clear=True), \
             mock.patch("urllib.request.urlopen", return_value=resp), \
             contextlib.redirect_stdout(buf):
            self.chk.main(sub_dir=sub)
        out = open(summary_path, encoding="utf-8").read()
        self.assertIn("| a.txt | 200 | ok: строк конфигов: 1 |", out)
        self.assertIn("токен для приложений не нужен", out)
        self.assertIn("https://raw.githubusercontent.com/u/r/main/subscription/<файл>",
                      out)   # готовая ссылка для приложений — в подвале сводки


class TestMainArgparse(unittest.TestCase):
    def test_mode_choices(self):
        for m in ("trusted", "cepreu54", "checked", "all"):
            args = agg.build_parser().parse_args(["--mode", m])
            self.assertEqual(args.mode, m)

    def test_bad_mode_rejected(self):
        with self.assertRaises(SystemExit):
            agg.build_parser().parse_args(["--mode", "drop-table"])

    def test_allow_shrink_flag(self):
        self.assertFalse(agg.build_parser().parse_args([]).allow_shrink)
        self.assertTrue(agg.build_parser().parse_args(["--allow-shrink"]).allow_shrink)

    def test_checked_runs_with_dedup(self):
        """№3: режим checked собирается с дедупликацией (143 -> 92 строки на живом замере)."""
        with mock.patch.object(agg, "run_group") as rg, \
             mock.patch.object(agg, "load_sources", return_value=(["t"], ["c"], ["k"])), \
             mock.patch("os.path.exists", return_value=True), \
             mock.patch.object(sys, "argv", ["agg", "--mode", "checked"]):
            agg.main()
        self.assertEqual(rg.call_args.kwargs["dedup"], True)
        self.assertEqual(rg.call_args.args[2], "checked")


class TestJournalNinthColumns(unittest.TestCase):
    """Девятая ревизия: src_ts/rejected/dup_inside в журнале, миграция 11 колонок."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.old_stats = agg.STATS_LOG
        agg.STATS_LOG = os.path.join(self.tmp, "stats", "sources_log.csv")
        # Правка 9.1 (T-01): изоляция OUT_DIR по образцу TestSave — раньше
        # run_group из этого класса писал тестовые grp*.txt в боевой
        # каталог subscription/ (артефакт попадал и в zip-пакет ревизии).
        self.old_out = agg.OUT_DIR
        agg.OUT_DIR = os.path.join(self.tmp, "subscription")

    def tearDown(self):
        agg.STATS_LOG = self.old_stats
        agg.OUT_DIR = self.old_out
        shutil.rmtree(self.tmp)

    def rows(self):
        return agg._journal_read(agg.STATS_LOG)[0]

    @staticmethod
    def _src(lines, error=None):
        return {"url": "https://x/1", "raw_count": len(lines),
                "records": [(l, None) for l in lines], "rejects": {},
                "error": error, "cache": None, "src_ts": ""}

    def test_ninth_columns_written(self):
        """src_ts/rejected/dup_inside идут после uniq; длина строки = 14 колонок."""
        src = self._src([vless("security=tls&sni=a.com")])
        src.update({"http": "200", "ms": 100, "bytes": 300,
                    "src_ts": "2026-11-26T09:59:00+03:00"})
        agg.journal_update("igareck", ["A"], [src], ["h1"], {0: 1}, [7], intra=[3])
        r = self.rows()[0]
        self.assertEqual(len(r), len(agg.JOURNAL_HEADER))
        self.assertEqual(r[11:], ["2026-11-26T06:59:00Z", "0", "3"])   # UTC (правка 9.1)

    def test_src_ts_written_as_utc(self):
        """Правка 9.1 (T-06): src_ts в журнале приводится к UTC («...Z»)."""
        src = self._src([vless("security=tls&sni=a.com")])
        src["src_ts"] = "2026-11-26T09:59:00+03:00"
        agg.journal_update("igareck", ["A"], [src], ["h1"], {0: 1})
        self.assertEqual(self.rows()[0][11], "2026-11-26T06:59:00Z")

    def test_src_ts_empty_and_unparseable_pass_through(self):
        """Пустой и нечитаемый src_ts записываются как есть, без исключений."""
        for i, value in enumerate(("", "не-дата")):
            src = self._src([vless("security=tls&sni=a.com")])
            src["src_ts"] = value
            agg.journal_update("igareck", [chr(65 + i)], [src], ["h1"], {0: 1})
        rows = self.rows()
        self.assertEqual(rows[0][11], "")
        self.assertEqual(rows[1][11], "не-дата")

    def test_rejected_sums_all_reasons(self):
        src = self._src([vless("security=tls&sni=a.com")])
        src["rejects"] = {"vless: невалидный UUID": 2, "vless: битая строка": 1}
        agg.journal_update("igareck", ["A"], [src], ["h1"], {0: 1})
        self.assertEqual(self.rows()[0][12], "3")

    def test_error_row_unknown_not_zero(self):
        """Отказ: причины потерь НЕИЗВЕСТНЫ (пусто), а не нули."""
        src = self._src([], error="HTTP Error 403")
        agg.journal_update("igareck", ["A"], [src], [""], {})
        self.assertEqual(self.rows()[0][11:], ["", "", ""])

    def test_without_intra_column_stays_empty(self):
        """journal_update без intra (старые вызовы) — dup_inside пуст."""
        agg.journal_update("igareck", ["A"],
                           [self._src([vless("security=tls&sni=a.com")])],
                           ["h1"], {0: 1})
        self.assertEqual(self.rows()[0][13], "")

    def test_eleven_column_rows_survive(self):
        """Журнал восьмой ревизии (11 колонок) читается и дополняется тремя пустыми."""
        os.makedirs(os.path.dirname(agg.STATS_LOG), exist_ok=True)
        with open(agg.STATS_LOG, "w", encoding="utf-8") as f:
            f.write("utc,group,source,lines,hash,in_file,status,http,ms,bytes,uniq\n"
                    "2026-11-26T02:37:01Z,igareck,OLD,1446,15fa742f,930,ok,200,343,439850,929\n")
        agg.journal_update("igareck", ["NEW"],
                           [self._src([vless("security=tls&sni=a.com")])], ["hnew"], {0: 1})
        with open(agg.STATS_LOG, encoding="utf-8") as f:
            header = f.readline().strip()
        self.assertEqual(header, ",".join(agg.JOURNAL_HEADER))
        rows = self.rows()
        self.assertEqual(len(rows[0]), len(agg.JOURNAL_HEADER))
        self.assertEqual(rows[0][11:], ["", "", ""])     # OLD дополнен пустыми
        self.assertEqual(rows[0][10], "929")             # uniq восьмой ревизии сохранён
        self.assertEqual(rows[1][2], "NEW")

    def test_run_group_writes_dup_inside(self):
        line = vless("security=tls&sni=a.com")
        with mock.patch.object(agg, "fetch_source", return_value=line + "\n" + line):
            agg.run_group(["https://x/9.txt"], "G", "grp", dedup=True, journal_keys=[])
        r = agg._journal_read(agg.STATS_LOG)[0][0]
        self.assertEqual(r[13], "1")                     # дубль внутри источника


class TestSourceTs(unittest.TestCase):
    """Девятая ревизия (I1): дата генерации из шапки источника."""

    HEADER = ("# profile-title: x\n# profile-update-interval: 1\n"
              "# Date/Time: 2026-11-26 / 09:59 (Moscow)\n# Количество: 99\n")

    def test_real_header_moscow(self):
        self.assertEqual(agg.extract_source_ts(self.HEADER),
                         "2026-11-26T09:59:00+03:00")

    def test_without_zone_defaults_to_moscow(self):
        self.assertEqual(agg.extract_source_ts("# Date/Time: 2026-11-26 / 09:59\n"),
                         "2026-11-26T09:59:00+03:00")

    def test_unknown_zone_garbage_and_empty_are_empty(self):
        self.assertEqual(agg.extract_source_ts("# Date/Time: 2026-11-26 / 09:59 (Berlin)\n"), "")
        self.assertEqual(agg.extract_source_ts("# Date/Time: 2026-13-45 / 99:99 (Moscow)\n"), "")
        self.assertEqual(agg.extract_source_ts("vless://x#Date/Time: nodate"), "")
        self.assertEqual(agg.extract_source_ts(""), "")

    def test_batch_sets_src_ts(self):
        with mock.patch.object(agg, "fetch_source",
                               return_value=self.HEADER + vless() + "\n"):
            sources = agg.fetch_batch(["https://ok/ts"], "T")
        self.assertEqual(sources[0]["src_ts"], "2026-11-26T09:59:00+03:00")

    def test_batch_error_keeps_src_ts_empty(self):
        with mock.patch.object(agg, "fetch_source",
                               side_effect=[vless() + "\n", RuntimeError("down")]):
            sources = agg.fetch_batch(["https://ok/ts", "https://bad/ts"], "T")
        self.assertEqual(sources[1]["src_ts"], "")


class TestWeeklyReport(unittest.TestCase):
    """Девятая ревизия (I9): scripts/weekly_report.py — окно, метрики, вилка.
    Правки 9.2-2/9.2-3: примечание о смене состава, UTC, двойники по парам."""

    NOW = "2026-11-30T06:00:00Z"

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.journal = os.path.join(self.tmp, "sources_log.csv")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    @staticmethod
    def _jr(utc, group, source, lines, h, infl, status, uniq="",
            src_ts="", rejected="", dup="", http=""):
        return ",".join([utc, group, source, str(lines), h, str(infl), status,
                         http, "", "", str(uniq), src_ts, str(rejected), str(dup)])

    def write_journal(self, rows, header=None):
        with open(self.journal, "w", encoding="utf-8") as f:
            f.write((header or ",".join(wr.JOURNAL_COLUMNS)) + "\n")
            for r in rows:
                f.write(r + "\n")

    def build(self, owners=None, sources_changed=None):
        rows, damaged, error = wr.read_journal(self.journal)
        return wr.build_report(rows, wr.parse_ts(self.NOW), owners=owners,
                               sources_changed=sources_changed, damaged=damaged,
                               journal_error=error)

    def find(self, rep, name):
        return next(s for s in rep["sources"] if s["name"] == name)

    def test_source_metrics_kpd_overlap_author_age(self):
        """Метрики источника: хеши, смена, КПД чистый, перекрытие, возраст автора."""
        self.write_journal([
            self._jr("2026-11-25T12:47:47Z", "igareck", "A", 100, "aaaa1111", 60,
                     "ok", uniq=10, src_ts="2026-11-25T06:10:00+03:00",
                     rejected=5, dup=2),
            self._jr("2026-11-26T12:47:47Z", "igareck", "A", 110, "cccc3333", 70,
                     "ok", uniq=12, src_ts="2026-11-26T06:10:00+03:00",
                     rejected=3, dup=1),
        ])
        rep = self.build(owners={"A": "igareck"})
        s = self.find(rep, "A")
        self.assertEqual((s["owner"], s["runs"], s["distinct_hashes"]),
                         ("igareck", 2, 2))
        self.assertEqual(s["last_change_utc"], "2026-11-26T12:47:47Z")
        self.assertAlmostEqual(s["days_since_change"], 3.7)   # 3 сут 17 ч
        self.assertAlmostEqual(s["kpd_clean"], 96.5)          # 109/113
        self.assertAlmostEqual(s["overlap"], 89.0)            # (109-12)/109
        self.assertAlmostEqual(s["src_age_days"], 4.1)        # 2026-11-26T03:10Z
        self.assertEqual((s["lines_last"], s["status_last"]), (110, "ok"))

    def test_window_filters_rows_and_counts_data_days(self):
        """Записи вне окна не считаются, но data_days идёт от самой ранней."""
        self.write_journal([
            self._jr("2026-11-20T12:00:00Z", "igareck", "OLD", 90, "oldold11", 50, "ok"),
            self._jr("2026-11-26T12:47:47Z", "igareck", "A", 110, "cccc3333", 70, "ok"),
        ])
        rep = self.build()
        self.assertEqual(rep["journal"]["rows_in_window"], 1)
        self.assertAlmostEqual(rep["data_days"], 9.8)   # 9.75 -> банковское к 9.8
        self.assertEqual([s["name"] for s in rep["sources"]], ["A"])

    def test_stale_watch_uses_full_history(self):
        """«Сут. без изм.» — от последней смены хеша по всей истории вне окна."""
        self.write_journal([
            self._jr("2026-11-20T12:47:47Z", "igareck", "E", 90, "eeee5555", 50, "ok"),
            self._jr("2026-11-26T12:47:47Z", "igareck", "E", 90, "eeee5555", 50, "ok"),
        ])
        rep = self.build()
        s = self.find(rep, "E")
        self.assertAlmostEqual(s["days_since_change"], 9.7)
        watch = [w for w in rep["watch"] if w["name"] == "E"]
        self.assertEqual(len(watch), 1)
        self.assertIn("без изменений 9.7", watch[0]["reason"])
        self.assertEqual(watch[0]["since"], "2026-11-20T12:47:47Z")

    def test_err_series_watch(self):
        """Три последние записи ERR подряд — «под наблюдением» с датой начала."""
        self.write_journal([
            self._jr("2026-11-26T12:47:47Z", "igareck", "C", 10, "cccc4444", 5, "ok"),
            self._jr("2026-11-27T12:47:47Z", "igareck", "C", 0, "", 0, "ERR", http="403"),
            self._jr("2026-11-28T12:47:47Z", "igareck", "C", 0, "", 0, "ERR", http="403"),
            self._jr("2026-11-29T12:47:47Z", "igareck", "C", 0, "", 0, "ERR", http="403"),
        ])
        rep = self.build()
        s = self.find(rep, "C")
        self.assertEqual((s["err_rows"], s["distinct_hashes"], s["err_series"]),
                         (3, 1, 3))
        watch = [w for w in rep["watch"] if w["name"] == "C"]
        self.assertEqual(len(watch), 1)
        self.assertIn("серия ERR/0", watch[0]["reason"])
        self.assertEqual(watch[0]["since"], "2026-11-27T12:47:47Z")

    def test_uniq_zero_window_criterion(self):
        """uniq=0 во всех ok-записях окна — кандидат; одна ненулевая снимает."""
        self.write_journal([
            self._jr("2026-11-26T12:47:47Z", "igareck", "B", 50, "bbbb2222", 40, "ok", uniq=0),
            self._jr("2026-11-27T12:47:47Z", "igareck", "B", 50, "bbbb2222", 40, "ok", uniq=0),
            self._jr("2026-11-26T12:47:47Z", "igareck", "D", 50, "dddd4444", 40, "ok", uniq=5),
            self._jr("2026-11-27T12:47:47Z", "igareck", "D", 50, "dddd4444", 40, "ok", uniq=0),
        ])
        rep = self.build()
        self.assertTrue(self.find(rep, "B")["uniq_zero_window"])
        self.assertFalse(self.find(rep, "D")["uniq_zero_window"])   # была 5
        self.assertIn("uniq=0 на всём окне", [w["reason"] for w in rep["watch"]][0]
                      if rep["watch"] else "")
        self.assertTrue(any("кандидаты uniq=0" in n for n in rep["notes"]))

    def test_kpd_unavailable_for_old_format_rows(self):
        """Строки 11 колонок: rejected/dup_inside пусты — КПД «—», а не ноль."""
        header11 = "utc,group,source,lines,hash,in_file,status,http,ms,bytes,uniq"
        self.write_journal(
            [self._jr("2026-11-26T12:47:47Z", "igareck", "A", 110, "cccc3333", 70,
                      "ok", uniq=12).rsplit(",", 3)[0]],   # обрезаем 3 последних поля
            header=header11)
        rep = self.build()
        s = self.find(rep, "A")
        self.assertIsNone(s["kpd_clean"])
        self.assertIsNone(s["overlap"])

    def test_concentration_fork(self):
        """Вилка: loss_min = сумма uniq, loss_max = сумма in_file; доли группы."""
        self.write_journal([
            self._jr("2026-11-26T12:47:47Z", "igareck", "A", 100, "haaaaaaa1", 100, "ok", uniq=10),
            self._jr("2026-11-26T12:47:47Z", "igareck", "U", 40, "hubbbbb21", 40, "ok", uniq=0),
            self._jr("2026-11-27T12:47:47Z", "igareck", "A", 100, "haaaaaaa1", 100, "ok", uniq=10),
        ])
        rep = self.build(owners={"A": "x", "U": "y"})
        g = rep["groups"][0]
        self.assertEqual(g["name"], "igareck")
        self.assertEqual(g["snapshot_utc"], "2026-11-26T12:47:47Z")  # полный срез, а не частичный
        self.assertEqual(g["in_file_total"], 140)
        self.assertEqual(g["by_owner"]["x"],
                         {"sources": 1, "in_file": 100, "loss_min": 10,
                          "loss_max": 100, "share_pct": 71.4})
        self.assertEqual(g["by_owner"]["y"],
                         {"sources": 1, "in_file": 40, "loss_min": 0,
                          "loss_max": 40, "share_pct": 28.6})

    def test_concentration_unknown_uniq_is_none_not_zero(self):
        """Строки 7 колонок в срезе: uniq неизвестен — loss_min «неизвестно», не ноль."""
        self.write_journal(
            [self._jr("2026-11-26T12:47:47Z", "igareck", "A", 100, "haaaaaaa1", 100,
                      "ok", uniq=10).rsplit(",", 7)[0]],   # обрезаем до 7 колонок
            header="utc,group,source,lines,hash,in_file,status")
        rep = self.build()
        entry = rep["groups"][0]["by_owner"]["прочие"]
        self.assertIsNone(entry["loss_min"])
        self.assertEqual(entry["loss_max"], 100)
        self.assertTrue(any("нижняя граница вилки" in n for n in rep["notes"]))

    def test_twins_merged_by_pair(self):
        """9.2-3: одинаковый хеш у пары в двух срезах — одна запись, счётчики."""
        self.write_journal([
            self._jr("2026-11-26T12:47:47Z", "igareck", "A", 50, "hbothaa11", 0, "ok", uniq=0),
            self._jr("2026-11-26T12:47:47Z", "igareck", "B", 50, "hbothaa11", 0, "ok", uniq=0),
            self._jr("2026-11-27T12:47:47Z", "igareck", "A", 50, "hbothaa11", 0, "ok", uniq=0),
            self._jr("2026-11-27T12:47:47Z", "igareck", "B", 50, "hbothaa11", 0, "ok", uniq=0),
        ])
        rep = self.build()
        self.assertEqual(len(rep["twins"]), 1)
        t = rep["twins"][0]
        self.assertEqual((t["pair"], t["common"], t["same"], t["same_size"]),
                         (["A", "B"], 2, 2, 2))
        self.assertEqual((t["last_hash"], t["last_same_utc"]),
                         ("hbothaa11", "2026-11-27T12:47:47Z"))

    def test_missing_journal_gives_report_with_notes(self):
        """Файла нет: отчёт строится, примечание, data_days 0, md не пустой."""
        rep = self.build()
        self.assertEqual((rep["data_days"], rep["journal"]["rows_total"]), (0.0, 0))
        self.assertTrue(any("журнал пуст" in n for n in rep["notes"]))
        md = wr.render_md(rep)
        self.assertIn("Записей в окне нет", md)

    def test_damaged_rows_skipped_with_note(self):
        with open(self.journal, "w", encoding="utf-8") as f:
            f.write(",".join(wr.JOURNAL_COLUMNS) + "\n")
            f.write("мусорная строка без запятых\n")
            f.write("2026-11-99T99:99:99Z,igareck,BAD,1,x,0,ok,,,,0,,,\n")
            f.write(self._jr("2026-11-26T12:47:47Z", "igareck", "A", 110,
                             "cccc3333", 70, "ok", uniq=12) + "\n")
        rep = self.build()
        self.assertEqual(rep["journal"]["damaged"], 2)
        self.assertEqual(len(rep["sources"]), 1)
        self.assertTrue(any("повреждённых" in n for n in rep["notes"]))

    def test_sources_changed_note_requires_rows_before_change(self):
        """9.2-2: примечание о смене состава — только если журнал старее неё."""
        self.write_journal([
            self._jr("2026-11-26T12:47:47Z", "igareck", "A", 110, "cccc3333", 70, "ok"),
        ])
        # смена позже записей: журнал знал прежний состав — примечание нужно
        rep = self.build(sources_changed="2026-11-28T10:00:00+00:00")
        self.assertEqual(rep["sources_changed_utc"], "2026-11-28T10:00:00+00:00")
        self.assertTrue(any("состав источников менялся" in n for n in rep["notes"]))
        # смена до окна — примечания нет (как и раньше)
        rep2 = self.build(sources_changed="2026-11-10T10:00:00+00:00")
        self.assertFalse(any("состав источников менялся" in n for n in rep2["notes"]))
        # 9.2-2: смена в окне, но ДО первой записи журнала — примечания нет:
        # сравнимость внутри журнала не нарушена (первый запуск после смены)
        rep3 = self.build(sources_changed="2026-11-25T04:52:37Z")
        self.assertFalse(any("состав источников менялся" in n for n in rep3["notes"]))

    def test_main_writes_outputs_summary_and_archive(self):
        """main(): weekly.md/json + архив недели + дописывание в $GITHUB_STEP_SUMMARY."""
        self.write_journal([
            self._jr("2026-11-26T12:47:47Z", "igareck", "A", 110, "cccc3333", 70,
                     "ok", uniq=12, src_ts="2026-11-26T06:10:00+03:00",
                     rejected=3, dup=1),
        ])
        out_md = os.path.join(self.tmp, "weekly.md")
        out_json = os.path.join(self.tmp, "weekly.json")
        arch = os.path.join(self.tmp, "archive")
        summary = os.path.join(self.tmp, "summary.md")
        with open(summary, "w", encoding="utf-8") as f:
            f.write("предыдущий раздел\n")
        with mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": summary}):
            code = wr.main(["--journal", self.journal, "--out-md", out_md,
                            "--out-json", out_json, "--archive-dir", arch,
                            "--now", self.NOW, "--sources-file", os.path.join(self.tmp, "none.txt")])
        self.assertEqual(code, 0)
        with open(out_md, encoding="utf-8") as f:
            md = f.read()
        self.assertIn("Недельный отчёт по источникам", md)
        self.assertIn("| igareck | A |", md)
        with open(out_json, encoding="utf-8") as f:
            data = json.load(f)
        self.assertEqual(data["schema"], wr.SCHEMA)
        self.assertIn("igareck", set(data["owners"].values()))
        self.assertIn("BLACK_VLESS_RUS", data["owners"])
        self.assertEqual(data["journal"]["path"], self.journal)
        iso = wr.parse_ts(self.NOW).isocalendar()
        self.assertTrue(os.path.exists(
            os.path.join(arch, f"{iso[0]}-W{iso[1]:02d}.json")))
        with open(summary, encoding="utf-8") as f:
            content = f.read()
        self.assertTrue(content.startswith("предыдущий раздел"))   # дописано, не затёрто
        self.assertIn("Недельный отчёт", content)

    def test_main_survives_corrupted_journal(self):
        """Битый журнал не роняет main(): файлы пишутся, код выхода 0."""
        with open(self.journal, "w", encoding="utf-8") as f:
            f.write("\x00\xff bitый binary \x01\n")
        out_md = os.path.join(self.tmp, "weekly.md")
        out_json = os.path.join(self.tmp, "weekly.json")
        code = wr.main(["--journal", self.journal, "--out-md", out_md,
                        "--out-json", out_json,
                        "--archive-dir", os.path.join(self.tmp, "archive"),
                        "--now", self.NOW,
                        "--sources-file", os.path.join(self.tmp, "none.txt")])
        self.assertEqual(code, 0)
        with open(out_md, encoding="utf-8") as f:
            self.assertIn("Недельный отчёт", f.read())

    # ---- правки 9.2-2/9.2-3 в weekly_report.py ----

    def test_sources_changed_note_hidden_when_journal_younger(self):
        """Смена раньше первой записи журнала — примечания нет."""
        self.write_journal([
            self._jr("2026-11-26T12:47:47Z", "igareck", "A", 110, "cccc3333", 70, "ok"),
        ])
        rep = self.build(sources_changed="2026-11-25T04:52:37Z")
        self.assertFalse(any("состав источников менялся" in n for n in rep["notes"]))
        # появилась запись старее даты смены — примечание возвращается
        self.write_journal([
            self._jr("2026-11-25T00:00:00Z", "igareck", "A", 110, "aaaa1111", 70, "ok"),
            self._jr("2026-11-26T12:47:47Z", "igareck", "A", 110, "cccc3333", 70, "ok"),
        ])
        rep2 = self.build(sources_changed="2026-11-26T00:00:00Z")
        self.assertTrue(any("состав источников менялся" in n for n in rep2["notes"]))

    def test_sources_last_change_utc_converts_to_utc(self):
        """Зона автора (+03:00) приводится к UTC; мусор и ошибка — None."""
        done = wr.subprocess.CompletedProcess(
            args=[], returncode=0, stdout="2026-11-25T07:52:37+03:00")
        with mock.patch.object(wr.subprocess, "run", return_value=done):
            self.assertEqual(wr.sources_last_change_utc(), "2026-11-25T04:52:37Z")
        bad = wr.subprocess.CompletedProcess(
            args=[], returncode=0, stdout="не-дата")
        with mock.patch.object(wr.subprocess, "run", return_value=bad):
            self.assertIsNone(wr.sources_last_change_utc())
        failed = wr.subprocess.CompletedProcess(
            args=[], returncode=128, stdout="")
        with mock.patch.object(wr.subprocess, "run", return_value=failed):
            self.assertIsNone(wr.sources_last_change_utc())

    def test_twins_by_pairs_with_window_counters(self):
        """Двойники по парам: common/same/same_size, посл. хеш, MD-таблица."""
        self.assertEqual(wr.SCHEMA, "vpn-agg-weekly/2")
        self.write_journal([
            self._jr("2026-11-25T12:00:00Z", "igareck", "A", 50, "h1", 0, "ok", uniq=0),
            self._jr("2026-11-25T12:00:00Z", "igareck", "B", 50, "h1", 0, "ok", uniq=0),
            self._jr("2026-11-25T12:00:00Z", "igareck", "C", 10, "hc1", 0, "ok", uniq=0),
            self._jr("2026-11-25T12:00:00Z", "igareck", "D", 10, "hd1", 0, "ok", uniq=0),
            self._jr("2026-11-26T12:00:00Z", "igareck", "A", 50, "h2", 0, "ok", uniq=0),
            self._jr("2026-11-26T12:00:00Z", "igareck", "B", 50, "h2", 0, "ok", uniq=0),
            self._jr("2026-11-27T12:00:00Z", "igareck", "A", 50, "h3", 0, "ok", uniq=0),
            self._jr("2026-11-27T12:00:00Z", "igareck", "B", 50, "h4", 0, "ok", uniq=0),
        ])
        rep = self.build()
        self.assertEqual(len(rep["twins"]), 1)      # пара C/D (same=0) не попала
        t = rep["twins"][0]
        self.assertEqual((t["group"], t["pair"]), ("igareck", ["A", "B"]))
        self.assertEqual((t["common"], t["same"], t["same_size"]), (3, 2, 3))
        self.assertEqual((t["last_hash"], t["last_same_utc"]),
                         ("h2", "2026-11-26T12:00:00Z"))
        md = wr.render_md(rep)
        self.assertIn(
            "| igareck | A + B | 2/3 | 3/3 | 3 | `h2` | 2026-11-26T12:00:00Z |", md)


RIPE_FIXTURE = "\n".join([
    "# заголовок-комментарий",
    "ripencc|RU|ipv4|78.159.240.0|2048|20200101|allocated",
    "ripencc|RU|ipv4|95.163.232.0|256|20200101|assigned",
    "ripencc|DE|ipv4|185.16.0.0|65536|20200101|allocated",
    "ripencc|RU|ipv6|2a00:0000|32|20200101|allocated",
    "ripencc|NL|ipv6|2a01:0000|32|20200101|allocated",
    "ripencc|RU|ipv4|10.0.0.0|256|20200101|reserved",   # reserved — не читается
]) + "\n"

WL_VLESS_RU = (
    "vless://37af0181-5598-4aad-a040-d926bcb65757@78.159.240.11:445"
    "?encryption=none&type=grpc&security=reality&sni=passport.yandex.ru"
    "&fp=chrome&pbk=VHWmCkZwC5XE&serviceName=grpc#ru-chrome"
)
WL_VLESS_RU_FF = (
    "vless://37af0181-5598-4aad-a040-d926bcb65757@78.159.240.11:445"
    "?encryption=none&type=grpc&security=reality&sni=passport.yandex.ru"
    "&fp=firefox&pbk=VHWmCkZwC5XE&serviceName=grpc#ru-firefox"
)
WL_VLESS_DE = (
    "vless://11111111-2222-3333-4444-555555555555@185.16.5.5:443"
    "?encryption=none&type=tcp&security=reality&sni=example.com"
    "&fp=firefox&pbk=pbkvalue#de"
)
WL_VLESS_RAW = (
    "vless://cfa7fab8-9aef-4291-b4a2-9b0fd464457a@95.163.232.8:555"
    "?encryption=none&type=raw&security=reality&sni=1.4.8.8"
    "&fp=ios&pbk=pbkvalue2#raw-ios"
)


class TestWhitelist(unittest.TestCase):
    """Режим whitelist (9.4): GeoIP-индекс, канонический дедуп, пометки, сборка."""

    def test_geo_index_countries(self):
        geo = agg.RuGeoIndex(RIPE_FIXTURE)
        self.assertEqual(geo.countries_of("78.159.240.11"), {"RU"})
        self.assertEqual(geo.countries_of("95.163.232.8"), {"RU"})
        self.assertEqual(geo.countries_of("185.16.5.5"), {"DE"})
        self.assertEqual(geo.countries_of("8.8.8.8"), set())          # не RIPE
        self.assertEqual(geo.countries_of("2a00::1"), {"RU"})         # v6
        self.assertEqual(geo.countries_of("2a01::1"), {"NL"})
        self.assertEqual(geo.countries_of("10.0.0.1"), set())         # reserved

    def test_ip_literal(self):
        self.assertTrue(agg._wl_ip_literal("78.159.240.11"))
        self.assertTrue(agg._wl_ip_literal("[2a00::1]"))
        self.assertFalse(agg._wl_ip_literal("cdn.oldertown.ru"))
        self.assertFalse(agg._wl_ip_literal("6izx.workers.dev"))

    def test_records_filter_and_norm(self):
        recs = agg._wl_records([WL_VLESS_RU, WL_VLESS_DE, WL_VLESS_RAW,
                                "ss://xxx@1.2.3.4:443#no", "мусор"],
                               "test-pool")
        self.assertEqual(len(recs), 3)
        hosts = {r["host"] for r in recs}
        self.assertEqual(hosts, {"78.159.240.11", "185.16.5.5", "95.163.232.8"})
        raw = next(r for r in recs if r["host"] == "95.163.232.8")
        self.assertEqual(raw["net"], "tcp")        # raw нормализован в tcp
        self.assertEqual(raw["fp"], "ios")
        self.assertEqual(recs[0]["pool"], "test-pool")

    def test_canonical_fp_priority_and_transports(self):
        recs = agg._wl_records([WL_VLESS_RU, WL_VLESS_RU_FF, WL_VLESS_RAW], "p")
        canonical = agg._wl_canonical(recs)
        # два транспорта одного входа (grpc и tcp/raw) — обе записи остаются,
        # внутри grpc-группы побеждает firefox
        self.assertEqual(len(canonical), 2)
        grpc = next(r for r in canonical if r["net"] == "grpc")
        self.assertEqual(grpc["fp"], "firefox")
        self.assertIn("#ru-firefox", grpc["line"])
        # детерминизм: повторный прогон даёт тот же порядок
        self.assertEqual([r["line"] for r in agg._wl_canonical(recs)],
                         [r["line"] for r in canonical])

    def test_xray_tag(self):
        line = "vless://u@1.2.3.4:443?type=xhttp&security=tls&sni=a.b#name"
        self.assertEqual(agg._wl_xray_tagged(line, "h2, http/1.1"),
                         line + "%20%5Bxray%5D")
        self.assertEqual(agg._wl_xray_tagged(line + "%20%5Bxray%5D", "h2, http/1.1"),
                         line + "%20%5Bxray%5D")     # повторно не помечается
        self.assertEqual(agg._wl_xray_tagged(line, "h2"), line)
        xmux = "vless://u@1.2.3.4:443?extra=%7B%22xmux%22%3A1%7D&sni=a.b#n"
        self.assertEqual(agg._wl_xray_tagged(xmux, ""), xmux + "%20%5Bxray%5D")

    def test_seeds_loader(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "seeds.txt")
            with open(path, "w", encoding="utf-8") as f:
                f.write("# комментарий\n\n" + WL_VLESS_RU + "\n" +
                        "мусорная строка\n")
            seeds = agg.load_whitelist_seeds(path)
            self.assertEqual(len(seeds), 1)
            self.assertEqual(seeds[0]["host"], "78.159.240.11")
            self.assertEqual(seeds[0]["port"], 445)
            self.assertEqual(agg.load_whitelist_seeds(os.path.join(tmp, "no.txt")), [])

    def _wl_env(self, tmp, pools, seeds_text=""):
        """Каталог с пулами и seed-файлом; константы модуля указывают туда."""
        os.makedirs(os.path.join(tmp, "subscription"), exist_ok=True)
        for name, lines in pools.items():
            with open(os.path.join(tmp, "subscription", name + ".txt"),
                      "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
        seeds_path = os.path.join(tmp, "whitelist-seeds.txt")
        with open(seeds_path, "w", encoding="utf-8") as f:
            f.write(seeds_text)
        return seeds_path

    def test_run_whitelist_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            seeds_path = self._wl_env(
                tmp,
                pools={"igareck": [WL_VLESS_RU, WL_VLESS_RU_FF, WL_VLESS_DE],
                       "cepreu54": [WL_VLESS_RAW]},
                seeds_text=WL_VLESS_RU_FF.split("#")[0] + "#seed-confirmed\n")
            with mock.patch.object(agg, "OUT_DIR", os.path.join(tmp, "subscription")), \
                 mock.patch.object(agg, "WHITELIST_SEEDS_FILE", seeds_path), \
                 mock.patch.object(agg, "_wl_fetch_ripe",
                                   mock.Mock(return_value=RIPE_FIXTURE)), \
                 mock.patch.object(agg, "WHITELIST_TCP_CHECK", False), \
                 mock.patch.object(agg, "WHITELIST_RDAP_CHECK", False):
                st = agg.run_whitelist()
            self.assertIsNotNone(st)
            self.assertEqual(st["classified"]["ru"], 3)   # ru-chrome, ru-ff, raw-ios
            self.assertEqual(st["classified"]["foreign"], 1)
            self.assertEqual(st["seeds"], 1)
            # seed побеждает над авто-вариантом того же (uuid, вход, порт)
            with open(os.path.join(tmp, "subscription", "whitelist.txt"),
                      encoding="utf-8") as f:
                content = f.read()
            self.assertIn("#seed-confirmed", content)
            self.assertNotIn("#ru-firefox", content)
            self.assertNotIn("#ru-chrome", content)
            self.assertIn("#raw-ios", content)
            self.assertNotIn("185.16.5.5", content)       # DE отсеян
            # base64-пара на месте и согласована
            with open(os.path.join(tmp, "subscription", "whitelist_base64.txt"),
                      encoding="utf-8") as f:
                decoded = base64.b64decode(f.read()).decode("utf-8")
            self.assertEqual(decoded.count("\r\n") + 1,
                             content.strip().count("\n") + 1)

    def test_run_whitelist_skips_without_pools(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(agg, "OUT_DIR", os.path.join(tmp, "subscription")):
                self.assertIsNone(agg.run_whitelist())

    def test_run_whitelist_skips_when_ripe_down(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._wl_env(tmp, pools={"igareck": [WL_VLESS_RU], "cepreu54": []})
            with mock.patch.object(agg, "OUT_DIR", os.path.join(tmp, "subscription")), \
                 mock.patch.object(agg, "_wl_fetch_ripe",
                                   mock.Mock(return_value=None)):
                self.assertIsNone(agg.run_whitelist())

    def test_run_whitelist_shrink_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            seeds_path = self._wl_env(
                tmp,
                pools={"igareck": [WL_VLESS_RU_FF, WL_VLESS_RAW], "cepreu54": []},
                seeds_text="")
            # прежний файл «большой» (30 строк) — новый результат меньше 25%
            with open(os.path.join(tmp, "subscription", "whitelist.txt"),
                      "w", encoding="utf-8") as f:
                f.write("\n".join(["vless://old"] * 30) + "\n")
            with mock.patch.object(agg, "OUT_DIR", os.path.join(tmp, "subscription")), \
                 mock.patch.object(agg, "WHITELIST_SEEDS_FILE", seeds_path), \
                 mock.patch.object(agg, "_wl_fetch_ripe",
                                   mock.Mock(return_value=RIPE_FIXTURE)), \
                 mock.patch.object(agg, "WHITELIST_TCP_CHECK", False), \
                 mock.patch.object(agg, "WHITELIST_RDAP_CHECK", False):
                with self.assertRaises(agg.ShrinkRejected):
                    agg.run_whitelist()

    def test_format_whitelist_section(self):
        st = {"vless": 1179, "classified": {"ru": 71, "foreign": 380, "non-ripe": 718,
                                            "unresolved": 9, "ambiguous": 1},
              "canonical": 61, "tcp_dropped": 26, "rdap_dropped": 5,
              "rdap_unknown": 6, "seeds": 8, "final": 34}
        md = agg.format_whitelist_section(st)
        self.assertIn("### Подписка whitelist", md)
        self.assertIn("**71**", md)
        self.assertIn("**34**", md)
        self.assertIn("whitelist.txt", md)

    def test_parser_accepts_whitelist_mode(self):
        args = agg.build_parser().parse_args(["--mode", "whitelist"])
        self.assertEqual(args.mode, "whitelist")
        with self.assertRaises(SystemExit):
            agg.build_parser().parse_args(["--mode", "нет-такого-режима"])


if __name__ == "__main__":
    unittest.main()
