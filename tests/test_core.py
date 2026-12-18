import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core import config as cfgmod
from app.core import log as applog
from app.core import paths, proc, safety, tasks

TEST_KEY = r"HKCU\Software\PCSentinelTest"


def reg_query_value(key: str, name: str):
    r = subprocess.run(["reg", "query", key, "/v", name], capture_output=True, text=True)
    return r.stdout if r.returncode == 0 else None


def reg_cleanup():
    subprocess.run(["reg", "delete", TEST_KEY, "/f"], capture_output=True, text=True)


class TestRedact(unittest.TestCase):
    def test_redact_hides_vt_key(self):
        token = "a" * 64
        text = f"erro ao chamar apikey={token} e header x-apikey: {token}"
        out = applog.redact(text)
        self.assertNotIn(token, out)
        self.assertIn("[REDACTED]", out)


class TestProc(unittest.TestCase):
    def test_run_ps_json_roundtrip(self):
        data = proc.run_ps_json("@{ a = 1; b = 'dois'; c = @(1,2,3) } | ConvertTo-Json -Compress")
        self.assertEqual(data["a"], 1)
        self.assertEqual(data["b"], "dois")
        self.assertEqual(data["c"], [1, 2, 3])

    def test_spaces_in_path_param(self):
        with tempfile.TemporaryDirectory() as td:
            weird = Path(td) / "pasta com espaço e ação"
            weird.mkdir()
            (weird / "arquivo.txt").write_text("oi", encoding="utf-8")
            script = """
            $p = Get-Item -LiteralPath $Caminho
            @{ exists = $p.Exists; name = $p.Name; full = $p.FullName } | ConvertTo-Json -Compress
            """
            data = proc.run_ps_json(script, params={"Caminho": str(weird)})
            self.assertTrue(data["exists"])
            self.assertEqual(data["name"], "pasta com espaço e ação")
            self.assertEqual(Path(data["full"]), weird)

    def test_run_collects_output_and_exit_code(self):
        res = proc.run([sys.executable, "-c", "print('linha1'); print('linha2')"])
        self.assertEqual(res.returncode, 0)
        self.assertIn("linha1", res.stdout)
        self.assertIn("linha2", res.stdout)

    def test_run_cancel_kills_process(self):
        ev = threading.Event()
        result = {}

        def worker():
            result["r"] = proc.run(
                [sys.executable, "-c", "import time; print('start', flush=True); time.sleep(30)"],
                on_line=lambda line: ev.set() if "start" in line else None,
                cancel_event=ev,
                poll_interval=0.2,
            )

        t = threading.Thread(target=worker)
        t.start()
        t.join(timeout=15)
        self.assertFalse(t.is_alive(), "processo deveria ter sido cancelado")
        self.assertTrue(result["r"].canceled)

    def test_run_ps_failure_reports_output(self):
        ok, out = proc.run_ps("Write-Error 'deu ruim'; exit 3")
        self.assertFalse(ok)
        self.assertTrue(len(out) > 0)


class TestConfig(unittest.TestCase):
    def test_config_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "config.json"
            c = cfgmod.Config.load(p)
            self.assertEqual(c.get("vt_daily_budget"), 450)
            self.assertEqual(c.get("vt_scan_cap"), 250)
            self.assertFalse(c.get("vt_allow_upload"))
            c.set_many({"tron_path": r"C:\tron", "vt_scan_cap": 10})
            c.save(p)
            c2 = cfgmod.Config.load(p)
            self.assertEqual(c2.get("tron_path"), r"C:\tron")
            self.assertEqual(c2.get("vt_scan_cap"), 10)

    def test_dpapi_roundtrip(self):
        secret = "b" * 64
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "config.json"
            c = cfgmod.Config.load(p)
            try:
                c.set_secret("vt_api_key", secret)
            except OSError as e:
                self.skipTest(f"DPAPI indisponivel: {e}")
            c.save(p)
            raw = p.read_text(encoding="utf-8")
            self.assertNotIn(secret, raw)
            c2 = cfgmod.Config.load(p)
            self.assertEqual(c2.get_secret("vt_api_key"), secret)

    def test_mask_secret(self):
        self.assertEqual(cfgmod.mask_secret("abcdef1234567890"), "abcd…7890")
        self.assertEqual(cfgmod.mask_secret(""), "")


class TestTasks(unittest.TestCase):
    def test_task_cancel_runs_callback(self):
        done = threading.Event()
        seen = {}

        def fn(task):
            task.log("comecando")
            for _ in range(200):
                if task.cancelled:
                    return "cancelado"
                time.sleep(0.01)
            return "terminou"

        def on_done(task):
            seen["result"] = task.result
            done.set()

        t = tasks.Task("teste", fn, on_done=on_done)
        t.start()
        time.sleep(0.05)
        t.cancel()
        self.assertTrue(done.wait(5))
        self.assertEqual(seen["result"], "cancelado")
        self.assertIn("comecando", t.logs)

    def test_task_error_is_captured(self):
        done = threading.Event()

        def fn(task):
            raise ValueError("boom")

        t = tasks.Task("erro", fn, on_done=lambda task: done.set())
        t.start()
        self.assertTrue(done.wait(5))
        self.assertIsInstance(t.error, ValueError)


class TestSafety(unittest.TestCase):
    def setUp(self):
        reg_cleanup()
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)

    def tearDown(self):
        reg_cleanup()
        self.tmp.cleanup()

    def _get(self, name):
        return reg_query_value(TEST_KEY, name)

    def test_safety_reg_set_and_revert(self):
        rid = safety.journal_begin("test_set", "Teste reg_set", base_dir=self.base)
        # aplica manualmente (simula o tweak)
        subprocess.run(["reg", "add", TEST_KEY, "/v", "X", "/t", "REG_SZ", "/d", "1", "/f"], capture_output=True)
        self.assertIsNotNone(self._get("X"))
        safety.journal_record(rid, {"type": "reg_set", "key": TEST_KEY, "name": "X", "exists": False}, base_dir=self.base)
        safety.journal_finish(rid, base_dir=self.base)
        receipts = safety.list_receipts(base_dir=self.base)
        self.assertEqual(len(receipts), 1)
        self.assertEqual(receipts[0]["status"], "applied")
        ok, msg = safety.revert(rid, base_dir=self.base)
        self.assertTrue(ok, msg)
        self.assertIsNone(self._get("X"))
        self.assertEqual(safety.list_receipts(base_dir=self.base)[0]["status"], "reverted")

    def test_safety_reg_delete_and_revert(self):
        subprocess.run(["reg", "add", TEST_KEY, "/v", "Y", "/t", "REG_SZ", "/d", "abc", "/f"], capture_output=True)
        rid = safety.journal_begin("test_del", "Teste reg_delete", base_dir=self.base)
        subprocess.run(["reg", "delete", TEST_KEY, "/v", "Y", "/f"], capture_output=True)
        self.assertIsNone(self._get("Y"))
        safety.journal_record(rid, {"type": "reg_delete", "key": TEST_KEY, "name": "Y", "exists": True, "value": "abc", "kind": "REG_SZ"}, base_dir=self.base)
        safety.journal_finish(rid, base_dir=self.base)
        ok, msg = safety.revert(rid, base_dir=self.base)
        self.assertTrue(ok, msg)
        out = self._get("Y")
        self.assertIsNotNone(out)
        self.assertIn("abc", out)

    def test_revert_all_reverse_order(self):
        subprocess.run(["reg", "add", TEST_KEY, "/v", "A", "/t", "REG_SZ", "/d", "1", "/f"], capture_output=True)
        subprocess.run(["reg", "add", TEST_KEY, "/v", "B", "/t", "REG_SZ", "/d", "2", "/f"], capture_output=True)
        r1 = safety.journal_begin("t1", "A", base_dir=self.base)
        subprocess.run(["reg", "delete", TEST_KEY, "/v", "A", "/f"], capture_output=True)
        safety.journal_record(r1, {"type": "reg_delete", "key": TEST_KEY, "name": "A", "exists": True, "value": "1", "kind": "REG_SZ"}, base_dir=self.base)
        safety.journal_finish(r1, base_dir=self.base)
        r2 = safety.journal_begin("t2", "B", base_dir=self.base)
        subprocess.run(["reg", "delete", TEST_KEY, "/v", "B", "/f"], capture_output=True)
        safety.journal_record(r2, {"type": "reg_delete", "key": TEST_KEY, "name": "B", "exists": True, "value": "2", "kind": "REG_SZ"}, base_dir=self.base)
        safety.journal_finish(r2, base_dir=self.base)
        res = safety.revert_all(base_dir=self.base)
        self.assertEqual(len(res), 2)
        self.assertTrue(all(ok for _, ok, _ in res))
        self.assertIn("1", self._get("A"))
        self.assertIn("2", self._get("B"))

    def test_cmd_action_revert(self):
        rid = safety.journal_begin("tcmd", "cmd", base_dir=self.base)
        safety.journal_record(rid, {"type": "cmd", "args": ["reg", "add", TEST_KEY, "/v", "C", "/t", "REG_SZ", "/d", "9", "/f"]}, base_dir=self.base)
        safety.journal_finish(rid, base_dir=self.base)
        ok, msg = safety.revert(rid, base_dir=self.base)
        self.assertTrue(ok, msg)
        self.assertIn("9", self._get("C"))


if __name__ == "__main__":
    unittest.main()
