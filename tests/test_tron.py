import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core import tron

REAL_TRON = Path(r"C:\Users\MARY\Downloads\tron cleaner\tron")


def make_fixture(root: Path):
    (root / "resources" / "functions").mkdir(parents=True)
    (root / "resources" / "stage_1_tempclean").mkdir(parents=True)
    (root / "resources" / "stage_2_de-bloat").mkdir(parents=True)
    (root / "resources" / "stage_3_disinfect").mkdir(parents=True)
    (root / "resources" / "stage_6_optimize").mkdir(parents=True)
    (root / "resources" / "functions" / "initialize_environment.bat").write_text(
        "set TRON_VERSION=9.9.9\nset TRON_DATE=2030-01-01\n", encoding="utf-8"
    )
    (root / "tron.bat").write_text(
        "set SCRIPT_VERSION=2.0.0\n"
        ":parse_cmdline_args\n"
        "for %%i in (%*) do (\n"
        "  if /i %%i==-a set AUTORUN=yes\n"
        "  if /i %%i==-sdb set SKIP_DEBLOAT=yes\n"
        "  if /i %%i==-sk set SKIP_KASPERSKY_SCAN=yes\n"
        "  if /i %%i==-sd set SKIP_DEFRAG=yes\n"
        ")\n"
        ":stage_2_de-bloat\n"
        "if /i %SKIP_DEBLOAT%==no call x.bat\n"
        ":stage_3_disinfect\n"
        "if /i %SKIP_KASPERSKY_SCAN%==no call y.bat\n"
        ":stage_6_optimize\n"
        "if /i %SKIP_DEFRAG%==no call z.bat\n",
        encoding="utf-8",
    )
    (root / "resources" / "functions" / "tron_settings.bat").write_text(
        ":: AUTORUN        (-a)  = Automatic execution\n"
        ":: SKIP_DEBLOAT   (-sdb) = Skip de-bloat section\n"
        ":: SKIP_KASPERSKY_SCAN (-sk) = Skip Kaspersky scan\n"
        ":: SKIP_DEFRAG    (-sd) = Skip defrag\n"
        ":: SKIP_MYSTERY   (-smy) = No such switch in tron.bat\n"
        "set LOGPATH=%SystemDrive%\\logs\\tron\n"
        "set LOGFILE=tron.log\n"
        "set AUTORUN=no\n"
        "set SKIP_DEBLOAT=no\n"
        "set SKIP_KASPERSKY_SCAN=no\n"
        "set SKIP_DEFRAG=no\n"
        "set SKIP_MYSTERY=no\n",
        encoding="utf-8",
    )
    (root / "resources" / "stage_3_disinfect" / "stage_3_disinfect.bat").write_text(
        "if /i %SKIP_KASPERSKY_SCAN%==no call run_kvrt.bat\n", encoding="utf-8"
    )
    (root / "resources" / "stage_6_optimize" / "stage_6_optimize.bat").write_text(
        "if /i %SKIP_DEFRAG%==no call defrag.bat\n", encoding="utf-8"
    )


class TestTronReal(unittest.TestCase):
    @unittest.skipUnless((REAL_TRON / "tron.bat").exists(), "Tron real nao encontrado nesta maquina")
    def test_parse_real_tron_files(self):
        info = tron.parse_tron(REAL_TRON)
        self.assertEqual(info.version, "12.0.8")
        self.assertEqual(info.date, "2025-01-09")
        self.assertEqual(info.script_version, "1.2.3")
        self.assertGreaterEqual(len(info.options), 20)
        by_var = {o.var: o for o in info.options}
        self.assertEqual(by_var["SKIP_DEBLOAT"].switch, "-sdb")
        self.assertEqual(by_var["SKIP_KASPERSKY_SCAN"].switch, "-sk")
        self.assertTrue(by_var["SKIP_DEBLOAT"].is_skip)
        self.assertEqual(by_var["SKIP_DEFRAG"].stage, "stage_6_optimize")
        self.assertEqual(by_var["SKIP_KASPERSKY_SCAN"].stage, "stage_3_disinfect")
        self.assertEqual(by_var["SKIP_DEBLOAT"].stage, "stage_2_de-bloat")
        self.assertEqual(by_var["AUTORUN"].switch, "-a")
        self.assertFalse(by_var["AUTORUN"].is_skip)
        self.assertEqual(len(info.unmapped), 0)
        self.assertTrue(str(info.log_path).lower().endswith(r"logs\tron\tron.log"))
        tools3 = " ".join(info.stage_tools.get("stage_3_disinfect", [])).lower()
        self.assertIn("kaspersky", tools3)
        self.assertIn("adwcleaner", tools3)
        self.assertIn("malwarebytes", tools3)
        # todo SKIP_* com switch mapeado precisa de stage
        for o in info.options:
            if o.is_skip:
                self.assertTrue(o.stage, f"{o.var} sem stage")


class TestTronFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "tron"
        make_fixture(self.root)
        self.info = tron.parse_tron(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_fixture_basic_parse(self):
        self.assertEqual(self.info.version, "9.9.9")
        self.assertEqual(self.info.script_version, "2.0.0")
        self.assertTrue(str(self.info.log_path).lower().endswith(r"logs\tron\tron.log"))

    def test_parse_fixture_with_unknown_var_is_unmapped(self):
        self.assertIn("SKIP_MYSTERY", self.info.unmapped)
        vars_ = {o.var for o in self.info.options}
        self.assertNotIn("SKIP_MYSTERY", vars_)
        args = tron.build_args(self.info, {"SKIP_MYSTERY": True})
        self.assertNotIn("-smy", args)

    def test_build_args_skip_selected(self):
        args = tron.build_args(self.info, {"SKIP_DEBLOAT": True, "SKIP_KASPERSKY_SCAN": False, "AUTORUN": True})
        self.assertIn("-sdb", args)
        self.assertIn("-a", args)
        self.assertNotIn("-sk", args)
        self.assertNotIn("-sd", args)

    def test_preview_plan_marks_skipped(self):
        items = tron.preview_plan(self.info, {"SKIP_DEBLOAT": True})
        by_switch = {i.switch: i for i in items}
        self.assertTrue(by_switch["-sdb"].skipped)
        self.assertFalse(by_switch["-sk"].skipped)
        self.assertIn("de-bloat", by_switch["-sdb"].text.lower())

    def test_overlay_and_restore_roundtrip(self):
        original = self.info.settings_path.read_text(encoding="utf-8")
        backup = tron.apply_settings_overlay(self.info, {"AUTO_REBOOT_DELAY": "30"})
        self.assertTrue(backup.exists())
        self.assertIn("AUTO_REBOOT_DELAY=30", self.info.settings_path.read_text(encoding="utf-8"))
        self.assertEqual(tron.last_backup(self.info), backup)
        tron.restore_settings(backup)
        self.assertEqual(self.info.settings_path.read_text(encoding="utf-8"), original)

    def test_discover_with_config_path(self):
        configured = str(self.root)

        class Cfg:
            def get(self, k, d=None):
                return configured if k == "tron_path" else d

        found = tron.discover(Cfg())
        self.assertIsNotNone(found)
        self.assertEqual(found.root, self.root.resolve())

    def test_no_tron_returns_none(self):
        with tempfile.TemporaryDirectory() as td:
            class Cfg:
                def get(self, k, d=None):
                    return td if k == "tron_path" else d

            self.assertIsNone(tron.discover(Cfg()))

    def test_presets_have_required_keys(self):
        p = tron.presets()
        self.assertIn("padrão", p)
        self.assertIn("só_antivirus", p)
        self.assertIn("só_limpeza", p)
        self.assertTrue(p["padrão"]["AUTORUN"])
        self.assertFalse(p["padrão"].get("SKIP_DEBLOAT", False))
        self.assertTrue(p["só_antivirus"].get("SKIP_DEBLOAT"))
        self.assertFalse(p["só_antivirus"].get("SKIP_ANTIVIRUS_SCANS", False))
        self.assertTrue(p["só_limpeza"].get("SKIP_ANTIVIRUS_SCANS"))
        self.assertFalse(p["só_limpeza"].get("SKIP_DEBLOAT", False))


if __name__ == "__main__":
    unittest.main()
