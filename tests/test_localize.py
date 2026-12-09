import argparse
import base64
from contextlib import redirect_stdout, redirect_stderr
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import localize


class PackageTests(unittest.TestCase):
    def setUp(self):
        # Реальный каталог создаётся отдельно от системного профиля.
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name).resolve()
        self.ide = self.root / "ide"
        self.app = self.ide / "resources/app"
        (self.app / "out/jetskiAgent").mkdir(parents=True)
        self.executable = self.ide / "Antigravity.exe"
        header = bytearray(128)
        header[:2] = b"MZ"
        header[0x3C:0x40] = (64).to_bytes(4, "little")
        header[64:70] = b"PE\0\0\x64\x86"
        self.executable.write_bytes(header)
        self.agent = self.app / "out/jetskiAgent/main.js"
        self.agent.write_bytes(b"synthetic agent")
        digest = base64.b64encode(hashlib.sha256(self.agent.read_bytes()).digest())

        self.sources = self.root / "source"
        self.sources.mkdir()
        original_license = (localize.ROOT / "LICENSE").read_bytes()
        (self.sources / "LICENSE").write_bytes(original_license)
        self.write_json(self.sources / "compatibility.json", {
            "appVersion": "2.10.0",
            "engineVersion": "1.107.0",
            "machine": "0x8664",
            "integrityFile": "jetskiAgent/main.js",
            "sha256Base64": digest.decode().rstrip("="),
        })
        self.write_json(self.app / "package.json", {"version": "1.107.0"})
        self.write_json(self.app / "product.json", {
            "checksums": {"jetskiAgent/main.js": digest.decode().rstrip("=")},
        })
        self.write_json(self.app / "out/nls.keys.json", [
            ["editor", ["editorMenu"]], ["agent", ["openAgentSettings"]],
        ])
        self.write_json(self.app / "out/nls.messages.json", ["Editor", "Open {0} Settings"])
        self.dictionary = self.sources / "dictionary.ru.json"
        self.write_json(self.dictionary, [{
            "index": 1, "key": "openAgentSettings", "source": "Open {0} Settings",
            "translation": "Открыть настройки {0}",
        }])

        self.base = self.root / "microsoft-ru"
        self.base.mkdir()
        self.write_json(self.base / "package.json", {
            "publisher": "MS-CEINTL", "name": "vscode-language-pack-ru", "version": "1.2.3",
            "contributes": {"localizations": [{
                "languageId": "ru", "translations": [
                    {"id": "vscode", "path": "./core.json"},
                    {"id": "vscode.git", "path": "./git.json"},
                ],
            }]},
            "main": "./never-include.js",
        })
        self.write_json(self.base / "core.json", {"contents": {"editor": {"editorMenu": "Редактор"}}})
        self.write_json(self.base / "git.json", {"contents": {"git": {"clone": "Клонировать"}}})
        (self.base / "LICENSE.txt").write_text("Синтетическая лицензия", encoding="utf-8")
        (self.base / "never-include.js").write_bytes(b"synthetic unused script")
        self.output = self.root / "result.vsix"
        self.inputs_before = self.snapshot()

    def write_json(self, path, value):
        path.write_bytes(localize.json_bytes(value))

    def snapshot(self):
        return {path: path.read_bytes()
                for root in (self.ide, self.base, self.sources)
                for path in root.rglob("*") if path.is_file()}

    def args(self, action):
        return argparse.Namespace(action=action, ide=self.ide, base=self.base,
                                  output=self.output, dictionary=self.dictionary)

    def run_action(self, action, version="2.10.0", args=None):
        with (patch.object(localize, "ROOT", self.sources),
              patch.object(localize, "windows_product_version", return_value=version),
              patch("socket.socket", side_effect=AssertionError("сетевая операция")),
              patch("socket.getaddrinfo", side_effect=AssertionError("разрешение сетевого адреса")),
              patch("subprocess.Popen", side_effect=AssertionError("запуск дочернего процесса")),
              redirect_stdout(io.StringIO()) as stdout):
            localize.run(args or self.args(action))
            return json.loads(stdout.getvalue())

    def test_plan_build_verify_and_sources_stay_identical(self):
        plan = self.run_action("plan")
        self.assertFalse(self.output.exists())
        self.assertEqual(self.snapshot(), self.inputs_before)
        build = self.run_action("build")
        verify = self.run_action("verify")
        self.assertEqual(plan["sha256"], build["sha256"])
        self.assertEqual(build["sha256"], verify["sha256"])
        with zipfile.ZipFile(self.output) as archive:
            self.assertIsNone(archive.testzip())
            manifest = json.loads(archive.read("extension/package.json"))
            locale = manifest["contributes"]["localizations"][0]
            self.assertEqual(locale["languageId"], "ru-x-agy")
            self.assertNotIn("main", manifest)
            self.assertNotIn("activationEvents", manifest)
            self.assertFalse(any(name.endswith(".js") for name in archive.namelist()))
            core = json.loads(archive.read("extension/translations/0.i18n.json"))
            self.assertEqual(core["contents"]["editor"]["editorMenu"], "Редактор")
            self.assertEqual(core["contents"]["agent"]["openAgentSettings"],
                             "Открыть настройки {0}")
            self.assertEqual(archive.read("extension/translations/1.i18n.json"),
                             (self.base / "git.json").read_bytes())
            self.assertIn("extension/base-notices/LICENSE.txt", archive.namelist())
        self.assertEqual(self.snapshot(), self.inputs_before)
        self.output.unlink()
        self.assertEqual(self.snapshot(), self.inputs_before)

    def test_base_vsix_and_directory_produce_identical_package(self):
        base_vsix = self.root / "base.vsix"
        with zipfile.ZipFile(base_vsix, "w") as archive:
            for path in self.base.iterdir():
                archive.write(path, f"extension/{path.name}")
        args = self.args("plan")
        args.base = base_vsix
        self.assertEqual(self.run_action("plan")["sha256"],
                         self.run_action("plan", args=args)["sha256"])

    def test_version_or_machine_mismatch_is_rejected(self):
        with self.assertRaisesRegex(localize.BuildError, "версия Antigravity"):
            self.run_action("build", version="2.11.0")
        header = bytearray(self.executable.read_bytes())
        header[68:70] = b"\x64\xaa"
        self.executable.write_bytes(header)
        with self.assertRaisesRegex(localize.BuildError, "архитектура"):
            self.run_action("build")
        self.assertFalse(self.output.exists())

    def test_modified_agent_is_rejected(self):
        self.agent.write_bytes(b"modified")
        with self.assertRaisesRegex(localize.BuildError, "SHA-256"):
            self.run_action("build")
        self.assertFalse(self.output.exists())

    def test_changed_source_and_missing_placeholder_are_rejected(self):
        original = json.loads(self.dictionary.read_bytes())
        entries = [dict(original[0], source="Open Advanced Settings")]
        self.write_json(self.dictionary, entries)
        with self.assertRaisesRegex(localize.BuildError, "исходный текст"):
            self.run_action("plan")
        entries = [dict(original[0], translation="Открыть настройки")]
        self.write_json(self.dictionary, entries)
        with self.assertRaisesRegex(localize.BuildError, "подстановки"):
            self.run_action("plan")

    def test_existing_translation_conflict_is_rejected(self):
        self.write_json(self.base / "core.json", {
            "contents": {"agent": {"openAgentSettings": "Открыть параметры {0}"}},
        })
        with self.assertRaisesRegex(localize.BuildError, "конфликтует"):
            self.run_action("build")
        self.assertFalse(self.output.exists())

    def test_output_is_never_overwritten_and_tampering_is_rejected(self):
        self.run_action("build")
        original = self.output.read_bytes()
        with self.assertRaisesRegex(localize.BuildError, "существует"):
            self.run_action("build")
        self.assertEqual(original, self.output.read_bytes())
        self.output.write_bytes(original + b"bad")
        with self.assertRaisesRegex(localize.BuildError, "SHA-256 VSIX"):
            self.run_action("verify")

    def test_write_inside_ide_is_rejected(self):
        args = self.args("build")
        args.output = self.ide / "result.vsix"
        with self.assertRaisesRegex(localize.BuildError, "вне папок"):
            self.run_action("build", args=args)
        self.assertFalse(args.output.exists())

    def test_relative_paths_cannot_escape_base(self):
        for path in ("../outside.json", "/outside.json", "C:/outside.json", r"..\outside.json"):
            with self.subTest(path=path), self.assertRaises(localize.BuildError):
                localize.relative_name(path)

    def test_cli_returns_failure_status(self):
        with redirect_stderr(io.StringIO()) as stderr:
            result = localize.main(["plan", "--ide", str(self.root / "missing.exe"),
                                    "--base", str(self.base), "--output", str(self.output)])
        self.assertEqual(result, 2)
        self.assertIn("Остановлено", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
