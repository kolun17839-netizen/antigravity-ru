#!/usr/bin/env python3
"""Автономная сборка декларативного VSIX для проверенной версии Antigravity."""

import argparse
import base64
from collections import Counter
from contextlib import contextmanager
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import struct
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile


ROOT = Path(__file__).resolve().parent
LOCALE = "ru-x-agy"
EXTENSION = "antigravity-ru-local"
DISPLAY_NAME = "Русский — Antigravity"
PUBLISHER = "antigravity-ru"
VERSION = "0.1.0"
PLACEHOLDER = re.compile(r"\{[0-9]+\}")


class BuildError(Exception):
    """Ожидаемая причина остановки с сообщением для пользователя."""


def json_bytes(value):
    return (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def read_json(data, name):
    try:
        return json.loads(data.decode("utf-8-sig"))
    except (UnicodeError, ValueError) as error:
        raise BuildError(f"Некорректный JSON в {name}") from error


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def relative_name(name):
    if not isinstance(name, str) or "\\" in name or ":" in name:
        raise BuildError("Путь к ресурсу должен быть относительным")
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or not path.parts:
        raise BuildError(f"Недопустимый путь к ресурсу {name}")
    return path.as_posix()


def local_path(path):
    if sys.platform != "win32":
        return path.resolve()

    import ctypes
    from ctypes import wintypes

    drive_type = ctypes.WinDLL("kernel32.dll", winmode=0x800).GetDriveTypeW
    drive_type.argtypes = (wintypes.LPCWSTR,)
    drive_type.restype = wintypes.UINT

    def check_drive(candidate):
        if not re.fullmatch(r"[A-Za-z]:\\", candidate.anchor) or drive_type(candidate.anchor) == 4:
            raise BuildError("Используйте путь на локальном диске Windows")

    absolute = path.absolute()
    check_drive(absolute)
    resolved = absolute.resolve()
    check_drive(resolved)
    return resolved


def inside(root, name):
    path = local_path(root / relative_name(name))
    if not path.is_relative_to(root):
        raise BuildError(f"Ресурс расположен за пределами выбранной папки ({name})")
    return path


def pe_machine(path):
    with path.open("rb") as stream:
        if stream.read(2) != b"MZ":
            raise BuildError("В выбранном файле отсутствует заголовок MZ")
        stream.seek(0x3C)
        offset = stream.read(4)
        if len(offset) != 4:
            raise BuildError("Заголовок PE обрезан")
        stream.seek(int.from_bytes(offset, "little"))
        header = stream.read(6)
        if len(header) != 6 or header[:4] != b"PE\0\0":
            raise BuildError("Заголовок PE не найден")
    return f"0x{int.from_bytes(header[4:], 'little'):04X}"


def windows_product_version(executable):
    if sys.platform != "win32":
        raise BuildError("Версию установленной IDE нужно проверить на Windows")

    import ctypes
    from ctypes import wintypes

    version = ctypes.WinDLL("version.dll", use_last_error=True, winmode=0x800)
    version.GetFileVersionInfoSizeW.argtypes = (
        wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD),
    )
    version.GetFileVersionInfoSizeW.restype = wintypes.DWORD
    version.GetFileVersionInfoW.argtypes = (
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
    )
    version.GetFileVersionInfoW.restype = wintypes.BOOL
    version.VerQueryValueW.argtypes = (
        ctypes.c_void_p, wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.UINT),
    )
    version.VerQueryValueW.restype = wintypes.BOOL
    path = str(executable)
    size = version.GetFileVersionInfoSizeW(path, None)
    if not size:
        raise BuildError("Метаданные версии исполняемого файла не найдены")
    buffer = ctypes.create_string_buffer(size)
    if not version.GetFileVersionInfoW(path, 0, size, buffer):
        raise BuildError("Не удалось прочитать метаданные версии")

    def query(key):
        pointer = ctypes.c_void_p()
        length = wintypes.UINT()
        if version.VerQueryValueW(buffer, key, ctypes.byref(pointer), ctypes.byref(length)):
            return pointer.value, length.value
        return None, 0

    translations, length = query(r"\VarFileInfo\Translation")
    values = set()
    if translations and length >= 4:
        for language, codepage in struct.iter_unpack(
            "<HH", ctypes.string_at(translations, length - length % 4),
        ):
            key = f"\\StringFileInfo\\{language:04x}{codepage:04x}\\ProductVersion"
            pointer, count = query(key)
            if pointer and count:
                values.add(ctypes.wstring_at(pointer, count).rstrip("\0"))
    if len(values) > 1:
        raise BuildError("В исполняемом файле указаны разные версии продукта")
    if values:
        value = values.pop()
    else:
        pointer, length = query("\\")
        if not pointer or length < 52:
            raise BuildError("Запись версии продукта недоступна")
        data = struct.unpack("<13I", ctypes.string_at(pointer, 52))
        if data[0] != 0xFEEF04BD:
            raise BuildError("Некорректная запись версии продукта")
        value = ".".join(str(word) for word in (
            data[4] >> 16, data[4] & 0xFFFF, data[5] >> 16, data[5] & 0xFFFF,
        ))
    value = value.strip()
    if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+\.0", value):
        value = value[:-2]
    return value


def inspect_ide(executable, compatibility):
    app = executable.parent / "resources/app"
    machine = pe_machine(executable)
    if machine != compatibility["machine"]:
        raise BuildError(f"Неподдерживаемая архитектура {machine}")
    version = windows_product_version(executable)
    if version != compatibility["appVersion"]:
        raise BuildError(f"Неподдерживаемая версия Antigravity {version}")
    manifest = read_json(inside(app, "package.json").read_bytes(), "package.json IDE")
    if manifest.get("version") != compatibility["engineVersion"]:
        raise BuildError("Версия внутреннего пакета IDE отличается от проверенной")

    product = read_json(inside(app, "product.json").read_bytes(), "product.json IDE")
    name = compatibility["integrityFile"]
    expected = compatibility["sha256Base64"]
    if product.get("checksums", {}).get(name) != expected:
        raise BuildError("Манифест целостности IDE отличается от проверенной сборки")
    digest = hashlib.sha256(inside(app, f"out/{name}").read_bytes()).digest()
    if base64.b64encode(digest).decode("ascii").rstrip("=") != expected:
        raise BuildError("SHA-256 файла окна агента не совпадает с манифестом")

    keys = inside(app, "out/nls.keys.json").read_bytes()
    messages = inside(app, "out/nls.messages.json").read_bytes()
    info = {
        "appVersion": version,
        "machine": machine,
        "engineVersion": manifest["version"],
        "ideSha256": {
            f"out/{name}": digest.hex(),
            "out/nls.keys.json": sha256(keys),
            "out/nls.messages.json": sha256(messages),
        },
    }
    return read_json(keys, "nls.keys.json"), read_json(messages, "nls.messages.json"), info


def resolve_entries(keys, messages, dictionary):
    if not isinstance(keys, list) or not isinstance(messages, list):
        raise BuildError("Неизвестный формат каталога NLS")
    indexed = []
    for group in keys:
        if (not isinstance(group, list) or len(group) != 2 or
                not isinstance(group[0], str) or not isinstance(group[1], list) or
                not all(isinstance(item, str) for item in group[1])):
            raise BuildError("Неизвестный формат ключей NLS")
        indexed.extend((group[0], key) for key in group[1])
    if len(indexed) != len(messages):
        raise BuildError("Число ключей NLS отличается от числа сообщений")
    if not isinstance(dictionary, list) or not dictionary:
        raise BuildError("Словарь должен содержать хотя бы одну запись")

    counts = Counter(indexed)
    selected = set()
    for entry in dictionary:
        if not isinstance(entry, dict):
            raise BuildError("Каждая запись словаря должна быть объектом JSON")
        index = entry.get("index")
        if type(index) is not int or not 0 <= index < len(indexed):
            raise BuildError("Индекс словаря отсутствует в NLS")
        module, key = indexed[index]
        source = entry.get("source")
        translation = entry.get("translation")
        if (key != entry.get("key") or not isinstance(source, str) or
                messages[index] != source or counts[module, key] != 1):
            raise BuildError(f"Ключ или исходный текст NLS изменился у индекса {index}")
        if ((module, key) in selected or not isinstance(translation, str) or
                not translation.strip()):
            raise BuildError(f"Перевод пуст или повторяется ({key})")
        if Counter(PLACEHOLDER.findall(source)) != Counter(PLACEHOLDER.findall(translation)):
            raise BuildError(f"В переводе изменились подстановки ({key})")
        selected.add((module, key))
        yield module, key, source, translation


@contextmanager
def base_files(path):
    if path.is_dir():
        names = {item.name.casefold(): item.name for item in path.iterdir() if item.is_file()}

        def read(name):
            return inside(path, name).read_bytes()

        yield read, names
    else:
        with zipfile.ZipFile(path) as archive:
            members = [item.filename for item in archive.infolist() if not item.is_dir()]
            if len(members) != len(set(members)):
                raise BuildError("В исходном VSIX повторяются имена файлов")
            names = {
                name[len("extension/"):].casefold(): name[len("extension/"):]
                for name in members
                if name.startswith("extension/") and name.count("/") == 1
            }

            def read(name):
                return archive.read("extension/" + relative_name(name))

            yield read, names


def compose_catalogues(base, entries):
    with base_files(base) as (read, names):
        manifest = read_json(read("package.json"), "package.json языкового пакета")
        if (str(manifest.get("publisher", "")).casefold() != "ms-ceintl" or
                manifest.get("name") != "vscode-language-pack-ru"):
            raise BuildError("Нужен локальный русский пакет Microsoft VS Code")
        languages = manifest.get("contributes", {}).get("localizations", [])
        russian = [item for item in languages if item.get("languageId") == "ru"]
        if len(russian) != 1 or not russian[0].get("translations"):
            raise BuildError("Каталог ru отсутствует или объявлен неоднозначно")

        files = {}
        translations = []
        targets = set()
        source_digests = {}
        for item in russian[0]["translations"]:
            target = item["id"]
            if not isinstance(target, str) or not target or target.casefold() in targets:
                raise BuildError("В пакете повторяется назначение каталога")
            targets.add(target.casefold())
            source = relative_name(item["path"])
            original = read(source)
            source_digests[source] = sha256(original)
            destination = f"translations/{len(translations)}.i18n.json"
            if target == "vscode":
                catalog = read_json(original, source)
                contents = catalog.get("contents")
                if not isinstance(contents, dict):
                    raise BuildError("Каталог Workbench не содержит таблицы contents")
                for module, key, english, translated in entries:
                    section = contents.setdefault(module, {})
                    if not isinstance(section, dict):
                        raise BuildError(f"Некорректный раздел каталога ({module})")
                    if section.get(key) not in (None, english, translated):
                        raise BuildError(f"Базовый перевод конфликтует с дополнением ({key})")
                    section[key] = translated
                original = json_bytes(catalog)
            translations.append({"id": target, "path": f"./{destination}"})
            files[destination] = original

        if not any(item["id"] == "vscode" for item in translations):
            raise BuildError("В русском пакете отсутствует каталог Workbench")
        for lower, name in sorted(names.items()):
            if lower.startswith(("license", "licence", "thirdparty", "third-party", "notice", "readme", "copying")):
                files[f"base-notices/{relative_name(name)}"] = read(name)
        if not any(PurePosixPath(name).name.casefold().startswith(("license", "licence", "copying"))
                   for name in files):
            raise BuildError("В базовом пакете отсутствует файл лицензии")

    base_info = {
        "id": "MS-CEINTL.vscode-language-pack-ru",
        "version": manifest.get("version"),
        "catalogueSha256": source_digests,
    }
    return files, translations, base_info


def vsix_xml(engine):
    namespace = "http://schemas.microsoft.com/developer/vsx-schema/2011"
    package = ET.Element("PackageManifest", {"Version": "2.0.0", "xmlns": namespace})
    metadata = ET.SubElement(package, "Metadata")
    ET.SubElement(metadata, "Identity", Id=EXTENSION, Publisher=PUBLISHER,
                  Version=VERSION, Language="ru-RU")
    ET.SubElement(metadata, "DisplayName").text = DISPLAY_NAME
    ET.SubElement(metadata, "Description").text = "Локальный русский каталог Antigravity"
    ET.SubElement(metadata, "Categories").text = "Language Packs"
    properties = ET.SubElement(metadata, "Properties")
    ET.SubElement(properties, "Property", Id="Microsoft.VisualStudio.Code.Engine", Value=engine)
    installation = ET.SubElement(package, "Installation")
    ET.SubElement(installation, "InstallationTarget", Id="Microsoft.VisualStudio.Code")
    ET.SubElement(package, "Dependencies")
    assets = ET.SubElement(package, "Assets")
    ET.SubElement(assets, "Asset", Type="Microsoft.VisualStudio.Code.Manifest",
                  Path="extension/package.json", Addressable="true")
    return ET.tostring(package, encoding="utf-8", xml_declaration=True)


def make_vsix(files, translations, info):
    files = dict(files)
    engine = info["engineVersion"]
    files["package.json"] = json_bytes({
        "name": EXTENSION,
        "publisher": PUBLISHER,
        "version": VERSION,
        "displayName": DISPLAY_NAME,
        "description": "Локальное дополнение русского перевода Google Antigravity",
        "engines": {"vscode": engine},
        "categories": ["Language Packs"],
        "contributes": {"localizations": [{
            "languageId": LOCALE,
            "languageName": "Russian (Antigravity)",
            "localizedLanguageName": DISPLAY_NAME,
            "translations": translations,
        }]},
    })
    files["build-info.json"] = json_bytes(info)
    files["LICENSE"] = (ROOT / "LICENSE").read_bytes()
    files["README.md"] = (
        "# Русский — Antigravity\n\n"
        "Локальный пакет. Сведения о сборке находятся в build-info.json.\n"
        "Условия Microsoft для базовых каталогов находятся в base-notices.\n"
    ).encode("utf-8")

    types = ET.Element("Types", xmlns="http://schemas.openxmlformats.org/package/2006/content-types")
    ET.SubElement(types, "Default", Extension="vsixmanifest", ContentType="text/xml")
    for name in sorted(files):
        content = "application/json" if name.endswith(".json") else "application/octet-stream"
        ET.SubElement(types, "Override", PartName=f"/extension/{name}", ContentType=content)
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr(zipfile.ZipInfo("[Content_Types].xml"),
                         ET.tostring(types, encoding="utf-8", xml_declaration=True))
        archive.writestr(zipfile.ZipInfo("extension.vsixmanifest"), vsix_xml(engine))
        for name, data in sorted(files.items()):
            archive.writestr(zipfile.ZipInfo(f"extension/{name}"), data)
    return output.getvalue()


def write_new_file(path, data):
    if not path.parent.is_dir():
        raise BuildError("Папка для выходного VSIX должна уже существовать")
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        temporary = Path(temp.name)
        try:
            temp.write(data)
            temp.flush()
            os.fsync(temp.fileno())
            temp.close()
            os.link(temporary, path)
        finally:
            temp.close()
            temporary.unlink(missing_ok=True)


def run(args):
    ide = local_path(args.ide)
    if ide.is_dir():
        candidates = [ide / name for name in ("Antigravity.exe", "Antigravity IDE.exe")]
        found = [candidate for candidate in candidates if candidate.is_file()]
        if len(found) != 1:
            raise BuildError("Укажите непосредственно путь к исполняемому файлу IDE")
        executable = local_path(found[0])
        if executable.parent != ide:
            raise BuildError("Исполняемый файл находится за пределами выбранной папки")
    else:
        executable = ide
    if executable.suffix.casefold() != ".exe" or not executable.is_file():
        raise BuildError("Укажите папку установки или исполняемый файл Antigravity")

    base = local_path(args.base)
    output = local_path(args.output)
    dictionary = local_path(args.dictionary)
    if output.suffix.casefold() != ".vsix":
        raise BuildError("Выходной файл должен иметь расширение .vsix")
    if output in (base, dictionary) or output.is_relative_to(executable.parent) or (
        base.is_dir() and output.is_relative_to(base)
    ):
        raise BuildError("Укажите выходной путь вне папок IDE и исходного пакета")
    if args.action == "build" and output.exists():
        raise BuildError("Выходной файл уже существует. Выберите новое имя")

    compatibility = read_json((ROOT / "compatibility.json").read_bytes(), "compatibility.json")
    keys, messages, info = inspect_ide(executable, compatibility)
    raw_dictionary = dictionary.read_bytes()
    entries = list(resolve_entries(keys, messages, read_json(raw_dictionary, "словарь")))
    files, translations, base_info = compose_catalogues(base, entries)
    info["base"] = base_info
    info["dictionarySha256"] = sha256(raw_dictionary)
    info["translatedKeys"] = [{"module": module, "key": key} for module, key, _, _ in entries]
    info["locale"] = LOCALE
    data = make_vsix(files, translations, info)
    digest = sha256(data)

    if args.action == "verify":
        if sha256(output.read_bytes()) != digest:
            raise BuildError("SHA-256 VSIX отличается от SHA-256 ожидаемой сборки")
    if args.action == "build":
        write_new_file(output, data)
    report = {
        "status": {"plan": "предварительная проверка", "build": "собран",
                   "verify": "SHA-256 совпал"}[args.action],
        "file": output.name,
        "sha256": digest,
        **info,
    }
    print(json_bytes(report).decode("utf-8"), end="")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("plan", "build", "verify"),
                        help="предпросмотр, запись VSIX или сверка SHA-256")
    parser.add_argument("--ide", type=Path, required=True, help="папка установки или файл IDE .exe")
    parser.add_argument("--base", type=Path, required=True, help="папка расширения Microsoft или VSIX")
    parser.add_argument("--output", type=Path, required=True, help="имя локального VSIX")
    parser.add_argument("--dictionary", type=Path, default=ROOT / "dictionary.ru.json",
                        help="редактируемый словарь JSON")
    args = parser.parse_args(argv)
    try:
        run(args)
    except (BuildError, OSError, TypeError, ValueError, KeyError, AttributeError,
            zipfile.BadZipFile, NotImplementedError) as error:
        # Системное сообщение о файле может содержать имя пользователя в пути.
        if isinstance(error, OSError):
            message = error.strerror or "ошибка доступа к локальному файлу"
        elif isinstance(error, (BuildError, zipfile.BadZipFile)):
            message = str(error)
        else:
            message = "Неизвестный формат локального пакета или каталога IDE"
        print(f"Остановлено. {message}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
