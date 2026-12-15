"""Загрузчик коробки «Цех-эксперт» — открытый код, лежит в публичном репозитории-шаблоне.

Что делает:
1. Пока коробка не активирована — отвечает в боте покупателя: «пришлите код активации».
2. Код → «Касса» → подписанная лицензия, ключ коробки и ключ расшифровки движка.
3. Скачивает пакет движка, сверяет его отпечаток с подписанной лицензией, расшифровывает
   в память контейнера (/dev/shm, не на диск /data) и запускает движок.
4. Раз в сутки продлевает лицензию; новую версию ставит ночью в 04:00, при сбое — откат.
5. Нет оплаты — останавливает движок, бот отвечает, как продлить.

Данные покупателя (бриф, посты, заявки, ключи) — только в /data; обновления их не трогают.
Ключ расшифровки на диск не пишется: без оплаченной лицензии движок не запустить.
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import requests

log = logging.getLogger("tsekh-loader")
LOADER_VERSION = "1.1.3"
# Открытый ключ подписи лицензий Максима (закрытый — только в «Кассе»)
PUBLIC_KEY = "JGsl4hSOr6NPN40jvCcMfAvDP1X6RRf0mvf6gSYt9iU="
# Адрес «Кассы» (лицевая часть на Amvera): покупателю ничего вписывать не нужно, переменная — только для замены
DEFAULT_KASSA_URL = "https://tsekh-front-slyness.msk1.amvera.tech"
NO_RELEASE_RETRY = 10 * 60      # нет выпуска для канала коробки — спросить «Кассу» снова через 10 минут
MAGIC = b"TSEKH1"
CODE_RE = re.compile(r"TSEKH[-\s]?[A-Z0-9]{4}[-\s]?[A-Z0-9]{4}[-\s]?[A-Z0-9]{4}", re.I)
LOADER_RE = re.compile(r'^LOADER_VERSION = "(\d+)\.(\d+)\.(\d+)"', re.M)


def loader_version(text: str) -> tuple:
    """Номер версии загрузчика из текста файла; (0, 0, 0) — не загрузчик."""
    m = LOADER_RE.search(text or "")
    return tuple(int(x) for x in m.groups()) if m else (0, 0, 0)


THIS_VERSION = loader_version(f'LOADER_VERSION = "{LOADER_VERSION}"')
# кнопки «сторожа» (движок не запущен): то же, что команды /license и /doctor
WATCH_KB = {"inline_keyboard": [[{"text": "📄 Состояние лицензии", "callback_data": "lic"}],
                                [{"text": "🔄 Проверить снова", "callback_data": "retry"}]]}
UPDATE_HOUR = 4
CRASH_WINDOW = 120
RESTART_CODE = 75           # движок упал быстрее — новая версия считается неудачной


class LoaderError(Exception):
    pass


# ------------------------------------------------------------------ проверка подписи и расшифровка
def verify(public_b64: str, signed: dict) -> dict | None:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(public_b64)).verify(
            base64.b64decode(signed["sig"]), signed["license"].encode())
        return json.loads(signed["license"])
    except (InvalidSignature, KeyError, ValueError, TypeError):
        return None


def decrypt(pkg: bytes, key_b64: str) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if not pkg.startswith(MAGIC):
        raise LoaderError("пакет повреждён")
    nonce, body = pkg[len(MAGIC):len(MAGIC) + 12], pkg[len(MAGIC) + 12:]
    try:
        return AESGCM(base64.b64decode(key_b64)).decrypt(nonce, body, MAGIC)
    except Exception as e:  # noqa: BLE001 — неверный ключ или подмена пакета
        raise LoaderError(f"пакет не расшифровался: {type(e).__name__}") from None


def run_root() -> Path:
    """Куда раскладывать движок: память контейнера, если есть, иначе временная папка контейнера."""
    shm = Path("/dev/shm")
    return (shm if shm.is_dir() and os.access(shm, os.W_OK) else Path("/tmp")) / "tsekh"


# ------------------------------------------------------------------ загрузчик
class Loader:
    def __init__(self, env: dict | None = None, post=None, tg=None, now=None, spawn=None):
        env = dict(os.environ if env is None else env)
        self.env = env
        self.bot_token = env.get("BOT_TOKEN", "").strip()
        if ":" not in self.bot_token:
            raise LoaderError("BOT_TOKEN не задан — вставьте токен бота в Railway → Variables")
        self.kassa = (env.get("TSEKH_KASSA_URL", "").strip() or DEFAULT_KASSA_URL).rstrip("/")
        self.data = Path(env.get("DATA_DIR", "/data"))
        self.data.mkdir(parents=True, exist_ok=True)
        self.root = Path(env.get("TSEKH_RUN_DIR") or run_root())
        self.public_key = env.get("TSEKH_PUBLIC_KEY", PUBLIC_KEY)
        self.box_id = "bot" + self.bot_token.split(":", 1)[0]
        self._post = post or self._http_post
        self._exec = lambda: os.execv(sys.executable, [sys.executable, str(self.data / "loader" / "tsekh_loader.py")])
        self.tg = tg or Telegram(self.bot_token)
        self._now = now or (lambda: datetime.now(timezone.utc))
        self._spawn = spawn or self._popen
        self.key: str | None = None          # ключ расшифровки — только в памяти
        self.license: dict | None = None
        self.child = None
        self.child_started = 0.0
        self.version: str | None = None
        self.pending: str | None = None      # подготовленная новая версия
        self.previous: str | None = None
        self.last_refresh = 0.0
        self.offset = None
        self.notice = ""

    # ------------------------------------------------------------ состояние
    @property
    def state_file(self) -> Path:
        return self.data / "box.json"

    def state(self) -> dict:
        try:
            return json.loads(self.state_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def save_state(self, **kw) -> None:
        st = {**self.state(), **kw}
        tmp = self.state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(st), encoding="utf-8")
        os.chmod(tmp, 0o600)
        tmp.replace(self.state_file)

    @property
    def activated(self) -> bool:
        return bool(self.state().get("token"))

    # ------------------------------------------------------------ «Касса»
    def _http_post(self, path: str, data: dict, raw: bool = False):
        if not self.kassa:
            raise LoaderError("TSEKH_KASSA_URL не задан в шаблоне")
        try:
            r = requests.post(self.kassa + path, json=data, timeout=120)
        except requests.RequestException as e:
            raise LoaderError(f"сервер лицензий недоступен ({type(e).__name__})") from None
        if r.status_code != 200:
            try:
                msg = r.json().get("error", r.status_code)
            except ValueError:
                msg = r.status_code
            raise LoaderError(str(msg))
        return r.content if raw else r.json()

    def _accept(self, res: dict) -> dict:
        lic = verify(self.public_key, res)
        if not lic or lic.get("box_id") != self.box_id:
            raise LoaderError("лицензия не прошла проверку подписи")
        self.license = lic
        self.key = res.get("key")
        lic_file = self.root / "license.json"         # для /doctor движка; без ключа расшифровки
        lic_file.parent.mkdir(parents=True, exist_ok=True)
        lic_file.write_text(json.dumps(lic), encoding="utf-8")
        (self.data / "license.signed.json").write_text(
            json.dumps({k: res[k] for k in ("license", "sig")}), encoding="utf-8")
        return lic

    def activate(self, code: str, owner: int) -> dict:
        res = self._post("/api/license/activate", {"code": code, "box_id": self.box_id, "version": LOADER_VERSION,
                                                   "owner": owner})
        lic = self._accept(res)
        self.last_refresh = time.monotonic()
        self.save_state(token=res["token"], owner=owner or res.get("owner"), activated_at=self._now().isoformat())
        if res.get("profile"):
            (self.data / "import_profile.json").write_text(json.dumps(res["profile"], ensure_ascii=False),
                                                         encoding="utf-8")
        return lic

    def refresh(self) -> dict:
        doctor = ""
        try:
            doctor = (self.data / "doctor.txt").read_text(encoding="utf-8")[:1500]
        except OSError:
            pass
        res = self._post("/api/license/refresh", {"token": self.state().get("token", ""), "box_id": self.box_id,
                                                   "version": self.version or "", "doctor": doctor})
        self.last_refresh = time.monotonic()
        return self._accept(res)

    def license_ok(self) -> bool:
        if not self.license:
            # «Касса» недоступна при старте: смотрим последнюю подписанную лицензию на диске
            try:
                self.license = verify(self.public_key, json.loads((self.data / "license.signed.json").read_text()))
            except (OSError, ValueError):
                return False
        lic = self.license or {}
        return lic.get("status") == "active" and datetime.fromisoformat(lic["valid_to"]) > self._now()

    # ------------------------------------------------------------ пакет движка
    def prepare(self, version: str, sha: str) -> Path:
        """Скачать, проверить, расшифровать и разложить версию. Возвращает папку версии."""
        target = self.root / version
        if (target / "engine").is_dir():
            return target
        if not self.key:
            raise LoaderError("нет ключа расшифровки — лицензия не активна")
        pkg = self._post("/api/package", {"token": self.state().get("token", ""), "box_id": self.box_id,
                                          "version": version}, raw=True)
        if hashlib.sha256(pkg).hexdigest() != sha:
            raise LoaderError("пакет не совпадает с лицензией — скачивание отменено")
        data = decrypt(pkg, self.key)
        tmp = self.root / f".{version}.tmp"
        shutil.rmtree(tmp, ignore_errors=True)
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for name in z.namelist():
                if name.startswith("/") or ".." in Path(name).parts:
                    raise LoaderError("в пакете недопустимый путь")
            z.extractall(tmp)
        manifest = json.loads((tmp / "manifest.json").read_text())
        need = manifest.get("python", "")
        have = f"{sys.version_info.major}.{sys.version_info.minor}"
        if need and need != have:
            shutil.rmtree(tmp, ignore_errors=True)
            raise LoaderError(f"пакет для Python {need}, а в коробке {have} — нужно обновить шаблон")
        self.install_requirements(tmp, manifest.get("requirements_sha", ""))
        tmp.replace(target)
        return target

    def install_requirements(self, folder: Path, req_sha: str) -> None:
        marker = self.data / ".requirements.sha"
        if not req_sha or (marker.is_file() and marker.read_text().strip() == req_sha):
            return
        if self.env.get("TSEKH_SKIP_PIP") == "1":
            return
        r = subprocess.run([sys.executable, "-m", "pip", "install", "--no-cache-dir", "-q", "-r",
                            str(folder / "requirements.txt")], capture_output=True, text=True, timeout=900)
        if r.returncode != 0:
            raise LoaderError("не установились библиотеки движка: " + (r.stderr or "")[-300:])
        marker.write_text(req_sha)

    # ------------------------------------------------------------ самообновление загрузчика
    def adopt_loader(self, folder: Path) -> bool:
        """Новый загрузчик едет внутри пакета движка (loader/tsekh_loader.py): пакет уже проверен
        по отпечатку из подписанной лицензии, так что ему можно доверять. Кладём его на диск /data —
        при следующем запуске main() перейдёт на него. Railway и шаблон пересобирать не нужно."""
        src = folder / "loader" / "tsekh_loader.py"
        try:
            text = src.read_text(encoding="utf-8")
        except OSError:
            return False
        if loader_version(text) <= THIS_VERSION:
            return False
        dst = self.data / "loader" / "tsekh_loader.py"
        dst.parent.mkdir(parents=True, exist_ok=True)
        tmp = dst.with_suffix(".new")
        tmp.write_text(text, encoding="utf-8")
        tmp.replace(dst)
        log.info("загрузчик обновлён до %s — перезапускаюсь", ".".join(map(str, loader_version(text))))
        return True

    def reexec(self) -> None:
        """Перезапустить себя уже новым загрузчиком (движок к этому моменту остановлен).
        Метка .try — как в boot_newer: если новый загрузчик упадёт до первого рабочего шага,
        после перезапуска контейнера коробка вернётся на загрузчик из образа, а не уйдёт в круг падений."""
        (self.data / "loader" / "tsekh_loader.try").write_text(LOADER_VERSION)
        self._exec()

    # ------------------------------------------------------------ движок
    def _popen(self, folder: Path, env: dict):
        return subprocess.Popen([sys.executable, "-m", "engine.app"], cwd=str(folder), env=env)

    def ai_env(self) -> dict:
        """Нейросети входят в абонентку: движок ходит к ним через шлюз «Кассы» с ключом коробки.
        Свой ключ покупателя (переменная OPENAI_API_KEY в Railway или «Ключ ИИ» в боте) важнее шлюза."""
        ai = (self.license or {}).get("ai") or {}
        token = self.state().get("token")
        if not ai.get("gateway") or not token or self.env.get("OPENAI_API_KEY"):
            return {}
        base = f"{self.kassa}/ai"
        env = {"TSEKH_AI": "gateway", "OPENAI_BASE_URL": f"{base}/v1", "OPENAI_API_KEY": token,
               "IMAGE_API_BASE_URL": base, "IMAGE_API_KEY": token,
               "SEARCH_PROVIDER": "perplexity", "SEARCH_BASE_URL": f"{base}/v1", "SEARCH_API_KEY": token}
        for key, name in (("OPENAI_TEXT_MODEL", "text_model"), ("COPY_MODEL", "copy_model"),
                          ("IMAGE_MODEL", "image_model"), ("SEARCH_MODEL", "search_model")):
            if ai.get(name):
                env[key] = str(ai[name])
        return env

    def start_engine(self, version: str) -> None:
        folder = self.root / version
        st = self.state()
        domain = self.env.get("RAILWAY_PUBLIC_DOMAIN", "")
        env = {**self.env, "MODE": "box", "DATA_DIR": str(self.data), "ADMIN_BOT_TOKEN": self.bot_token,
               "ADMIN_CHAT_ID": str(st.get("owner") or ""), "TSEKH_VERSION": version,
               "TSEKH_LICENSE_FILE": str(self.root / "license.json"), "PYTHONDONTWRITEBYTECODE": "1",
               "PUBLIC_BASE_URL": self.env.get("PUBLIC_BASE_URL") or (f"https://{domain}" if domain else "")}
        env.pop("TSEKH_RUN_DIR", None)
        env.update(self.ai_env())
        self.child = self._spawn(folder, env)
        self.child_started = time.monotonic()
        if self.version and self.version != version:
            self.previous = self.version
        self.version = version
        self.save_state(version=version)
        log.info("движок %s запущен", version)

    def stop_engine(self) -> None:
        if self.child and self.child.poll() is None:
            self.child.terminate()
            try:
                self.child.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.child.kill()
        self.child = None

    def running(self) -> bool:
        return bool(self.child and self.child.poll() is None)

    # ------------------------------------------------------------ один шаг главного цикла
    def step(self) -> None:
        """Вызывается раз в 10–30 секунд: лицензия, обновления, присмотр за движком, бот-«сторож»."""
        if not self.activated:
            self.watch()
            return
        if self.license is None or time.monotonic() - self.last_refresh > 24 * 3600:
            try:
                self.refresh()
                self.notice = ""
            except LoaderError as e:
                self.notice = str(e)
                self.last_refresh = time.monotonic() - 23 * 3600     # повтор через час
                log.warning("лицензия: %s", e)
        if self.license_ok() and not ((self.license or {}).get("package") or {}).get("version"):
            # выпуска для канала коробки пока нет: не ждём сутки до следующей проверки лицензии
            self.notice = "для вашей коробки ещё нет выпуска движка"
            self.last_refresh = min(self.last_refresh, time.monotonic() - 24 * 3600 + NO_RELEASE_RETRY)
            self.watch()
            return
        if not self.license_ok() or not self.key:
            if self.running():
                self.stop_engine()
                self.tell_owner("⛔ Лицензия не активна — «Цех-эксперт» остановлен. Всё настроенное сохранено. "
                                "Продлить — в боте, где вы покупали.")
            self.watch()
            return
        pkg = (self.license or {}).get("package") or {}
        want = pkg.get("version")
        if not self.version or not (self.root / self.version / "engine").is_dir():
            try:
                folder = self.prepare(want, pkg["sha256"])
                if self.adopt_loader(folder):
                    self.reexec()
                    return
                self.start_engine(want)
            except LoaderError as e:
                self.notice = str(e)
                log.warning("подготовка %s: %s", want, e)
                self.watch()
            return
        if want != self.version and self.pending != want:
            try:
                self.prepare(want, pkg["sha256"])
                self.pending = want
            except LoaderError as e:
                log.warning("обновление %s: %s", want, e)
        local = self._now().astimezone(ZoneInfo(self.env.get("TZ_NAME", "Europe/Moscow")))
        if self.pending and local.hour == UPDATE_HOUR:
            self.stop_engine()
            if self.adopt_loader(self.root / self.pending):
                self.reexec()
                return
            self.start_engine(self.pending)
            self.pending = None
            # сообщить «Кассе» новую версию через 10 минут, а не через сутки: по этому сообщению
            # выпуск уходит из beta в stable (тестовая коробка подтверждает, что версия работает)
            self.last_refresh = min(self.last_refresh, time.monotonic() - 24 * 3600 + 10 * 60)
            return
        if not self.running():
            code = self.child.poll() if self.child else None
            if code == RESTART_CODE:                     # движок сам попросил перезапуск (/setup)
                self.start_engine(self.version)
                return
            quick = time.monotonic() - self.child_started < CRASH_WINDOW
            if quick and self.previous and (self.root / self.previous / "engine").is_dir():
                bad = self.version
                log.warning("версия %s не стартовала — откат на %s", bad, self.previous)
                self.start_engine(self.previous)
                self.tell_owner(f"⚠️ Обновление {bad} не запустилось — вернул предыдущую версию.")
            else:
                self.start_engine(self.version)

    # ------------------------------------------------------------ бот-«сторож» (пока движок не работает)
    def tell_owner(self, text: str) -> None:
        owner = self.state().get("owner")
        if owner:
            try:
                self.tg.send(owner, text, WATCH_KB)
            except LoaderError as e:
                log.warning("telegram: %s", e)

    def watch(self, timeout: int = 0) -> None:
        if self.running():
            return
        try:
            updates = self.tg.updates(self.offset, timeout)
        except LoaderError as e:
            log.warning("telegram: %s", e)
            return
        for u in updates:
            self.offset = u["update_id"] + 1
            if cq := u.get("callback_query"):
                self.on_button(cq)
                continue
            msg = u.get("message") or {}
            chat = (msg.get("chat") or {}).get("id")
            if not chat or (msg.get("chat") or {}).get("type") != "private":
                continue
            self.on_message(chat, (msg.get("text") or "").strip())

    def on_button(self, cq: dict) -> None:
        """Кнопки «сторожа»: lic — состояние, retry — сразу спросить «Кассу» ещё раз."""
        try:
            self.tg.answer(cq.get("id"))
        except LoaderError:
            pass
        chat = ((cq.get("message") or {}).get("chat") or {}).get("id") or (cq.get("from") or {}).get("id")
        if not chat:
            return
        st = self.state()
        if st.get("owner") and chat != st.get("owner"):
            return
        if cq.get("data") == "retry" and st.get("token"):
            self.last_refresh = time.monotonic() - 25 * 3600     # следующий шаг сразу спросит «Кассу»
            self.tg.send(chat, "Проверяю лицензию и выпуск — до минуты.", WATCH_KB)
            return
        self.on_message(chat, "/license")

    def on_message(self, chat: int, text: str) -> None:
        st = self.state()
        if st.get("token") and st.get("owner") and chat != st.get("owner"):
            return
        if not st.get("token"):
            m = CODE_RE.search(text.upper())
            if not m:
                self.tg.send(chat, "Здравствуйте! Это ваш «Цех-эксперт». Пришлите код активации из письма "
                                   "после оплаты — вида TSEKH-XXXX-XXXX-XXXX.")
                return
            try:
                self.activate(m.group(0), chat)
            except LoaderError as e:
                self.tg.send(chat, f"Код не подошёл: {e}")
                return
            self.tg.send(chat, "✅ Код принят. Скачиваю и запускаю движок — это 1–3 минуты. "
                               "Потом я сам напишу и проведу по настройке.")
            self.step()
            return
        if text.startswith("/doctor") or text.startswith("/license"):
            lic = self.license or {}
            self.tg.send(chat, f"Лицензия: {lic.get('status', 'нет данных')}, оплачено до "
                               f"{(lic.get('paid_until') or '—')[:10]}. Версия: {self.version or '—'}. "
                               f"{('Проблема: ' + self.notice) if self.notice else ''}", WATCH_KB)
        elif self.notice:
            self.tg.send(chat, f"«Цех-эксперт» сейчас не запущен: {self.notice}. Пробую снова каждую минуту.",
                         WATCH_KB)
        else:
            self.tg.send(chat, "«Цех-эксперт» не запущен: лицензия не активна. Продлить — в боте, где вы покупали.",
                         WATCH_KB)


class Telegram:
    def __init__(self, token: str):
        self.base = f"https://api.telegram.org/bot{token}"

    def _call(self, method: str, http_timeout: int = 30, **params):
        try:
            r = requests.post(f"{self.base}/{method}", data={k: v for k, v in params.items() if v is not None},
                              timeout=http_timeout + 10)
            data = r.json()
        except (requests.RequestException, ValueError) as e:
            raise LoaderError(f"{method}: {type(e).__name__}") from None
        if not data.get("ok"):
            raise LoaderError(f"{method}: {data.get('description')}")
        return data["result"]

    def updates(self, offset, timeout: int = 25) -> list:
        return self._call("getUpdates", http_timeout=timeout, offset=offset, timeout=timeout)

    def send(self, chat: int, text: str, markup: dict | None = None) -> None:
        self._call("sendMessage", chat_id=chat, text=text[:4000],
                   reply_markup=json.dumps(markup, ensure_ascii=False) if markup else None)

    def answer(self, callback_id) -> None:
        if callback_id:
            self._call("answerCallbackQuery", callback_query_id=callback_id)


def boot_newer(data_dir: Path, me: Path, execv=os.execv) -> None:
    """При старте перейти на более новый загрузчик с диска /data, если он там есть.
    Защита от поломки: метка .try ставится перед переходом и снимается новым загрузчиком
    после первого рабочего шага. Метка осталась — прошлый переход упал: откатываемся на загрузчик из образа."""
    dst = data_dir / "loader" / "tsekh_loader.py"
    marker = dst.with_suffix(".try")
    if not dst.is_file() or dst.resolve() == me.resolve():
        return
    if marker.exists():
        log.warning("новый загрузчик с диска не запустился — остаюсь на загрузчике из образа")
        marker.unlink(missing_ok=True)
        dst.replace(dst.with_suffix(".bad"))
        return
    try:
        text = dst.read_text(encoding="utf-8")
    except OSError:
        return
    if loader_version(text) <= THIS_VERSION:
        return
    marker.write_text(LOADER_VERSION)
    execv(sys.executable, [sys.executable, str(dst)])


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    data_dir = Path(os.environ.get("DATA_DIR", "/data"))
    boot_newer(data_dir, Path(__file__))
    try:
        loader = Loader()
    except LoaderError as e:
        log.error("%s", e)
        while True:              # не перезапускаемся бесконечно: ждём, пока покупатель впишет токен
            time.sleep(3600)
    stop = threading.Event()
    marker = data_dir / "loader" / "tsekh_loader.try"
    while not stop.is_set():
        try:
            loader.step()
            marker.unlink(missing_ok=True)       # этот загрузчик работает — переход удался
            if not loader.running():
                loader.watch(timeout=20)
        except Exception:  # noqa: BLE001 — загрузчик не должен падать
            log.exception("шаг загрузчика")
        time.sleep(5 if not loader.running() else 30)


if __name__ == "__main__":
    main()
