#!/usr/bin/env python3
"""
STRM media health checker with a local Web UI.

Run this file and open the printed local address in a browser. The app uses only
Python's standard library so it can be copied to an Emby server without installing
extra packages.
"""

from __future__ import annotations

import concurrent.futures
import contextlib
import argparse
import hashlib
import json
import mimetypes
import os
import queue
import re
import secrets
import shutil
import sqlite3
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import uuid
import webbrowser
from collections import deque
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable


APP_NAME = "STRM 媒体健康检查"
APP_DIR = Path(__file__).resolve().parent / ".strm_health"
JOBS_DIR = APP_DIR / "jobs"
BACKUPS_DIR = APP_DIR / "backups"

NORMAL_STATUSES = {200, 206, 301, 302, 304, 403}
HARMONIZED_STATUSES = {404, 410}
RETRYABLE_STATUSES = {408, 425, 429, 500, 502, 503, 504}
HEAD_FALLBACK_STATUSES = {405, 501}

DEFAULT_CONCURRENCY = 96
DEFAULT_TIMEOUT = 15
DEFAULT_RETRIES = 3
DB_BATCH_SIZE = 300

RUNNING_STATUSES = {"queued", "running"}
TASKS: dict[str, "TaskState"] = {}
TASKS_LOCK = threading.RLock()
ACCESS_TOKEN = ""
JOB_ID_RE = re.compile(r"^job_[0-9]{8}_[0-9]{6}_[a-f0-9]{6}$")


def now_iso() -> str:
    return datetime.now().isoformat(timespec="seconds")


def now_stamp() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def ensure_dirs() -> None:
    JOBS_DIR.mkdir(parents=True, exist_ok=True)
    BACKUPS_DIR.mkdir(parents=True, exist_ok=True)


def json_dumps(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2)


def atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json_dumps(data), encoding="utf-8")
    os.replace(tmp, path)


def load_json(path: Path, default: dict[str, Any] | None = None) -> dict[str, Any]:
    if not path.exists():
        return default or {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default or {}


def job_dir(job_id: str) -> Path:
    validate_job_id(job_id)
    return JOBS_DIR / job_id


def manifest_path(job_id: str) -> Path:
    return job_dir(job_id) / "manifest.json"


def db_path(job_id: str) -> Path:
    return job_dir(job_id) / "results.sqlite3"


def validate_job_id(job_id: str) -> None:
    if not JOB_ID_RE.match(job_id or ""):
        raise ValueError("任务 ID 不合法")


def connect_db(job_id: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path(job_id), timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA temp_store=MEMORY")
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS items (
            path TEXT PRIMARY KEY,
            url TEXT NOT NULL DEFAULT '',
            source TEXT NOT NULL DEFAULT 'filesystem',
            added_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS results (
            path TEXT PRIMARY KEY,
            url TEXT NOT NULL DEFAULT '',
            category TEXT NOT NULL,
            status_code INTEGER,
            status_text TEXT NOT NULL,
            reason TEXT NOT NULL,
            attempts INTEGER NOT NULL,
            checked_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_results_category ON results(category);
        CREATE INDEX IF NOT EXISTS idx_results_checked_at ON results(checked_at);
        """
    )
    conn.commit()


def normalize_root(path: str) -> str:
    return str(Path(path).expanduser())


def int_setting(value: Any, default: int, minimum: int, maximum: int) -> int:
    if value is None or value == "":
        value = default
    return max(minimum, min(int(value), maximum))


def float_setting(value: Any, default: float, minimum: float, maximum: float) -> float:
    if value is None or value == "":
        value = default
    return max(minimum, min(float(value), maximum))


def bool_setting(value: Any, default: bool = False) -> bool:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    return str(value).strip().lower() in {"1", "true", "yes", "y", "on"}


def read_strm_url(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8-sig", errors="ignore") as f:
            return f.readline().strip()
    except Exception:
        return ""


def row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {key: row[key] for key in row.keys()}


def category_label(category: str) -> str:
    return {
        "normal": "正常",
        "harmonized": "和谐",
        "suspicious": "可疑",
    }.get(category, category)


def categorize_status(code: int | None, error: str | None, attempts: int) -> tuple[str, str, str]:
    if code in NORMAL_STATUSES:
        return "normal", str(code), f"HTTP {code}"
    if code in HARMONIZED_STATUSES:
        return "harmonized", str(code), f"HTTP {code}"
    if code is not None:
        return "suspicious", str(code), f"HTTP {code}，已尝试 {attempts} 次"
    message = error or "请求失败"
    return "suspicious", "ERROR", f"{message}，已尝试 {attempts} 次"


def encode_url_for_request(url: str) -> str:
    """Percent-encode non-ASCII chars in path/query so urllib can send the URL.
    Existing %XX escapes are preserved. Host with IDN is encoded via punycode."""
    parsed = urllib.parse.urlsplit(url)
    netloc = parsed.netloc
    if parsed.hostname and not parsed.hostname.isascii():
        try:
            host_idna = parsed.hostname.encode("idna").decode("ascii")
            userinfo = ""
            if parsed.username is not None:
                userinfo = parsed.username
                if parsed.password is not None:
                    userinfo += f":{parsed.password}"
                userinfo += "@"
            port = f":{parsed.port}" if parsed.port else ""
            netloc = f"{userinfo}{host_idna}{port}"
        except Exception:
            pass
    safe_path = "/%:@!$&'()*+,;=~-._"
    safe_query = "=&%:@!$'()*+,;~-._/?"
    safe_frag = "%:@!$&'()*+,;=~-._/?"
    path = urllib.parse.quote(parsed.path, safe=safe_path)
    query = urllib.parse.quote(parsed.query, safe=safe_query)
    fragment = urllib.parse.quote(parsed.fragment, safe=safe_frag)
    return urllib.parse.urlunsplit((parsed.scheme, netloc, path, query, fragment))


NOT_FOUND_BODY_PATTERNS = (
    # Chinese — every pattern explicitly refers to the file/resource/share itself.
    "文件不存在",
    "文件已删除",
    "文件已被删除",
    "文件已失效",
    "文件已过期",
    "文件不见了",
    "该文件不存在",
    "资源不存在",
    "资源已删除",
    "资源已被删除",
    "资源已失效",
    "该资源不存在",
    "找不到文件",
    "找不到该文件",
    "找不到资源",
    "无此文件",
    "已和谐",
    # Cloud-drive share-link expiry / cancellation. These are very specific
    # to file-share scenarios (cloud189 / aliyundrive / 115 / quark / baidu pan
    # all use similar wording) and never appear in auth/session/db errors.
    "分享已取消",
    "分享已删除",
    "分享已失效",
    "分享已过期",
    "分享不存在",
    "分享已被取消",
    "分享已被删除",
    "该分享已取消",
    "该分享已失效",
    "该分享已过期",
    "该分享不存在",
    "分享链接已取消",
    "分享链接已失效",
    "分享链接已过期",
    "分享链接不存在",
    "链接已失效",
    "链接已过期",
    "链接已取消",
    "秒传链接不存在",
    "提取码错误或分享已失效",
    # English — only file/object/resource-specific phrases. Generic "does not
    # exist" / "has been removed" / "has been deleted" are intentionally NOT
    # included to avoid false positives from auth/session/account errors.
    "file not found",
    "file does not exist",
    "file has been deleted",
    "file no longer exists",
    "no such file",
    "no such file or directory",
    "object not found",
    "object does not exist",
    "resource not found",
    "resource does not exist",
    "404 not found",
    "404: not found",
    "key does not exist",
    "nosuchkey",
    "share has expired",
    "share has been canceled",
    "share has been cancelled",
    "share link expired",
    "share not found",
    "share does not exist",
)
# Only inspect the body if it is small (typical not-found pages are tiny);
# long HTML/JSON might mention these phrases incidentally.
NOT_FOUND_MAX_BODY_BYTES = 32_768


def is_not_found_body(body: str) -> bool:
    return matched_not_found_pattern(body) is not None


def matched_not_found_pattern(body: str) -> str | None:
    """Return the first not-found pattern found in body, or None.
    Only short bodies are inspected — long pages may contain these phrases
    incidentally and harmonizing on that risks false positives."""
    if not body:
        return None
    if len(body.encode("utf-8", errors="ignore")) > NOT_FOUND_MAX_BODY_BYTES:
        return None
    snippet_lower = body[:4096].lower()
    for pattern in NOT_FOUND_BODY_PATTERNS:
        if pattern in snippet_lower:
            return pattern
    return None


def make_request(url: str, method: str, timeout: float) -> tuple[int | None, str | None, str]:
    headers = {
        "User-Agent": "STRM-Health-Checker/1.0",
        "Accept": "*/*",
    }
    if method == "GET":
        headers["Range"] = "bytes=0-0"
    try:
        url = encode_url_for_request(url)
    except Exception as exc:
        return None, f"URL_ENCODE_ERROR: {type(exc).__name__}: {str(exc)[:120]}", ""
    request = urllib.request.Request(url, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.getcode(), None, ""
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read(2048).decode("utf-8", errors="ignore")
        except Exception:
            pass
        return exc.code, f"HTTP {exc.code}", body
    except TimeoutError as exc:
        return None, f"TIMEOUT: {exc}", ""
    except urllib.error.URLError as exc:
        return None, f"URLERROR: {exc.reason}", ""
    except Exception as exc:
        return None, f"{type(exc).__name__}: {str(exc)[:160]}", ""


def check_one_url(
    url: str,
    timeout: float,
    retries: int,
    get_fallback: bool = True,
    cancel_event: threading.Event | None = None,
) -> dict[str, Any]:
    if not url:
        return {
            "category": "suspicious",
            "status_code": None,
            "status_text": "NO_URL",
            "reason": "未读取到 URL",
            "attempts": 0,
        }

    last_code: int | None = None
    last_error: str | None = None
    last_body: str = ""
    attempts = 0

    def harmonized_by_body(code: int | None, body: str, attempts_so_far: int) -> dict[str, Any]:
        pattern = matched_not_found_pattern(body) or ""
        return {
            "category": "harmonized",
            "status_code": code,
            "status_text": str(code) if code is not None else "BODY",
            "reason": (f"HTTP {code}，正文匹配 \"{pattern}\"" if code else f"正文匹配 \"{pattern}\""),
            "attempts": attempts_so_far,
        }

    for attempt in range(retries + 1):
        if cancel_event and cancel_event.is_set():
            break
        attempts = attempt + 1
        code, error, body = make_request(url, "HEAD", timeout)

        if code in HEAD_FALLBACK_STATUSES and get_fallback:
            code, error, body = make_request(url, "GET", timeout)

        last_code, last_error, last_body = code, error, body
        if is_not_found_body(body):
            return harmonized_by_body(code, body, attempts)
        if code in NORMAL_STATUSES or code in HARMONIZED_STATUSES:
            break
        if code is not None and code not in RETRYABLE_STATUSES:
            break
        if attempt < retries:
            time.sleep(min(2.0 * (attempt + 1), 8.0))

    # After retries exhausted: if we still look "suspicious" and HEAD didn't return a body,
    # do one GET to read the response body — many proxies wrap "file gone" as 5xx + body.
    if (
        get_fallback
        and not last_body
        and last_code is not None
        and last_code not in NORMAL_STATUSES
        and last_code not in HARMONIZED_STATUSES
    ):
        code2, error2, body2 = make_request(url, "GET", timeout)
        if is_not_found_body(body2):
            return harmonized_by_body(code2 if code2 is not None else last_code, body2, attempts + 1)
        if code2 in NORMAL_STATUSES:
            last_code, last_error = code2, error2
        elif code2 in HARMONIZED_STATUSES:
            last_code, last_error = code2, error2

    category, status_text, reason = categorize_status(last_code, last_error, attempts)
    return {
        "category": category,
        "status_code": last_code,
        "status_text": status_text,
        "reason": reason,
        "attempts": attempts,
    }


class TaskState:
    def __init__(self, kind: str, title: str, job_id: str | None = None, task_id: str | None = None):
        self.id = task_id or f"task_{now_stamp()}_{uuid.uuid4().hex[:6]}"
        self.kind = kind
        self.title = title
        self.job_id = job_id
        self.status = "queued"
        self.stage = "等待中"
        self.message = ""
        self.created_at = now_iso()
        self.started_at: str | None = None
        self.finished_at: str | None = None
        self.total = 0
        self.done = 0
        self.normal = 0
        self.harmonized = 0
        self.suspicious = 0
        self.errors = 0
        self.extra: dict[str, Any] = {}
        self.logs: deque[str] = deque(maxlen=160)
        self.cancel_event = threading.Event()
        self.lock = threading.RLock()

    def log(self, message: str) -> None:
        line = f"[{datetime.now().strftime('%H:%M:%S')}] {message}"
        with self.lock:
            self.logs.append(line)
            self.message = message

    def set_counts_from_summary(self, summary: dict[str, int]) -> None:
        with self.lock:
            self.total = summary.get("total", self.total)
            self.done = summary.get("checked", self.done)
            self.normal = summary.get("normal", 0)
            self.harmonized = summary.get("harmonized", 0)
            self.suspicious = summary.get("suspicious", 0)

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            started = datetime.fromisoformat(self.started_at).timestamp() if self.started_at else None
            elapsed = max(time.time() - started, 0.001) if started else 0
            rate = self.done / elapsed if self.done and elapsed else 0
            remaining = max(self.total - self.done, 0)
            eta = int(remaining / rate) if rate else None
            return {
                "id": self.id,
                "kind": self.kind,
                "title": self.title,
                "job_id": self.job_id,
                "status": self.status,
                "stage": self.stage,
                "message": self.message,
                "created_at": self.created_at,
                "started_at": self.started_at,
                "finished_at": self.finished_at,
                "total": self.total,
                "done": self.done,
                "normal": self.normal,
                "harmonized": self.harmonized,
                "suspicious": self.suspicious,
                "errors": self.errors,
                "progress": round((self.done / self.total) * 100, 2) if self.total else 0,
                "rate": round(rate, 2),
                "eta_seconds": eta,
                "extra": self.extra,
                "logs": list(self.logs),
            }


def start_task(task: TaskState, func: Callable[..., None], *args: Any) -> TaskState:
    with TASKS_LOCK:
        TASKS[task.id] = task

    def runner() -> None:
        task.status = "running"
        task.started_at = now_iso()
        try:
            func(task, *args)
            if task.cancel_event.is_set():
                task.status = "canceled"
                task.stage = "已取消"
                task.log("任务已取消")
            elif task.status in RUNNING_STATUSES:
                task.status = "completed"
                task.stage = "完成"
                task.log("任务完成")
        except Exception as exc:
            task.status = "failed"
            task.stage = "失败"
            task.errors += 1
            task.message = str(exc)
            task.log(f"失败: {exc}")
            task.extra["traceback"] = traceback.format_exc()
        finally:
            task.finished_at = now_iso()
            if task.job_id:
                with contextlib.suppress(Exception):
                    conn = connect_db(task.job_id)
                    try:
                        init_db(conn)
                        summary = get_summary(conn)
                    finally:
                        conn.close()
                    update_manifest(task.job_id, {"status": task.status, "summary": summary, "finished_at": task.finished_at})

    thread = threading.Thread(target=runner, name=f"strm-{task.id}", daemon=True)
    thread.start()
    return task


def get_task(task_id: str) -> TaskState | None:
    with TASKS_LOCK:
        return TASKS.get(task_id)


def is_job_busy(job_id: str) -> bool:
    with TASKS_LOCK:
        return any(task.job_id == job_id and task.status in RUNNING_STATUSES for task in TASKS.values())


def get_summary(conn: sqlite3.Connection) -> dict[str, int]:
    total = conn.execute("SELECT COUNT(*) FROM items").fetchone()[0]
    checked = conn.execute("SELECT COUNT(*) FROM results").fetchone()[0]
    summary = {
        "total": int(total),
        "checked": int(checked),
        "normal": 0,
        "harmonized": 0,
        "suspicious": 0,
    }
    for row in conn.execute("SELECT category, COUNT(*) AS count FROM results GROUP BY category"):
        summary[row["category"]] = int(row["count"])
    return summary


def update_manifest(job_id: str, updates: dict[str, Any]) -> dict[str, Any]:
    manifest = load_json(manifest_path(job_id), {})
    manifest.update(updates)
    manifest["updated_at"] = now_iso()
    atomic_write_json(manifest_path(job_id), manifest)
    return manifest


def create_job_manifest(params: dict[str, Any]) -> str:
    ensure_dirs()
    job_id = f"job_{now_stamp()}_{uuid.uuid4().hex[:6]}"
    jdir = job_dir(job_id)
    jdir.mkdir(parents=True, exist_ok=True)
    manifest = {
        "id": job_id,
        "name": params.get("name") or f"STRM 检测 {now_stamp()}",
        "mode": params.get("mode", "filesystem"),
        "status": "running",
        "created_at": now_iso(),
        "updated_at": now_iso(),
        "settings": params,
        "summary": {"total": 0, "checked": 0, "normal": 0, "harmonized": 0, "suspicious": 0},
    }
    atomic_write_json(manifest_path(job_id), manifest)
    return job_id


def insert_items(conn: sqlite3.Connection, rows: list[tuple[str, str, str, str]]) -> None:
    if not rows:
        return
    conn.executemany(
        "INSERT OR REPLACE INTO items(path, url, source, added_at) VALUES (?, ?, ?, ?)",
        rows,
    )
    conn.commit()


def insert_results(conn: sqlite3.Connection, rows: list[tuple[Any, ...]]) -> None:
    if not rows:
        return
    conn.executemany(
        """
        INSERT OR REPLACE INTO results
        (path, url, category, status_code, status_text, reason, attempts, checked_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        rows,
    )
    conn.commit()


def scan_filesystem(task: TaskState, conn: sqlite3.Connection, root: str) -> None:
    task.stage = "扫描 STRM"
    task.log(f"扫描目录: {root}")
    batch: list[tuple[str, str, str, str]] = []
    result_batch: list[tuple[Any, ...]] = []
    found = 0
    root_path = Path(root)
    if not root_path.exists():
        raise FileNotFoundError(f"目录不存在: {root}")
    if not root_path.is_dir():
        raise NotADirectoryError(f"不是目录: {root}")

    for dirpath, _, filenames in os.walk(root):
        if task.cancel_event.is_set():
            return
        for name in filenames:
            if not name.lower().endswith(".strm"):
                continue
            path = os.path.join(dirpath, name)
            url = read_strm_url(path)
            if not url:
                batch.append((path, "", "filesystem", now_iso()))
                result_batch.append(
                    (
                        path,
                        "",
                        "suspicious",
                        None,
                        "NO_URL",
                        "文件为空或无法读取第一行 URL",
                        0,
                        now_iso(),
                    )
                )
            else:
                batch.append((path, url, "filesystem", now_iso()))
            found += 1
            if len(batch) >= 1000:
                insert_items(conn, batch)
                batch.clear()
            if len(result_batch) >= 1000:
                insert_results(conn, result_batch)
                result_batch.clear()
            if found % 5000 == 0:
                with task.lock:
                    task.total = found
                task.log(f"已发现 {found} 个 STRM 文件")
    insert_items(conn, batch)
    insert_results(conn, result_batch)
    summary = get_summary(conn)
    task.set_counts_from_summary(summary)
    task.log(f"扫描完成，共 {summary['total']} 个 STRM 文件")


def fetch_emby_items(server_url: str, api_key: str, parent_id: str = "") -> list[dict[str, Any]]:
    base = server_url.rstrip("/")
    all_items: list[dict[str, Any]] = []
    start = 0
    limit = 1000
    fields = "Path,MediaSources"

    while True:
        params = {
            "Recursive": "true",
            "Fields": fields,
            "Limit": str(limit),
            "StartIndex": str(start),
        }
        if parent_id:
            params["ParentId"] = parent_id
        query = urllib.parse.urlencode(params)
        urls = [f"{base}/emby/Items?{query}", f"{base}/Items?{query}"]
        last_error: Exception | None = None
        payload = None
        for url in urls:
            request = urllib.request.Request(url, headers={"X-Emby-Token": api_key})
            try:
                with urllib.request.urlopen(request, timeout=30) as response:
                    payload = json.loads(response.read().decode("utf-8"))
                break
            except Exception as exc:
                last_error = exc
        if payload is None:
            raise RuntimeError(f"Emby API 请求失败: {last_error}")
        items = payload.get("Items", [])
        all_items.extend(items)
        total = int(payload.get("TotalRecordCount") or len(all_items))
        if len(all_items) >= total or not items:
            break
        start += len(items)
    return all_items


def item_path_from_emby(item: dict[str, Any]) -> str:
    path = item.get("Path") or ""
    if path:
        return path
    sources = item.get("MediaSources") or []
    for source in sources:
        path = source.get("Path") or ""
        if path:
            return path
    return ""


def scan_emby(task: TaskState, conn: sqlite3.Connection, params: dict[str, Any]) -> None:
    task.stage = "读取 Emby"
    server_url = params.get("server_url", "").strip()
    api_key = params.get("api_key", "").strip()
    parent_id = params.get("parent_id", "").strip()
    if not server_url or not api_key:
        raise ValueError("Emby 地址和 API Key 不能为空")

    task.log("正在从 Emby API 读取媒体路径")
    items = fetch_emby_items(server_url, api_key, parent_id)
    task.log(f"Emby 返回 {len(items)} 个媒体条目")

    inserted: list[tuple[str, str, str, str]] = []
    direct_results: list[tuple[Any, ...]] = []
    seen = 0
    for item in items:
        if task.cancel_event.is_set():
            return
        path = item_path_from_emby(item)
        if not path or not path.lower().endswith(".strm"):
            continue
        seen += 1
        url = read_strm_url(path)
        if url:
            inserted.append((path, url, "emby", now_iso()))
        else:
            inserted.append((path, "", "emby", now_iso()))
            direct_results.append(
                (
                    path,
                    "",
                    "suspicious",
                    None,
                    "NO_URL",
                    "Emby API 只返回路径，本机无法读取 STRM 内容",
                    0,
                    now_iso(),
                )
            )
        if len(inserted) >= 1000:
            insert_items(conn, inserted)
            inserted.clear()
        if len(direct_results) >= 1000:
            insert_results(conn, direct_results)
            direct_results.clear()
    insert_items(conn, inserted)
    insert_results(conn, direct_results)
    summary = get_summary(conn)
    task.set_counts_from_summary(summary)
    task.log(f"Emby STRM 路径扫描完成，共 {seen} 个")


def pending_rows(conn: sqlite3.Connection) -> list[tuple[str, str]]:
    return [
        (row["path"], row["url"])
        for row in conn.execute(
            """
            SELECT items.path, items.url
            FROM items
            LEFT JOIN results ON items.path = results.path
            WHERE results.path IS NULL AND items.url <> ''
            ORDER BY items.path
            """
        )
    ]


def rows_for_recheck(conn: sqlite3.Connection, categories: list[str]) -> list[tuple[str, str]]:
    if not categories:
        return []
    placeholders = ",".join("?" for _ in categories)
    sql = f"""
        SELECT path, url
        FROM results
        WHERE category IN ({placeholders}) AND url <> ''
        ORDER BY checked_at ASC
    """
    return [(row["path"], row["url"]) for row in conn.execute(sql, categories)]


def check_rows(
    task: TaskState,
    conn: sqlite3.Connection,
    rows: list[tuple[str, str]],
    settings: dict[str, Any],
    replace_existing: bool = True,
) -> None:
    concurrency = int_setting(settings.get("concurrency"), DEFAULT_CONCURRENCY, 1, 512)
    timeout = float_setting(settings.get("timeout"), DEFAULT_TIMEOUT, 2, 120)
    retries = int_setting(settings.get("retries"), DEFAULT_RETRIES, 0, 10)
    get_fallback = bool_setting(settings.get("get_fallback"), True)

    with task.lock:
        task.total = len(rows) if task.kind == "recheck" else max(task.total, len(rows) + task.done)
    task.stage = "检测链接"
    task.log(f"开始检测 {len(rows)} 条链接，并发 {concurrency}，重试 {retries} 次")

    if not rows:
        task.log("没有待检测链接")
        return

    batch: list[tuple[Any, ...]] = []
    done_in_action = 0

    def submit(pool: concurrent.futures.ThreadPoolExecutor, iterator: Any, futures: dict[Any, tuple[str, str]]) -> None:
        while len(futures) < concurrency * 4:
            try:
                path, url = next(iterator)
            except StopIteration:
                break
            future = pool.submit(check_one_url, url, timeout, retries, get_fallback, task.cancel_event)
            futures[future] = (path, url)

    iterator = iter(rows)
    futures: dict[concurrent.futures.Future[dict[str, Any]], tuple[str, str]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
        submit(pool, iterator, futures)
        while futures:
            if task.cancel_event.is_set():
                for future in futures:
                    future.cancel()
                break
            done, _ = concurrent.futures.wait(
                futures,
                timeout=0.5,
                return_when=concurrent.futures.FIRST_COMPLETED,
            )
            if not done:
                continue
            for future in done:
                path, url = futures.pop(future)
                try:
                    result = future.result()
                except Exception as exc:
                    result = {
                        "category": "suspicious",
                        "status_code": None,
                        "status_text": "ERROR",
                        "reason": f"{type(exc).__name__}: {str(exc)[:160]}",
                        "attempts": 0,
                    }
                batch.append(
                    (
                        path,
                        url,
                        result["category"],
                        result["status_code"],
                        result["status_text"],
                        result["reason"],
                        result["attempts"],
                        now_iso(),
                    )
                )
                done_in_action += 1
                with task.lock:
                    task.done += 1
                    if result["category"] == "normal":
                        task.normal += 1
                    elif result["category"] == "harmonized":
                        task.harmonized += 1
                    else:
                        task.suspicious += 1
                if len(batch) >= DB_BATCH_SIZE:
                    insert_results(conn, batch)
                    batch.clear()
                    if done_in_action % 1000 == 0:
                        task.log(f"已检测 {done_in_action}/{len(rows)}")
                submit(pool, iterator, futures)
    insert_results(conn, batch)
    summary = get_summary(conn)
    task.set_counts_from_summary(summary)
    task.log(f"检测完成: 正常 {summary['normal']}，和谐 {summary['harmonized']}，可疑 {summary['suspicious']}")


def run_check_job(task: TaskState, job_id: str, params: dict[str, Any], resume: bool = False) -> None:
    conn = connect_db(job_id)
    try:
        init_db(conn)
        if not resume:
            mode = params.get("mode", "filesystem")
            if mode == "emby":
                scan_emby(task, conn, params)
            else:
                raw_root = str(params.get("root") or "").strip()
                if not raw_root:
                    raise ValueError("目录路径不能为空")
                root = normalize_root(raw_root)
                scan_filesystem(task, conn, root)
        summary = get_summary(conn)
        task.set_counts_from_summary(summary)
        rows = pending_rows(conn)
        if rows:
            check_rows(task, conn, rows, params, replace_existing=False)
        summary = get_summary(conn)
        update_manifest(
            job_id,
            {
                "status": "completed" if not task.cancel_event.is_set() else "canceled",
                "finished_at": now_iso(),
                "summary": summary,
            },
        )
    finally:
        conn.close()


def run_recheck(task: TaskState, job_id: str, categories: list[str], settings: dict[str, Any]) -> None:
    conn = connect_db(job_id)
    try:
        init_db(conn)
        categories = normalize_categories(categories)
        rows = rows_for_recheck(conn, categories)
        with task.lock:
            task.total = len(rows)
            task.done = 0
            task.normal = 0
            task.harmonized = 0
            task.suspicious = 0
        task.stage = "复核"
        task.log(f"复核 {', '.join(category_label(c) for c in categories)}，共 {len(rows)} 条")
        check_rows(task, conn, rows, settings)
        summary = get_summary(conn)
        update_manifest(job_id, {"summary": summary, "status": "completed"})
    finally:
        conn.close()


def normalize_categories(categories: list[str] | None) -> list[str]:
    allowed = {"normal", "harmonized", "suspicious"}
    if not categories:
        return []
    if "all" in categories:
        return ["normal", "harmonized", "suspicious"]
    selected = [category for category in categories if category in allowed]
    return selected


def selected_categories(body: dict[str, Any], *, require: bool = True) -> list[str]:
    raw = body.get("categories")
    if raw is None:
        raw = []
    if not isinstance(raw, list):
        raise ValueError("分类参数不正确")
    categories = normalize_categories([str(item) for item in raw])
    if require and not categories:
        raise ValueError("请至少选择一个分类")
    return categories


INVALID_PATH_CHARS = '<>:"|?*'


def safe_part(part: str) -> str:
    cleaned = "".join("_" if ch in INVALID_PATH_CHARS or ord(ch) < 32 else ch for ch in part)
    cleaned = cleaned.strip().rstrip(".")
    return cleaned or "_"


def backup_relative_path(original: str) -> Path:
    path = Path(original)
    parts: list[str] = []
    if path.drive:
        parts.append(safe_part(path.drive.replace(":", "_drive")))
    for part in path.parts:
        if part in (path.anchor, path.drive, os.sep, "\\", "/"):
            continue
        parts.append(safe_part(part))
    if not parts:
        parts = [uuid.uuid4().hex + ".strm"]
    digest = hashlib.sha1(original.encode("utf-8", errors="surrogatepass")).hexdigest()[:12]
    stem = safe_part(Path(parts[-1]).stem)
    suffix = Path(parts[-1]).suffix or ".strm"
    parts[-1] = f"{stem}.{digest}{suffix}"
    return Path(*parts)


def backup_relative_folder_path(original: str) -> Path:
    path = Path(original)
    parts: list[str] = []
    if path.drive:
        parts.append(safe_part(path.drive.replace(":", "_drive")))
    for part in path.parts:
        if part in (path.anchor, path.drive, os.sep, "\\", "/"):
            continue
        parts.append(safe_part(part))
    if not parts:
        parts = [uuid.uuid4().hex]
    digest = hashlib.sha1(original.encode("utf-8", errors="surrogatepass")).hexdigest()[:12]
    parts[-1] = f"{safe_part(parts[-1])}.{digest}"
    return Path(*parts)


def path_within(child: str, parent: str) -> bool:
    try:
        child_abs = os.path.abspath(child)
        parent_abs = os.path.abspath(parent)
        return os.path.commonpath([child_abs, parent_abs]) == parent_abs
    except (OSError, ValueError):
        return False


def job_delete_roots(manifest: dict[str, Any]) -> list[str]:
    settings = manifest.get("settings", {})
    roots: list[str] = []
    for key in ("root", "local_root"):
        value = str(settings.get(key) or "").strip()
        if value:
            roots.append(os.path.abspath(value))
    unique: list[str] = []
    for root in roots:
        if root not in unique:
            unique.append(root)
    return unique


def folder_delete_safety(folder: str, roots: list[str]) -> tuple[bool, str]:
    if not roots:
        return False, "没有明确的本地根目录，不能删除文件夹"
    if not folder:
        return False, "文件夹路径为空"
    if not os.path.isdir(folder):
        return False, "文件夹不存在"
    if os.path.islink(folder):
        return False, "文件夹是符号链接，已拒绝"
    folder_abs = os.path.abspath(folder)
    if os.path.dirname(folder_abs.rstrip("\\/")) == folder_abs.rstrip("\\/"):
        return False, "不能删除磁盘根目录"
    for root in roots:
        root_abs = os.path.abspath(root)
        if folder_abs == root_abs:
            return False, "不能删除扫描根目录"
        if path_within(folder_abs, root_abs):
            return True, ""
    return False, "文件夹不在扫描根目录内部"


def classify_folder(total: int, normal: int, harmonized: int, suspicious: int, unknown: int) -> tuple[str, str]:
    if total <= 0:
        return "empty", "空"
    # Folder still has unchecked items and no confirmed risk yet -> not a risk, just pending
    if unknown > 0 and harmonized == 0 and suspicious == 0:
        return "pending", "待检测"
    if harmonized == total:
        return "all_harmonized", "全部和谐"
    if harmonized > 0:
        return "partial_harmonized", "部分和谐"
    if suspicious > 0 and normal == 0 and unknown == 0:
        return "suspicious_only", "全部可疑"
    if suspicious > 0:
        return "mixed_suspicious", "混合可疑"
    return "normal", "全部正常"


def folder_summaries(
    conn: sqlite3.Connection,
    manifest: dict[str, Any],
    folder_filter: set[str] | None = None,
) -> list[dict[str, Any]]:
    roots = job_delete_roots(manifest)
    groups: dict[str, dict[str, Any]] = {}
    for row in conn.execute(
        """
        SELECT items.path, COALESCE(results.category, 'unknown') AS category
        FROM items
        LEFT JOIN results ON items.path = results.path
        ORDER BY items.path
        """
    ):
        folder = os.path.dirname(row["path"])
        if folder_filter is not None and folder not in folder_filter:
            continue
        group = groups.setdefault(
            folder,
            {
                "folder": folder,
                "total": 0,
                "normal": 0,
                "harmonized": 0,
                "suspicious": 0,
                "unknown": 0,
            },
        )
        category = row["category"]
        group["total"] += 1
        if category in {"normal", "harmonized", "suspicious"}:
            group[category] += 1
        else:
            group["unknown"] += 1

    summaries: list[dict[str, Any]] = []
    for group in groups.values():
        status, label = classify_folder(
            group["total"],
            group["normal"],
            group["harmonized"],
            group["suspicious"],
            group["unknown"],
        )
        safe, reason = folder_delete_safety(group["folder"], roots)
        deletable = status in {"all_harmonized", "partial_harmonized"} and safe
        group.update(
            {
                "status": status,
                "status_label": label,
                "exists": os.path.isdir(group["folder"]),
                "deletable": deletable,
                "safety_reason": "" if deletable else (reason if status in {"all_harmonized", "partial_harmonized"} else "只有全部和谐或部分和谐且无可疑/未检测的文件夹允许整目录删除"),
            }
        )
        summaries.append(group)
    priority = {
        "all_harmonized": 0,
        "partial_harmonized": 1,
        "suspicious_only": 2,
        "mixed_suspicious": 3,
        "normal": 4,
        "pending": 5,
    }
    summaries.sort(key=lambda item: (priority.get(item["status"], 9), -item["harmonized"], item["folder"]))
    return summaries


def rows_for_folders(conn: sqlite3.Connection, folders: set[str]) -> list[tuple[str, str]]:
    if not folders:
        return []
    rows: list[tuple[str, str]] = []
    for row in conn.execute("SELECT path, url FROM items WHERE url <> '' ORDER BY path"):
        if os.path.dirname(row["path"]) in folders:
            rows.append((row["path"], row["url"]))
    return rows


def get_folders(job_id: str, status: str = "all", limit: int = 200, offset: int = 0) -> dict[str, Any]:
    allowed_statuses = {"all", "all_harmonized", "partial_harmonized", "suspicious_only", "mixed_suspicious", "normal", "pending"}
    if status not in allowed_statuses:
        raise ValueError("文件夹状态不正确")
    limit = max(1, min(int(limit), 1000))
    offset = max(0, int(offset))
    manifest = load_json(manifest_path(job_id), {})
    conn = connect_db(job_id)
    try:
        init_db(conn)
        rows = folder_summaries(conn, manifest)
    finally:
        conn.close()
    counts: dict[str, int] = {}
    for row in rows:
        counts[row["status"]] = counts.get(row["status"], 0) + 1
        if row["deletable"]:
            counts["deletable"] = counts.get("deletable", 0) + 1
    filtered = rows if status == "all" else [row for row in rows if row["status"] == status]
    return {"count": len(filtered), "counts": counts, "rows": filtered[offset : offset + limit]}


def copytree_for_backup(src: str, dst: Path) -> None:
    if dst.exists():
        raise FileExistsError(f"备份目标已存在: {dst}")
    shutil.copytree(src, dst, symlinks=True, ignore_dangling_symlinks=True)


def delete_folders(task: TaskState, job_id: str, folders: list[str], backup_base: str | None, settings: dict[str, Any] | None = None) -> None:
    if not folders:
        raise ValueError("请至少选择一个文件夹")
    selected = {os.path.abspath(folder) for folder in folders}
    conn = connect_db(job_id)
    try:
        init_db(conn)
        manifest = load_json(manifest_path(job_id), {})
        db_folders = {os.path.abspath(row["folder"]): row["folder"] for row in folder_summaries(conn, manifest)}
        missing = [folder for folder in selected if folder not in db_folders]
        if missing:
            raise ValueError(f"文件夹不属于当前任务: {missing[0]}")

        real_selected = {db_folders[folder] for folder in selected}
        if bool_setting((settings or {}).get("verify_before_delete"), True):
            verify_rows = rows_for_folders(conn, real_selected)
            if verify_rows:
                with task.lock:
                    task.total = len(verify_rows)
                    task.done = 0
                    task.normal = 0
                    task.harmonized = 0
                    task.suspicious = 0
                task.stage = "删除文件夹前最终复核"
                task.log(f"删除文件夹前最终复核 {len(verify_rows)} 条链接")
                check_rows(task, conn, verify_rows, settings or {})

        summaries = folder_summaries(conn, manifest, real_selected)
        unsafe = [row for row in summaries if not row["deletable"]]
        if unsafe:
            first = unsafe[0]
            raise ValueError(f"文件夹不满足整目录删除条件: {first['folder']} ({first['status_label']}，{first['safety_reason']})")
    finally:
        conn.close()

    backup_dir = create_backup_dir(backup_base, "strm_folder_deleted_backup")
    index_path = backup_dir / "index.jsonl"
    folders_root = backup_dir / "folders"
    folders_root.mkdir(parents=True, exist_ok=True)
    atomic_write_json(
        backup_dir / "manifest.json",
        {
            "type": "folder_delete_backup",
            "source_job_id": job_id,
            "created_at": now_iso(),
            "total": len(summaries),
        },
    )

    with task.lock:
        task.total = len(summaries)
        task.done = 0
        task.extra["backup_dir"] = str(backup_dir)
    task.stage = "备份并删除文件夹"

    backed_up = 0
    deleted = 0
    errors = 0
    deleted_folders: list[str] = []
    with index_path.open("w", encoding="utf-8") as index_file:
        for row in summaries:
            folder = row["folder"]
            rel = backup_relative_folder_path(folder)
            dst = folders_root / rel
            backup_ok = False
            actual_deleted = False
            error = ""
            try:
                safe, reason = folder_delete_safety(folder, job_delete_roots(manifest))
                if not safe:
                    raise ValueError(reason)
                copytree_for_backup(folder, dst)
                backup_ok = True
                backed_up += 1
                shutil.rmtree(folder)
                actual_deleted = True
                deleted += 1
                deleted_folders.append(folder)
            except Exception as exc:
                errors += 1
                error = f"{type(exc).__name__}: {exc}"
                if errors <= 5:
                    task.log(f"文件夹删除失败: {folder} - {exc}")

            record = dict(row)
            record.update(
                {
                    "item_type": "folder",
                    "original_path": folder,
                    "backup_rel": str(Path("folders") / rel).replace("\\", "/"),
                    "backup_ok": backup_ok,
                    "deleted": actual_deleted,
                    "error": error,
                }
            )
            index_file.write(json.dumps(record, ensure_ascii=False) + "\n")
            with task.lock:
                task.done += 1
                task.extra["backed_up"] = backed_up
                task.extra["deleted"] = deleted
                task.errors = errors
    if deleted_folders:
        remove_job_folders(job_id, deleted_folders)
        with task.lock:
            task.extra["results_updated"] = True
    task.log(f"文件夹备份 {backed_up} 个，删除 {deleted} 个，失败 {errors} 个")


def validate_folder_delete_selection(job_id: str, folders: list[str]) -> None:
    if not folders:
        raise ValueError("请至少选择一个文件夹")
    selected = {os.path.abspath(folder) for folder in folders}
    manifest = load_json(manifest_path(job_id), {})
    conn = connect_db(job_id)
    try:
        init_db(conn)
        summaries = folder_summaries(conn, manifest)
    finally:
        conn.close()
    by_abs = {os.path.abspath(row["folder"]): row for row in summaries}
    for folder in selected:
        row = by_abs.get(folder)
        if not row:
            raise ValueError(f"文件夹不属于当前任务: {folder}")
        if not row["deletable"]:
            raise ValueError(f"文件夹不满足整目录删除条件: {row['folder']} ({row['status_label']}，{row['safety_reason']})")


def query_result_rows(conn: sqlite3.Connection, categories: list[str]) -> list[dict[str, Any]]:
    if not categories:
        return []
    placeholders = ",".join("?" for _ in categories)
    sql = f"""
        SELECT path, url, category, status_code, status_text, reason, attempts, checked_at
        FROM results
        WHERE category IN ({placeholders})
        ORDER BY category, path
    """
    return [row_to_dict(row) for row in conn.execute(sql, categories)]


def remove_job_paths(job_id: str, paths: list[str]) -> None:
    if not paths:
        return
    conn = connect_db(job_id)
    try:
        init_db(conn)
        conn.executemany("DELETE FROM results WHERE path = ?", [(path,) for path in paths])
        conn.executemany("DELETE FROM items WHERE path = ?", [(path,) for path in paths])
        conn.commit()
    finally:
        conn.close()


def remove_job_folders(job_id: str, folders: list[str]) -> None:
    if not folders:
        return
    conn = connect_db(job_id)
    try:
        init_db(conn)
        folder_set = {os.path.abspath(folder) for folder in folders}
        paths = [
            row["path"]
            for row in conn.execute("SELECT path FROM items")
            if os.path.abspath(os.path.dirname(row["path"])) in folder_set
        ]
        conn.executemany("DELETE FROM results WHERE path = ?", [(path,) for path in paths])
        conn.executemany("DELETE FROM items WHERE path = ?", [(path,) for path in paths])
        conn.commit()
    finally:
        conn.close()


def create_backup_dir(base_dir: str | None, prefix: str) -> Path:
    root = Path(base_dir).expanduser() if base_dir else BACKUPS_DIR
    backup = root / f"{prefix}_{now_stamp()}"
    backup.mkdir(parents=True, exist_ok=True)
    (backup / "files").mkdir(parents=True, exist_ok=True)
    return backup


def backup_or_delete(
    task: TaskState,
    job_id: str,
    categories: list[str],
    backup_base: str | None,
    delete_after: bool,
    settings: dict[str, Any] | None = None,
) -> None:
    conn = connect_db(job_id)
    try:
        init_db(conn)
        categories = normalize_categories(categories)
        if not categories:
            raise ValueError("请至少选择一个分类")
        if delete_after and "normal" in categories:
            raise ValueError("删除操作不允许选择正常文件；如需整理正常文件，请只使用备份或导出")
        rows = query_result_rows(conn, categories)
        if delete_after and bool_setting((settings or {}).get("verify_before_delete"), True):
            verify_rows = [(row["path"], row["url"]) for row in rows if row.get("url")]
            if verify_rows:
                with task.lock:
                    task.total = len(verify_rows)
                    task.done = 0
                    task.normal = 0
                    task.harmonized = 0
                    task.suspicious = 0
                task.stage = "删除前最终复核"
                task.log(f"删除前最终复核 {len(verify_rows)} 条链接")
                check_rows(task, conn, verify_rows, settings or {})
                rows = query_result_rows(conn, categories)
    finally:
        conn.close()

    prefix = "strm_deleted_backup" if delete_after else "strm_backup"
    backup_dir = create_backup_dir(backup_base, prefix)
    index_path = backup_dir / "index.jsonl"
    manifest = {
        "type": "delete_backup" if delete_after else "backup",
        "source_job_id": job_id,
        "categories": categories,
        "created_at": now_iso(),
        "total": len(rows),
    }
    atomic_write_json(backup_dir / "manifest.json", manifest)

    with task.lock:
        task.total = len(rows)
        task.done = 0
        task.extra["backup_dir"] = str(backup_dir)
    task.stage = "删除前备份" if delete_after else "备份"
    task.log(f"备份目录: {backup_dir}")

    backed_up = 0
    deleted = 0
    errors = 0
    deleted_paths: list[str] = []
    with index_path.open("w", encoding="utf-8") as index_file:
        for row in rows:
            if task.cancel_event.is_set():
                break
            original = row["path"]
            rel = backup_relative_path(original)
            dst = backup_dir / "files" / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            backup_ok = False
            actual_deleted = False
            error = ""
            try:
                if os.path.exists(original) and os.path.isfile(original):
                    shutil.copy2(original, dst)
                    backup_ok = True
                    backed_up += 1
                elif row.get("url"):
                    dst.write_text(row["url"] + "\n", encoding="utf-8")
                    backup_ok = True
                    backed_up += 1
                    error = "原文件不存在，已用记录中的 URL 重建备份"
                else:
                    error = "原文件不存在，且没有 URL 可备份"

                if delete_after and backup_ok and os.path.exists(original):
                    os.remove(original)
                    deleted += 1
                    actual_deleted = True
                    deleted_paths.append(original)
            except Exception as exc:
                errors += 1
                error = f"{type(exc).__name__}: {exc}"

            record = dict(row)
            record.update(
                {
                    "original_path": original,
                    "backup_rel": str(Path("files") / rel).replace("\\", "/"),
                    "backup_ok": backup_ok,
                    "deleted": actual_deleted,
                    "error": error,
                }
            )
            index_file.write(json.dumps(record, ensure_ascii=False) + "\n")
            with task.lock:
                task.done += 1
                task.extra["backed_up"] = backed_up
                task.extra["deleted"] = deleted
                task.errors = errors
            if task.done % 500 == 0:
                task.log(f"已处理 {task.done}/{task.total}")

    if deleted_paths:
        remove_job_paths(job_id, deleted_paths)
        with task.lock:
            task.extra["results_updated"] = True
    task.log(f"备份 {backed_up} 个，删除 {deleted} 个，失败 {errors} 个")


def run_restore(task: TaskState, backup_dir: str, overwrite: bool) -> None:
    backup = Path(backup_dir).expanduser()
    index_path = backup / "index.jsonl"
    if not index_path.exists():
        raise FileNotFoundError(f"找不到备份索引: {index_path}")
    with index_path.open("r", encoding="utf-8") as index_file:
        total = sum(1 for line in index_file if line.strip())
    with task.lock:
        task.total = total
        task.done = 0
        task.extra["backup_dir"] = str(backup)
    task.stage = "恢复"

    restored = 0
    skipped = 0
    errors = 0
    with index_path.open("r", encoding="utf-8") as index_file:
        for line in index_file:
            if task.cancel_event.is_set():
                break
            if not line.strip():
                continue
            row = json.loads(line)
            original = Path(row["original_path"])
            src = backup / row["backup_rel"]
            try:
                item_type = row.get("item_type", "file")
                if original.exists() and not overwrite:
                    skipped += 1
                else:
                    original.parent.mkdir(parents=True, exist_ok=True)
                    if item_type == "folder":
                        if not src.exists() or not src.is_dir():
                            raise FileNotFoundError(f"备份文件夹不存在: {src}")
                        if original.exists():
                            if original.is_dir():
                                shutil.rmtree(original)
                            else:
                                original.unlink()
                        shutil.copytree(src, original, symlinks=True, ignore_dangling_symlinks=True)
                    elif src.exists():
                        shutil.copy2(src, original)
                    elif row.get("url"):
                        original.write_text(row["url"] + "\n", encoding="utf-8")
                    else:
                        raise FileNotFoundError(f"备份文件不存在: {src}")
                    restored += 1
            except Exception as exc:
                errors += 1
                if errors <= 5:
                    task.log(f"恢复失败: {original} - {exc}")
            with task.lock:
                task.done += 1
                task.extra["restored"] = restored
                task.extra["skipped"] = skipped
                task.errors = errors
    task.log(f"恢复 {restored} 个，跳过 {skipped} 个，失败 {errors} 个")


def list_jobs() -> list[dict[str, Any]]:
    ensure_dirs()
    jobs: list[dict[str, Any]] = []
    for path in JOBS_DIR.iterdir():
        if not path.is_dir():
            continue
        manifest = load_json(path / "manifest.json", {})
        if not manifest:
            continue
        if (path / "results.sqlite3").exists():
            try:
                conn = connect_db(manifest["id"])
                manifest["summary"] = get_summary(conn)
                conn.close()
            except Exception:
                pass
        jobs.append(manifest)
    jobs.sort(key=lambda item: item.get("created_at", ""), reverse=True)
    return jobs


def list_backups() -> list[dict[str, Any]]:
    ensure_dirs()
    backups: list[dict[str, Any]] = []
    roots = [BACKUPS_DIR]
    for root in roots:
        if not root.exists():
            continue
        for path in root.iterdir():
            if not path.is_dir():
                continue
            manifest = load_json(path / "manifest.json", {})
            backups.append(
                {
                    "path": str(path),
                    "name": path.name,
                    "created_at": manifest.get("created_at", ""),
                    "total": manifest.get("total", 0),
                    "type": manifest.get("type", ""),
                }
            )
    backups.sort(key=lambda item: item.get("created_at", ""), reverse=True)
    return backups


def delete_backup_dir(backup_path: str) -> None:
    backup = Path(backup_path).expanduser()
    backup_abs = os.path.abspath(str(backup))
    root_abs = os.path.abspath(str(BACKUPS_DIR))
    if backup_abs == root_abs or not path_within(backup_abs, root_abs):
        raise ValueError("只能删除默认备份目录内的备份文件")
    if not backup.is_dir():
        raise FileNotFoundError(f"备份目录不存在: {backup}")
    if not (backup / "manifest.json").exists() or not (backup / "index.jsonl").exists():
        raise ValueError("这不是有效的备份目录，已拒绝删除")
    shutil.rmtree(backup)


def get_results(job_id: str, category: str = "all", limit: int = 200, offset: int = 0) -> dict[str, Any]:
    if category not in {"all", "normal", "harmonized", "suspicious"}:
        raise ValueError("结果分类不正确")
    limit = max(1, min(int(limit), 1000))
    offset = max(0, int(offset))
    conn = connect_db(job_id)
    try:
        init_db(conn)
        summary = get_summary(conn)
        params: list[Any] = []
        where = ""
        if category != "all":
            where = "WHERE category = ?"
            params.append(category)
        count = conn.execute(f"SELECT COUNT(*) FROM results {where}", params).fetchone()[0]
        rows = [
            row_to_dict(row)
            for row in conn.execute(
                f"""
                SELECT path, url, category, status_code, status_text, reason, attempts, checked_at
                FROM results
                {where}
                ORDER BY checked_at DESC
                LIMIT ? OFFSET ?
                """,
                params + [limit, offset],
            )
        ]
        return {"summary": summary, "count": int(count), "rows": rows}
    finally:
        conn.close()


def export_results(job_id: str, category: str = "all") -> str:
    if category not in {"all", "normal", "harmonized", "suspicious"}:
        raise ValueError("结果分类不正确")
    conn = connect_db(job_id)
    try:
        init_db(conn)
        params: list[Any] = []
        where = ""
        if category != "all":
            where = "WHERE category = ?"
            params.append(category)
        def cell(value: Any) -> str:
            return str(value or "").replace("\t", " ").replace("\r", " ").replace("\n", " ")

        lines = ["category\tstatus\tpath\turl\treason\tchecked_at"]
        for row in conn.execute(
            f"""
            SELECT category, status_text, path, url, reason, checked_at
            FROM results
            {where}
            ORDER BY category, path
            """,
            params,
        ):
            lines.append(
                "\t".join(
                    [
                        cell(category_label(row["category"])),
                        cell(row["status_text"]),
                        cell(row["path"]),
                        cell(row["url"]),
                        cell(row["reason"]),
                        cell(row["checked_at"]),
                    ]
                )
            )
        return "\n".join(lines) + "\n"
    finally:
        conn.close()


def parse_json_body(handler: BaseHTTPRequestHandler) -> dict[str, Any]:
    length = int(handler.headers.get("Content-Length") or "0")
    if length <= 0:
        return {}
    raw = handler.rfile.read(length)
    if not raw:
        return {}
    return json.loads(raw.decode("utf-8"))


def request_token(handler: BaseHTTPRequestHandler) -> str:
    parsed = urllib.parse.urlparse(handler.path)
    query_token = urllib.parse.parse_qs(parsed.query).get("token", [""])[0]
    return handler.headers.get("X-STRM-Token", "") or query_token


def is_authorized(handler: BaseHTTPRequestHandler) -> bool:
    return not ACCESS_TOKEN or secrets.compare_digest(request_token(handler), ACCESS_TOKEN)


def send_json(handler: BaseHTTPRequestHandler, data: Any, status: int = 200) -> None:
    payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(payload)))
    handler.end_headers()
    handler.wfile.write(payload)


def send_text(handler: BaseHTTPRequestHandler, text: str, filename: str | None = None) -> None:
    payload = text.encode("utf-8")
    handler.send_response(200)
    handler.send_header("Content-Type", "text/plain; charset=utf-8")
    if filename:
        handler.send_header("Content-Disposition", f'attachment; filename="{filename}"')
    handler.send_header("Content-Length", str(len(payload)))
    handler.end_headers()
    handler.wfile.write(payload)


def error_json(handler: BaseHTTPRequestHandler, message: str, status: int = 400) -> None:
    send_json(handler, {"ok": False, "error": message}, status)


class AppHandler(BaseHTTPRequestHandler):
    server_version = "STRMHealth/1.0"

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)
        try:
            if path.startswith("/api/") and not is_authorized(self):
                error_json(self, "访问令牌不正确或缺失", 401)
                return
            if path == "/":
                self.serve_html()
            elif path == "/api/jobs":
                send_json(self, {"ok": True, "jobs": list_jobs()})
            elif path == "/api/backups":
                send_json(self, {"ok": True, "backups": list_backups(), "default_dir": str(BACKUPS_DIR)})
            elif path == "/api/tasks":
                with TASKS_LOCK:
                    active = [t.snapshot() for t in TASKS.values() if t.status in RUNNING_STATUSES]
                active.sort(key=lambda t: t.get("started_at") or t.get("created_at") or "", reverse=True)
                send_json(self, {"ok": True, "tasks": active})
            elif path.startswith("/api/tasks/"):
                task_id = path.rsplit("/", 1)[-1]
                task = get_task(task_id)
                if not task:
                    error_json(self, "任务不存在", 404)
                else:
                    send_json(self, {"ok": True, "task": task.snapshot()})
            elif path.startswith("/api/jobs/") and path.endswith("/folders"):
                job_id = path.split("/")[3]
                status = query.get("status", ["all"])[0]
                limit = int(query.get("limit", ["200"])[0])
                offset = int(query.get("offset", ["0"])[0])
                send_json(self, {"ok": True, **get_folders(job_id, status, limit, offset)})
            elif path.startswith("/api/jobs/") and path.endswith("/results"):
                job_id = path.split("/")[3]
                category = query.get("category", ["all"])[0]
                limit = int(query.get("limit", ["200"])[0])
                offset = int(query.get("offset", ["0"])[0])
                send_json(self, {"ok": True, **get_results(job_id, category, limit, offset)})
            elif path.startswith("/api/jobs/") and path.endswith("/export"):
                job_id = path.split("/")[3]
                category = query.get("category", ["all"])[0]
                text = export_results(job_id, category)
                send_text(self, text, f"{job_id}_{category}.txt")
            else:
                error_json(self, "接口不存在", 404)
        except ValueError as exc:
            error_json(self, str(exc), 400)
        except Exception as exc:
            error_json(self, str(exc), 500)

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        try:
            if path.startswith("/api/") and not is_authorized(self):
                error_json(self, "访问令牌不正确或缺失", 401)
                return
            body = parse_json_body(self)
            if path == "/api/check":
                params = sanitize_check_params(body)
                job_id = create_job_manifest(params)
                task = TaskState("check", "健康检查", job_id=job_id, task_id=job_id)
                start_task(task, run_check_job, job_id, params, False)
                send_json(self, {"ok": True, "task": task.snapshot(), "job_id": job_id})
            elif path.startswith("/api/jobs/") and path.endswith("/resume"):
                job_id = path.split("/")[3]
                if is_job_busy(job_id):
                    error_json(self, "这个任务正在运行", 409)
                    return
                manifest = load_json(manifest_path(job_id), {})
                if not manifest:
                    error_json(self, "任务不存在", 404)
                    return
                params = manifest.get("settings", {})
                update_manifest(job_id, {"status": "running"})
                task = TaskState("check", "继续检测", job_id=job_id, task_id=f"{job_id}_resume_{uuid.uuid4().hex[:4]}")
                start_task(task, run_check_job, job_id, params, True)
                send_json(self, {"ok": True, "task": task.snapshot(), "job_id": job_id})
            elif path.startswith("/api/jobs/") and path.endswith("/recheck"):
                job_id = path.split("/")[3]
                if is_job_busy(job_id):
                    error_json(self, "这个任务正在运行", 409)
                    return
                manifest = load_json(manifest_path(job_id), {})
                settings = manifest.get("settings", {})
                settings.update({k: v for k, v in body.items() if k in {"concurrency", "timeout", "retries", "get_fallback"}})
                task = TaskState("recheck", "复核链接", job_id=job_id)
                start_task(task, run_recheck, job_id, selected_categories(body), settings)
                send_json(self, {"ok": True, "task": task.snapshot()})
            elif path.startswith("/api/jobs/") and path.endswith("/backup"):
                job_id = path.split("/")[3]
                if is_job_busy(job_id):
                    error_json(self, "这个任务正在运行", 409)
                    return
                task = TaskState("backup", "备份文件", job_id=job_id)
                start_task(task, backup_or_delete, job_id, selected_categories(body), body.get("backup_dir"), False, body)
                send_json(self, {"ok": True, "task": task.snapshot()})
            elif path.startswith("/api/jobs/") and path.endswith("/delete") and not path.endswith("/folders/delete"):
                job_id = path.split("/")[3]
                if is_job_busy(job_id):
                    error_json(self, "这个任务正在运行", 409)
                    return
                categories = selected_categories(body)
                if "normal" in categories:
                    error_json(self, "删除操作不允许选择正常文件；如需整理正常文件，请只使用备份或导出", 400)
                    return
                task = TaskState("delete", "备份并删除", job_id=job_id)
                start_task(task, backup_or_delete, job_id, categories, body.get("backup_dir"), True, body)
                send_json(self, {"ok": True, "task": task.snapshot()})
            elif path.startswith("/api/jobs/") and path.endswith("/folders/delete"):
                job_id = path.split("/")[3]
                if is_job_busy(job_id):
                    error_json(self, "这个任务正在运行", 409)
                    return
                folders = body.get("folders") or []
                if not isinstance(folders, list) or not folders:
                    error_json(self, "请至少选择一个文件夹", 400)
                    return
                folder_list = [str(folder) for folder in folders]
                validate_folder_delete_selection(job_id, folder_list)
                task = TaskState("folder_delete", "备份并删除文件夹", job_id=job_id)
                start_task(task, delete_folders, job_id, folder_list, body.get("backup_dir"), body)
                send_json(self, {"ok": True, "task": task.snapshot()})
            elif path == "/api/backups/delete":
                delete_backup_dir(str(body.get("backup_dir") or ""))
                send_json(self, {"ok": True, "message": "备份文件已删除"})
            elif path == "/api/restore":
                task = TaskState("restore", "恢复文件")
                start_task(task, run_restore, body.get("backup_dir", ""), bool_setting(body.get("overwrite"), False))
                send_json(self, {"ok": True, "task": task.snapshot()})
            elif path.startswith("/api/tasks/") and path.endswith("/cancel"):
                task_id = path.split("/")[3]
                task = get_task(task_id)
                if not task:
                    error_json(self, "任务不存在", 404)
                    return
                task.cancel_event.set()
                task.log("收到取消请求")
                send_json(self, {"ok": True, "task": task.snapshot()})
            else:
                error_json(self, "接口不存在", 404)
        except ValueError as exc:
            error_json(self, str(exc), 400)
        except Exception as exc:
            error_json(self, str(exc), 500)

    def serve_html(self) -> None:
        payload = HTML_PAGE.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def sanitize_check_params(body: dict[str, Any]) -> dict[str, Any]:
    mode = body.get("mode") or "filesystem"
    if mode not in {"filesystem", "emby"}:
        raise ValueError("运行模式不正确")
    root = str(body.get("root") or "").strip()
    if mode == "filesystem" and not root:
        raise ValueError("目录路径不能为空")
    params = {
        "mode": mode,
        "name": body.get("name") or "",
        "root": root,
        "local_root": body.get("local_root") or "",
        "server_url": body.get("server_url") or "",
        "api_key": body.get("api_key") or "",
        "parent_id": body.get("parent_id") or "",
        "concurrency": int_setting(body.get("concurrency"), DEFAULT_CONCURRENCY, 1, 512),
        "timeout": float_setting(body.get("timeout"), DEFAULT_TIMEOUT, 2, 120),
        "retries": int_setting(body.get("retries"), DEFAULT_RETRIES, 0, 10),
        "get_fallback": bool_setting(body.get("get_fallback"), True),
    }
    return params


HTML_PAGE = r"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>STRM 媒体健康检查</title>
  <style>
    :root {
      --bg: #f6f7f9;
      --bg-soft: #fafbfc;
      --panel: #ffffff;
      --ink: #0f172a;
      --ink-2: #334155;
      --muted: #64748b;
      --muted-2: #94a3b8;
      --line: #e6e8ec;
      --line-2: #eef0f4;
      --brand: #0d9488;
      --brand-2: #0f766e;
      --brand-soft: #ecfdf5;
      --accent: #6366f1;
      --red: #dc2626;
      --red-soft: #fef2f2;
      --amber: #d97706;
      --amber-soft: #fffbeb;
      --green: #059669;
      --green-soft: #ecfdf5;
      --blue: #2563eb;
      --blue-soft: #eff6ff;
      --slate-soft: #f1f5f9;
      --shadow-sm: 0 1px 2px rgba(15, 23, 42, .04);
      --shadow: 0 1px 3px rgba(15, 23, 42, .06), 0 1px 2px rgba(15, 23, 42, .04);
      --shadow-lg: 0 4px 16px rgba(15, 23, 42, .07), 0 2px 4px rgba(15, 23, 42, .04);
    }
    * { box-sizing: border-box; }
    *::-webkit-scrollbar { width: 10px; height: 10px; }
    *::-webkit-scrollbar-track { background: transparent; }
    *::-webkit-scrollbar-thumb { background: #d8dee8; border-radius: 999px; border: 2px solid transparent; background-clip: padding-box; }
    *::-webkit-scrollbar-thumb:hover { background: #b8c0cc; background-clip: padding-box; border: 2px solid transparent; }
    html, body { height: 100%; }
    body {
      margin: 0;
      color: var(--ink);
      background: var(--bg);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
      font-size: 14px;
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
      -moz-osx-font-smoothing: grayscale;
      text-rendering: optimizeLegibility;
    }
    header {
      height: 60px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 0 24px;
      border-bottom: 1px solid var(--line);
      background: rgba(255, 255, 255, 0.85);
      backdrop-filter: saturate(180%) blur(14px);
      -webkit-backdrop-filter: saturate(180%) blur(14px);
      position: sticky;
      top: 0;
      z-index: 50;
    }
    .brand-mark {
      display: flex;
      align-items: center;
      gap: 10px;
    }
    .brand-dot {
      width: 28px; height: 28px;
      border-radius: 8px;
      background: linear-gradient(135deg, #0d9488 0%, #0891b2 100%);
      display: inline-flex;
      align-items: center;
      justify-content: center;
      color: #fff;
      font-weight: 800;
      font-size: 13px;
      letter-spacing: -0.5px;
      box-shadow: 0 2px 6px rgba(13, 148, 136, .35);
    }
    h1 {
      margin: 0;
      font-size: 15px;
      font-weight: 600;
      letter-spacing: -0.01em;
      color: var(--ink);
    }
    h1 .sub {
      color: var(--muted);
      font-weight: 400;
      margin-left: 8px;
      font-size: 13px;
    }
    .project-meta {
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
      flex-wrap: wrap;
      color: var(--muted);
      font-size: 12px;
      line-height: 1.4;
    }
    .project-meta span {
      display: inline-flex;
      align-items: center;
      min-height: 24px;
      padding: 2px 8px;
      border: 1px solid var(--line);
      border-radius: 999px;
      background: #fff;
      white-space: nowrap;
    }
    .project-meta .license {
      color: #92400e;
      border-color: #fcd34d;
      background: var(--amber-soft);
      font-weight: 600;
    }
    main {
      display: grid;
      grid-template-columns: 320px minmax(0, 1fr);
      min-height: calc(100vh - 60px);
    }
    aside {
      border-right: 1px solid var(--line);
      background: var(--bg-soft);
      padding: 18px;
      overflow: auto;
    }
    section.workspace {
      padding: 22px 24px;
      overflow: auto;
    }
    .panel {
      background: var(--panel);
      border: 1px solid var(--line);
      border-radius: 12px;
      box-shadow: var(--shadow);
      margin-bottom: 16px;
      transition: box-shadow .2s ease, border-color .2s ease;
    }
    .panel:hover { box-shadow: var(--shadow-lg); }
    .panel > .hd {
      padding: 14px 18px;
      border-bottom: 1px solid var(--line-2);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
    }
    .panel > .bd { padding: 16px 18px; }
    h2 {
      font-size: 14px;
      line-height: 20px;
      margin: 0;
      font-weight: 600;
      color: var(--ink);
      letter-spacing: -0.005em;
    }
    label {
      display: block;
      color: var(--muted);
      font-size: 12px;
      font-weight: 500;
      margin: 12px 0 6px;
      letter-spacing: 0.01em;
    }
    input, select {
      width: 100%;
      height: 36px;
      border: 1px solid var(--line);
      border-radius: 8px;
      padding: 0 12px;
      background: #fff;
      color: var(--ink);
      outline: none;
      font: inherit;
      transition: border-color .15s ease, box-shadow .15s ease;
    }
    input::placeholder { color: var(--muted-2); }
    input:hover, select:hover { border-color: #cdd3dc; }
    input:focus, select:focus {
      border-color: var(--brand);
      box-shadow: 0 0 0 3px rgba(13, 148, 136, .15);
    }
    select {
      appearance: none;
      background-image: url("data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' width='12' height='12' viewBox='0 0 24 24' fill='none' stroke='%2364748b' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'><polyline points='6 9 12 15 18 9'/></svg>");
      background-repeat: no-repeat;
      background-position: right 10px center;
      padding-right: 30px;
    }
    .row {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 10px;
    }
    .actions {
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
      align-items: center;
    }
    button {
      height: 36px;
      border: 1px solid var(--line);
      border-radius: 8px;
      background: #fff;
      color: var(--ink);
      font: inherit;
      font-weight: 500;
      padding: 0 14px;
      cursor: pointer;
      transition: all .15s ease;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      white-space: nowrap;
    }
    button:hover {
      background: var(--bg-soft);
      border-color: #cdd3dc;
    }
    button:active { transform: translateY(1px); }
    button.primary {
      background: linear-gradient(180deg, #14b8a6 0%, #0d9488 100%);
      border-color: #0d9488;
      color: #fff;
      font-weight: 600;
      box-shadow: 0 1px 2px rgba(13, 148, 136, .3), inset 0 1px 0 rgba(255, 255, 255, .15);
    }
    button.primary:hover {
      background: linear-gradient(180deg, #0d9488 0%, #0f766e 100%);
      border-color: #0f766e;
    }
    button.danger {
      color: #fff;
      background: linear-gradient(180deg, #ef4444 0%, #dc2626 100%);
      border-color: #dc2626;
      font-weight: 600;
      box-shadow: 0 1px 2px rgba(220, 38, 38, .3), inset 0 1px 0 rgba(255, 255, 255, .15);
    }
    button.danger:hover {
      background: linear-gradient(180deg, #dc2626 0%, #b91c1c 100%);
      border-color: #b91c1c;
    }
    button:disabled {
      opacity: .5;
      cursor: not-allowed;
      transform: none;
    }
    .mode-tabs {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 4px;
      padding: 4px;
      background: var(--slate-soft);
      border-radius: 10px;
      margin-bottom: 10px;
    }
    .mode-tabs button {
      border: 0;
      background: transparent;
      box-shadow: none;
      color: var(--muted);
      font-weight: 500;
      height: 32px;
    }
    .mode-tabs button:hover { background: rgba(255, 255, 255, .55); border-color: transparent; }
    .mode-tabs button.active {
      background: #fff;
      color: var(--ink);
      box-shadow: 0 1px 3px rgba(15, 23, 42, .08);
      font-weight: 600;
    }
    .muted { color: var(--muted); }
    .tiny { font-size: 12px; }
    .warn {
      color: #92400e;
      background: var(--amber-soft);
      border: 1px solid #fcd34d;
      border-radius: 8px;
      padding: 10px 12px;
      margin-top: 12px;
      line-height: 1.5;
    }
    .progress {
      height: 8px;
      border-radius: 999px;
      background: #eef0f4;
      overflow: hidden;
      box-shadow: inset 0 1px 1px rgba(0,0,0,.04);
    }
    .bar {
      height: 100%;
      width: 0%;
      background: linear-gradient(90deg, #14b8a6 0%, #6366f1 100%);
      border-radius: 999px;
      transition: width .3s ease;
    }
    .overview {
      display: grid;
      grid-template-columns: minmax(280px, 1.05fr) minmax(280px, .95fr);
      gap: 16px;
      margin-bottom: 16px;
    }
    .status-pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      min-height: 26px;
      border-radius: 999px;
      padding: 2px 10px;
      background: var(--green-soft);
      color: var(--green);
      font-size: 12px;
      font-weight: 600;
      white-space: nowrap;
      border: 1px solid rgba(5, 150, 105, .18);
    }
    .quick-grid {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 10px;
    }
    .quick-grid.five { grid-template-columns: repeat(5, minmax(0, 1fr)); }
    .quick {
      border: 1px solid var(--line);
      border-radius: 10px;
      padding: 12px 14px;
      background: #fff;
      min-height: 70px;
      transition: border-color .15s ease, transform .15s ease;
      position: relative;
    }
    .quick:hover {
      border-color: #d4d9e1;
      transform: translateY(-1px);
    }
    .quick .tiny {
      color: var(--muted);
      font-weight: 500;
      letter-spacing: 0.02em;
      text-transform: uppercase;
      font-size: 11px;
    }
    .quick strong {
      display: block;
      font-size: 24px;
      line-height: 30px;
      margin-top: 4px;
      font-weight: 700;
      letter-spacing: -0.02em;
      font-variant-numeric: tabular-nums;
    }
    .view-switch {
      display: inline-flex;
      gap: 2px;
      background: var(--slate-soft);
      padding: 4px;
      border-radius: 10px;
      margin-bottom: 16px;
    }
    .view-switch button {
      border: 0;
      background: transparent;
      box-shadow: none;
      min-height: 32px;
      height: 32px;
      padding: 0 16px;
      color: var(--muted);
      font-weight: 500;
      white-space: nowrap;
    }
    .view-switch button:hover { background: rgba(255,255,255,.55); border-color: transparent; }
    .view-switch button.active {
      background: #fff;
      color: var(--ink);
      font-weight: 600;
      box-shadow: 0 1px 3px rgba(15, 23, 42, .08);
    }
    .section-view.hidden { display: none !important; }
    .empty-state {
      border: 1px dashed #cdd3dc;
      border-radius: 10px;
      padding: 24px;
      color: var(--muted);
      background: var(--bg-soft);
      text-align: center;
    }
    .green { color: var(--green); }
    .red { color: var(--red); }
    .amber { color: var(--amber); }
    .blue { color: var(--blue); }
    .tabs {
      display: flex;
      gap: 4px;
      border-bottom: 1px solid var(--line);
      margin-bottom: 12px;
      overflow-x: auto;
      padding-bottom: 0;
    }
    .tabs button {
      border: 0;
      border-radius: 0;
      border-bottom: 2px solid transparent;
      background: transparent;
      height: 36px;
      padding: 0 14px;
      color: var(--muted);
      font-weight: 500;
      margin-bottom: -1px;
    }
    .tabs button:hover {
      background: transparent;
      color: var(--ink);
      border-color: transparent;
      border-bottom-color: var(--line);
    }
    .tabs button.active {
      border-bottom-color: var(--brand);
      color: var(--brand);
      font-weight: 600;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      background: #fff;
      border: 1px solid var(--line);
      border-radius: 10px;
      overflow: hidden;
      table-layout: fixed;
    }
    th, td {
      border-bottom: 1px solid var(--line-2);
      padding: 11px 14px;
      text-align: left;
      vertical-align: top;
      word-break: break-all;
    }
    tr:last-child td { border-bottom: 0; }
    tbody tr { transition: background .12s ease; }
    tbody tr:hover { background: var(--bg-soft); }
    th {
      color: var(--muted);
      background: var(--bg-soft);
      font-size: 11px;
      font-weight: 600;
      letter-spacing: 0.04em;
      text-transform: uppercase;
    }
    #resultTable th:nth-child(1), #resultTable td:nth-child(1) { width: 78px; }
    #resultTable th:nth-child(2), #resultTable td:nth-child(2) { width: 90px; }
    #resultTable th:nth-child(5), #resultTable td:nth-child(5) { width: 200px; }
    #folderTable th:nth-child(1), #folderTable td:nth-child(1) { width: 48px; }
    #folderTable th:nth-child(2), #folderTable td:nth-child(2) { width: 116px; }
    #folderTable th:nth-child(3), #folderTable td:nth-child(3) { width: auto; }
    #folderTable th:nth-child(4), #folderTable td:nth-child(4) { width: 180px; }
    #folderTable th:nth-child(5), #folderTable td:nth-child(5) { width: 200px; }
    #backupTable th:nth-child(1), #backupTable td:nth-child(1) { width: 220px; }
    #backupTable th:nth-child(2), #backupTable td:nth-child(2) { width: 140px; }
    #backupTable th:nth-child(3), #backupTable td:nth-child(3) { width: 80px; }
    #backupTable th:nth-child(5), #backupTable td:nth-child(5) { width: 110px; }
    .badge {
      display: inline-flex;
      align-items: center;
      gap: 4px;
      min-height: 22px;
      border-radius: 6px;
      padding: 1px 8px;
      background: var(--blue-soft);
      color: #1d4ed8;
      font-size: 11px;
      font-weight: 600;
      letter-spacing: 0.02em;
      border: 1px solid rgba(37, 99, 235, .15);
    }
    .badge.green { background: var(--green-soft); color: #047857; border-color: rgba(5, 150, 105, .18); }
    .badge.red { background: var(--red-soft); color: #b91c1c; border-color: rgba(220, 38, 38, .18); }
    .badge.amber { background: var(--amber-soft); color: #b45309; border-color: rgba(217, 119, 6, .2); }
    .badge.muted { background: var(--slate-soft); color: var(--muted); border-color: var(--line); }
    .logs {
      height: 180px;
      overflow: auto;
      background: #0b1220;
      color: #cbd5e1;
      border-radius: 10px;
      padding: 12px 14px;
      font-family: "SF Mono", Consolas, "Cascadia Code", ui-monospace, monospace;
      font-size: 12px;
      line-height: 1.6;
      white-space: pre-wrap;
      border: 1px solid #1e293b;
    }
    .chips {
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
    }
    .chip {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      min-height: 32px;
      border: 1px solid var(--line);
      border-radius: 8px;
      padding: 0 12px;
      background: #fff;
      cursor: pointer;
      transition: all .15s ease;
      font-size: 13px;
    }
    .chip:hover { border-color: #cdd3dc; background: var(--bg-soft); }
    .chip:has(input:checked) {
      border-color: var(--brand);
      background: var(--brand-soft);
      color: var(--brand-2);
      font-weight: 600;
    }
    .chip input {
      width: 14px;
      height: 14px;
      accent-color: var(--brand);
    }
    .task-meta-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin-top: 10px;
      flex-wrap: wrap;
    }
    .task-meta-row .meta-item {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-size: 12px;
      color: var(--muted);
    }
    .task-meta-row .meta-item strong {
      color: var(--ink);
      font-weight: 600;
      font-variant-numeric: tabular-nums;
    }
    .page-intro {
      display: grid;
      grid-template-columns: minmax(0, 1fr) auto;
      gap: 18px;
      align-items: center;
      margin-bottom: 16px;
      padding: 16px 18px;
      border: 1px solid var(--line);
      border-radius: 14px;
      background: #fff;
      box-shadow: var(--shadow);
    }
    .page-intro h2 {
      font-size: 18px;
      line-height: 26px;
      margin-bottom: 4px;
    }
    .page-intro p, .module-note {
      margin: 0;
      color: var(--muted);
      font-size: 13px;
      line-height: 1.6;
    }
    .step-flow {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 10px;
      margin-bottom: 16px;
    }
    .step-card {
      border: 1px solid var(--line);
      border-radius: 12px;
      background: #fff;
      padding: 12px;
      box-shadow: var(--shadow-sm);
    }
    .step-card span {
      display: inline-flex;
      width: 24px;
      height: 24px;
      align-items: center;
      justify-content: center;
      border-radius: 999px;
      background: var(--brand-soft);
      color: var(--brand-2);
      font-weight: 700;
      font-size: 12px;
      margin-bottom: 8px;
    }
    .step-card strong {
      display: block;
      font-size: 13px;
      margin-bottom: 2px;
    }
    .step-card small {
      color: var(--muted);
      line-height: 1.5;
    }
    .module-note { margin-top: 6px; }
    .license-note {
      margin-top: 10px;
      padding: 10px 12px;
      border-radius: 10px;
      border: 1px solid #fcd34d;
      background: var(--amber-soft);
      color: #92400e;
      font-size: 12px;
      line-height: 1.6;
    }
    .side-section {
      padding: 12px;
      border: 1px solid var(--line-2);
      border-radius: 10px;
      background: var(--bg-soft);
      margin-top: 12px;
    }
    .side-section:first-child { margin-top: 0; }
    .side-section h3 {
      margin: 0 0 4px;
      font-size: 13px;
      color: var(--ink);
    }
    .danger-zone {
      border-color: #fecaca;
      background: #fff7f7;
    }
    .toolbar {
      display: flex;
      justify-content: space-between;
      gap: 12px;
      align-items: flex-start;
      margin-bottom: 12px;
      flex-wrap: wrap;
    }
    .toolbar .actions { justify-content: flex-end; }
    .table-wrap {
      overflow: auto;
      border-radius: 10px;
    }
    .feedback {
      padding: 9px 11px;
      border: 1px solid var(--line);
      border-radius: 8px;
      background: var(--bg-soft);
    }
    .feedback.success {
      background: var(--green-soft);
      color: #047857;
      border-color: rgba(5, 150, 105, .18);
    }
    .feedback.error {
      background: var(--red-soft);
      color: #b91c1c;
      border-color: rgba(220, 38, 38, .18);
    }
    .modal-backdrop {
      position: fixed;
      inset: 0;
      background: rgba(15, 23, 42, .45);
      display: none;
      align-items: center;
      justify-content: center;
      padding: 18px;
      z-index: 100;
    }
    .modal-backdrop.active { display: flex; }
    .modal {
      width: min(520px, 100%);
      max-height: min(680px, calc(100vh - 36px));
      overflow: auto;
      background: #fff;
      border-radius: 14px;
      border: 1px solid var(--line);
      box-shadow: 0 20px 60px rgba(15, 23, 42, .25);
    }
    .modal-hd, .modal-ft {
      padding: 14px 16px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      border-bottom: 1px solid var(--line-2);
    }
    .modal-ft {
      border-bottom: 0;
      border-top: 1px solid var(--line-2);
      justify-content: flex-end;
    }
    .modal-bd { padding: 16px; }
    .confirm-grid {
      display: grid;
      gap: 8px;
      margin: 12px 0;
    }
    .confirm-row {
      display: grid;
      grid-template-columns: 110px minmax(0, 1fr);
      gap: 10px;
      padding: 9px 10px;
      background: var(--bg-soft);
      border-radius: 8px;
      font-size: 13px;
    }
    .confirm-row span:first-child { color: var(--muted); }
    .confirm-risk {
      margin-top: 12px;
      padding: 10px 12px;
      border-radius: 8px;
      border: 1px solid #fecaca;
      color: #b91c1c;
      background: var(--red-soft);
      font-size: 13px;
      line-height: 1.6;
    }
    .hidden { display: none !important; }
    @media (max-width: 1100px) {
      .step-flow { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .quick-grid.five { grid-template-columns: repeat(3, minmax(0, 1fr)); }
    }
    @media (max-width: 980px) {
      main { grid-template-columns: 1fr; }
      aside { border-right: 0; border-bottom: 1px solid var(--line); }
      .overview { grid-template-columns: 1fr; }
      .quick-grid, .quick-grid.five { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      section.workspace { padding: 18px; }
    }
    @media (max-width: 720px) {
      header {
        height: auto;
        padding: 12px 14px;
        align-items: flex-start;
        gap: 10px;
        flex-direction: column;
      }
      h1 .sub { display: block; margin-left: 0; margin-top: 2px; }
      .project-meta { justify-content: flex-start; }
      aside, section.workspace { padding: 14px; }
      .page-intro { grid-template-columns: 1fr; }
      .step-flow, .quick-grid, .quick-grid.five { grid-template-columns: 1fr; }
      .row { grid-template-columns: 1fr; }
      .view-switch { display: grid; grid-template-columns: 1fr; width: 100%; }
      .toolbar { display: block; }
      .toolbar .actions { margin-top: 10px; }
      button, .chip { min-height: 40px; }
      .actions { width: 100%; }
      .actions button { flex: 1 1 auto; justify-content: center; }
      table, thead, tbody, tr, th, td { display: block; width: 100% !important; }
      thead { display: none; }
      table { border: 0; background: transparent; }
      tbody tr {
        border: 1px solid var(--line);
        border-radius: 10px;
        background: #fff;
        margin-bottom: 10px;
        overflow: hidden;
      }
      td {
        border-bottom: 1px solid var(--line-2);
        display: grid;
        grid-template-columns: 84px minmax(0, 1fr);
        gap: 10px;
        padding: 10px 12px;
      }
      td::before {
        content: attr(data-label);
        color: var(--muted);
        font-size: 12px;
        font-weight: 600;
      }
      td[colspan] { display: block; text-align: center; }
      td[colspan]::before { content: ""; display: none; }
      .modal { max-height: calc(100vh - 24px); }
      .confirm-row { grid-template-columns: 1fr; gap: 4px; }
    }
  </style>
</head>
<body>
  <header>
    <div class="brand-mark">
      <span class="brand-dot">S</span>
      <h1>STRM 健康检查 <span class="sub">·  媒体库链接巡检</span></h1>
    </div>
    <div class="project-meta" aria-label="项目信息">
      <span>作者：walnut</span>
      <span class="license">禁止商业行为</span>
      <span>联系：alnutw9@gmail.com</span>
    </div>
    <div class="actions">
      <button id="refreshJobsBtn">刷新工作站</button>
      <button id="cancelBtn">停止当前任务</button>
    </div>
  </header>
  <main>
    <aside>
      <div class="panel">
        <div class="hd"><h2>1. 文件扫描 / 链接检测</h2></div>
        <div class="bd">
          <p class="module-note">先选择 STRM 来源，再启动扫描和链接检测。运行状态会在右侧工作站显示。</p>
          <div class="mode-tabs">
            <button id="fsModeBtn" class="active" type="button">文件系统</button>
            <button id="embyModeBtn" type="button">Emby API</button>
          </div>
          <label>任务名称</label>
          <input id="jobName" placeholder="可留空" />
          <div id="fsFields">
            <label>STRM 根目录</label>
            <input id="rootPath" placeholder="例如 D:\Media 或 /media/library" />
          </div>
          <div id="embyFields" class="hidden">
            <label>Emby 地址</label>
            <input id="serverUrl" placeholder="http://127.0.0.1:8096" />
            <label>API Key</label>
            <input id="apiKey" type="password" />
            <label>媒体库 ParentId</label>
            <input id="parentId" placeholder="可留空" />
            <label>本地 STRM 根目录</label>
            <input id="localRoot" placeholder="用于整文件夹删除保护，可留空" />
            <div class="warn tiny">Emby API 只返回路径；只有本机能读取这些 STRM 路径时，才能继续检测 URL。</div>
          </div>
          <div class="row">
            <div>
              <label>并发</label>
              <input id="concurrency" type="number" value="96" min="1" max="512" />
            </div>
            <div>
              <label>超时秒</label>
              <input id="timeout" type="number" value="15" min="2" max="120" />
            </div>
          </div>
          <div class="row">
            <div>
              <label>重试</label>
              <input id="retries" type="number" value="3" min="0" max="10" />
            </div>
            <div>
              <label>HEAD 失败后</label>
              <select id="getFallback">
                <option value="true">GET 兜底</option>
                <option value="false">不兜底</option>
              </select>
            </div>
          </div>
          <div class="actions" style="margin-top:14px">
            <button class="primary" id="startBtn">开始扫描并检测</button>
          </div>
        </div>
      </div>

      <div class="panel">
        <div class="hd"><h2>2. 任务管理</h2></div>
        <div class="bd">
          <p class="module-note">加载历史任务查看结果；中断后的任务可以继续检测剩余 STRM。</p>
          <label>选择任务</label>
          <select id="jobSelect"></select>
          <div class="actions" style="margin-top:10px">
            <button id="loadJobBtn">加载结果</button>
            <button id="resumeBtn">继续检测</button>
          </div>
        </div>
      </div>

      <div class="panel">
        <div class="hd"><h2>3. STRM 管理 / 删除管理</h2></div>
        <div class="bd">
          <div class="side-section">
            <h3>STRM 结果分类</h3>
            <p class="module-note">选择要处理的链接分类。删除正常文件会被阻止，避免误删。</p>
            <div class="chips" style="margin-top:10px">
              <label class="chip"><input type="checkbox" class="cat" value="harmonized" checked />和谐</label>
              <label class="chip"><input type="checkbox" class="cat" value="suspicious" />可疑</label>
              <label class="chip"><input type="checkbox" class="cat" value="normal" />正常</label>
            </div>
            <div class="actions" style="margin-top:10px">
              <button id="recheckBtn">复核选中分类</button>
              <button id="backupBtn">备份选中 STRM</button>
            </div>
          </div>

          <div class="side-section danger-zone">
            <h3>删除操作</h3>
            <p class="module-note">删除会先写入备份，并在完成后刷新链接结果、文件夹分析和工作站统计。</p>
            <label>备份目录</label>
            <input id="backupDir" placeholder="留空使用 .strm_health\backups" />
            <label class="chip" style="margin-top:10px"><input id="verifyBeforeDelete" type="checkbox" checked />删除前二次审查</label>
            <div class="actions" style="margin-top:10px">
              <button class="danger" id="deleteBtn">删除选中 STRM</button>
            </div>
          </div>

          <div class="side-section">
            <h3>备份文件管理</h3>
            <p class="module-note">选择备份目录进行恢复；删除备份文件请到右侧“备份文件管理”确认。</p>
            <label>恢复备份目录</label>
            <input id="restoreDir" placeholder="选择 strm_backup_xxx 目录路径" />
            <label>默认备份列表</label>
            <select id="backupSelect"></select>
            <div class="actions" style="margin-top:10px">
              <button id="refreshBackupsBtn">刷新备份</button>
              <button id="useBackupBtn">使用选中备份</button>
              <button id="restoreBtn">恢复备份</button>
              <label class="chip"><input id="overwriteRestore" type="checkbox" />覆盖已有</label>
            </div>
          </div>
        </div>
      </div>
    </aside>

    <section class="workspace">
      <div class="page-intro">
        <div>
          <h2>工作站结果</h2>
          <p>按步骤完成扫描、查看异常、处理 STRM 或文件夹。当前任务、结果列表、备份管理和日志都在这里查看。</p>
          <div class="license-note">作者：walnut ｜ 联系方式：alnutw9@gmail.com ｜ 本工具仅允许个人学习和自用，禁止任何商业行为。</div>
        </div>
        <div class="actions">
          <button id="refreshWorkspaceBtn">刷新工作站</button>
          <button id="showLogsBtn">查看日志</button>
        </div>
      </div>

      <div class="step-flow">
        <div class="step-card"><span>1</span><strong>扫描文件</strong><small>在左侧选择目录或 Emby API，然后开始扫描并检测。</small></div>
        <div class="step-card"><span>2</span><strong>查看异常</strong><small>在链接结果中查看和谐、可疑、正常分类。</small></div>
        <div class="step-card"><span>3</span><strong>选择处理</strong><small>选择 STRM、文件夹或备份文件，再确认操作。</small></div>
        <div class="step-card"><span>4</span><strong>刷新结果</strong><small>删除完成后链接结果、工作站统计和日志会自动更新。</small></div>
      </div>

      <div class="overview">
        <div class="panel">
          <div class="hd">
            <h2>工作台总览</h2>
            <span id="healthPill" class="status-pill">等待检测</span>
          </div>
          <div class="bd">
            <div class="quick-grid">
              <div class="quick"><span class="tiny">STRM 总数</span><strong id="totalNum">0</strong></div>
              <div class="quick"><span class="tiny">已检测</span><strong id="doneNum" class="blue">0</strong></div>
              <div class="quick"><span class="tiny">正常</span><strong id="normalNum" class="green">0</strong></div>
              <div class="quick"><span class="tiny">和谐 / 可疑</span><strong><span id="harmonizedNum" class="red">0</span><span class="muted" style="font-weight:400"> / </span><span id="suspiciousNum" class="amber">0</span></strong></div>
            </div>
          </div>
        </div>

        <div class="panel">
          <div class="hd">
            <h2>文件夹风险</h2>
            <span id="folderRiskPill" class="status-pill">暂无统计</span>
          </div>
          <div class="bd">
            <div class="quick-grid five">
              <div class="quick"><span class="tiny">全部和谐</span><strong id="folderAllBad" class="red">0</strong></div>
              <div class="quick"><span class="tiny">部分和谐</span><strong id="folderPartialBad" class="amber">0</strong></div>
              <div class="quick"><span class="tiny">可整目录删</span><strong id="folderDeletable" class="blue">0</strong></div>
              <div class="quick"><span class="tiny">可疑混合</span><strong id="folderSuspicious" class="amber">0</strong></div>
              <div class="quick"><span class="tiny">待检测</span><strong id="folderPending" class="muted">0</strong></div>
            </div>
          </div>
        </div>
      </div>

      <div class="panel" id="taskPanel">
        <div class="hd">
          <h2 id="taskTitle">操作日志 / 状态反馈</h2>
          <span id="taskStatus" class="tiny muted">空闲</span>
        </div>
        <div class="bd">
          <p class="module-note">这里显示当前任务进度、最近操作结果和失败原因。出错时优先查看本区域日志。</p>
          <div class="progress"><div id="progressBar" class="bar"></div></div>
          <div id="taskMeta" class="tiny muted" style="margin-top:8px">暂无运行任务</div>
          <div id="actionFeedback" class="feedback" style="margin-top:8px">当前没有正在运行的任务。</div>
          <div id="logs" class="logs" style="margin-top:12px"></div>
        </div>
      </div>

      <div class="view-switch">
        <button class="main-view active" data-view="resultsView">链接结果</button>
        <button class="main-view" data-view="foldersView">删除管理</button>
        <button class="main-view" data-view="safetyView">备份文件管理</button>
      </div>

      <div class="panel section-view" id="resultsView">
        <div class="hd">
          <div>
            <h2>链接结果</h2>
            <p class="module-note">查看正常、和谐和可疑链接；已删除的 STRM 会从这里移除。</p>
          </div>
          <div class="actions">
            <button id="exportBtn">导出当前结果</button>
          </div>
        </div>
        <div class="bd">
          <div class="tabs">
            <button class="result-tab active" data-cat="all">全部</button>
            <button class="result-tab" data-cat="normal">正常</button>
            <button class="result-tab" data-cat="harmonized">和谐</button>
            <button class="result-tab" data-cat="suspicious">可疑</button>
          </div>
          <div class="table-wrap">
            <table id="resultTable">
              <thead>
                <tr>
                  <th>类型</th>
                  <th>状态</th>
                  <th>路径</th>
                  <th>URL</th>
                  <th>原因</th>
                </tr>
              </thead>
              <tbody id="resultBody">
                <tr><td colspan="5" class="muted">暂无结果，先从左侧开始扫描。</td></tr>
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <div class="panel section-view hidden" id="foldersView">
        <div class="hd">
          <div>
            <h2>删除管理 / 文件夹分析</h2>
            <p class="module-note">识别全部和谐、部分和谐和可疑文件夹。删除文件夹会先完整备份。</p>
          </div>
          <div class="actions">
            <button id="refreshFoldersBtn">刷新文件夹</button>
            <button id="selectAllFoldersBtn">全选可删除</button>
            <button class="danger" id="deleteFoldersBtn">删除选中文件夹</button>
          </div>
        </div>
        <div class="bd">
          <div class="tabs">
            <button class="folder-tab active" data-status="all">全部</button>
            <button class="folder-tab" data-status="all_harmonized">全部和谐</button>
            <button class="folder-tab" data-status="partial_harmonized">部分和谐</button>
            <button class="folder-tab" data-status="suspicious_only">仅可疑</button>
            <button class="folder-tab" data-status="mixed_suspicious">混合可疑</button>
            <button class="folder-tab" data-status="pending">待检测</button>
          </div>
          <div class="warn tiny">整文件夹删除会完整备份文件夹后删除，并同步更新链接结果；是否二次审查由左侧“删除前二次审查”开关决定。</div>
          <div class="table-wrap">
            <table id="folderTable" style="margin-top:10px">
              <thead>
                <tr>
                  <th>选择</th>
                  <th>状态</th>
                  <th>文件夹</th>
                  <th>统计</th>
                  <th>保护原因</th>
                </tr>
              </thead>
              <tbody id="folderBody">
                <tr><td colspan="5" class="muted">暂无文件夹统计，加载任务后会显示。</td></tr>
              </tbody>
            </table>
          </div>
        </div>
      </div>
      <div class="panel section-view hidden" id="safetyView">
        <div class="hd">
          <div>
            <h2>备份文件管理</h2>
            <p class="module-note">恢复误删文件，或清理不再需要的备份目录。</p>
          </div>
          <div class="actions">
            <button id="refreshBackupsBtnTop">刷新备份</button>
          </div>
        </div>
        <div class="bd">
          <div class="warn tiny">这里管理备份文件。恢复会默认跳过已存在文件；删除备份文件不可恢复，请确认后再删除。</div>
          <div class="table-wrap">
            <table id="backupTable" style="margin-top:10px">
              <thead>
                <tr>
                  <th>备份名称</th>
                  <th>类型</th>
                  <th>数量</th>
                  <th>路径</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody id="backupBody">
                <tr><td colspan="5" class="muted">暂无可管理备份。</td></tr>
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </section>
  </main>
  <div class="modal-backdrop" id="confirmModal" aria-hidden="true">
    <div class="modal" role="dialog" aria-modal="true" aria-labelledby="confirmTitle">
      <div class="modal-hd">
        <h2 id="confirmTitle">确认操作</h2>
        <button id="confirmCloseBtn" type="button">取消</button>
      </div>
      <div class="modal-bd">
        <p id="confirmIntro" class="module-note"></p>
        <div class="confirm-grid" id="confirmDetails"></div>
        <div class="confirm-risk" id="confirmRisk"></div>
      </div>
      <div class="modal-ft">
        <button id="confirmCancelBtn" type="button">取消</button>
        <button class="danger" id="confirmOkBtn" type="button">确认删除</button>
      </div>
    </div>
  </div>
  <script>
    const $ = (id) => document.getElementById(id);
    let mode = "filesystem";
    let currentTaskId = "";
    let currentJobId = "";
    let currentCategory = "all";
    let currentFolderStatus = "all";
    let pollTimer = null;
    let lastBackups = [];

    const TOKEN_KEY = "strmHealthToken";
    const urlToken = new URLSearchParams(location.search).get("token") || "";
    let accessToken = urlToken || localStorage.getItem(TOKEN_KEY) || "";
    if (urlToken) localStorage.setItem(TOKEN_KEY, urlToken);

    function withToken(url) {
      if (!accessToken) return url;
      const joiner = url.includes("?") ? "&" : "?";
      return `${url}${joiner}token=${encodeURIComponent(accessToken)}`;
    }

    function jsonFetch(url, options = {}) {
      return fetch(url, {
        ...options,
        headers: {
          "Content-Type": "application/json",
          "X-STRM-Token": accessToken,
          ...(options.headers || {})
        }
      }).then(async res => {
        const data = await res.json().catch(() => ({}));
        if (!res.ok || data.ok === false) throw new Error(data.error || res.statusText);
        return data;
      });
    }

    function setFeedback(message, type = "info") {
      const el = $("actionFeedback");
      el.textContent = message;
      el.className = `feedback ${type === "success" ? "success" : type === "error" ? "error" : ""}`;
    }

    function confirmDanger({title, intro, details, risk, okText = "确认删除"}) {
      return new Promise(resolve => {
        const modal = $("confirmModal");
        $("confirmTitle").textContent = title || "确认操作";
        $("confirmIntro").textContent = intro || "";
        $("confirmRisk").textContent = risk || "删除前请确认对象和路径，避免误删。";
        $("confirmOkBtn").textContent = okText;
        $("confirmDetails").innerHTML = "";
        (details || []).forEach(item => {
          const row = document.createElement("div");
          row.className = "confirm-row";
          const label = document.createElement("span");
          label.textContent = item.label;
          const value = document.createElement("strong");
          value.textContent = item.value;
          row.append(label, value);
          $("confirmDetails").appendChild(row);
        });
        const close = (answer) => {
          modal.classList.remove("active");
          modal.setAttribute("aria-hidden", "true");
          $("confirmOkBtn").onclick = null;
          $("confirmCancelBtn").onclick = null;
          $("confirmCloseBtn").onclick = null;
          resolve(answer);
        };
        $("confirmOkBtn").onclick = () => close(true);
        $("confirmCancelBtn").onclick = () => close(false);
        $("confirmCloseBtn").onclick = () => close(false);
        modal.classList.add("active");
        modal.setAttribute("aria-hidden", "false");
      });
    }

    function setMode(next) {
      mode = next;
      $("fsFields").classList.toggle("hidden", mode !== "filesystem");
      $("embyFields").classList.toggle("hidden", mode !== "emby");
      $("fsModeBtn").classList.toggle("active", mode === "filesystem");
      $("embyModeBtn").classList.toggle("active", mode === "emby");
    }

    function selectedCategories() {
      return Array.from(document.querySelectorAll(".cat:checked")).map(x => x.value);
    }

    function numberValue(id, fallback) {
      const raw = $(id).value;
      if (raw === "" || raw === null || raw === undefined) return fallback;
      const value = Number(raw);
      return Number.isFinite(value) ? value : fallback;
    }

    function settingsPayload() {
      return {
        mode,
        name: $("jobName").value.trim(),
        root: $("rootPath").value.trim(),
        local_root: $("localRoot").value.trim(),
        server_url: $("serverUrl").value.trim(),
        api_key: $("apiKey").value.trim(),
        parent_id: $("parentId").value.trim(),
        concurrency: numberValue("concurrency", 96),
        timeout: numberValue("timeout", 15),
        retries: numberValue("retries", 3),
        get_fallback: $("getFallback").value === "true"
      };
    }

    function renderTask(task) {
      currentTaskId = task.id;
      if (task.job_id) currentJobId = task.job_id;
      $("taskTitle").textContent = task.title || "当前任务";
      $("taskStatus").textContent = `${task.stage} · ${task.status}`;
      $("progressBar").style.width = `${task.progress || 0}%`;
      $("taskMeta").textContent = `进度 ${task.done}/${task.total} · ${task.progress || 0}% · ${task.rate || 0}/秒` + (task.eta_seconds ? ` · 剩余约 ${Math.ceil(task.eta_seconds / 60)} 分钟` : "");
      $("logs").textContent = (task.logs || []).join("\n");
      $("logs").scrollTop = $("logs").scrollHeight;
      $("totalNum").textContent = task.total || 0;
      $("doneNum").textContent = task.done || 0;
      $("normalNum").textContent = task.normal || 0;
      $("harmonizedNum").textContent = task.harmonized || 0;
      $("suspiciousNum").textContent = task.suspicious || 0;
      if (task.extra && task.extra.backup_dir) $("restoreDir").value = task.extra.backup_dir;
      if (["completed", "failed", "canceled"].includes(task.status)) {
        stopPolling();
        refreshJobs();
        refreshBackups();
        if (currentJobId) loadResults();
        if (currentJobId) loadFolders();
        if (task.status === "completed" && ["delete", "folder_delete"].includes(task.kind)) {
          setFeedback("删除成功，链接结果已同步更新，工作站状态已刷新。", "success");
        } else if (task.status === "failed") {
          setFeedback(`任务失败：${task.message || "请查看日志"}`, "error");
        } else if (task.status === "completed") {
          setFeedback("任务完成，工作站已刷新。", "success");
        }
      }
    }

    function renderSummary(summary) {
      $("totalNum").textContent = summary.total || 0;
      $("doneNum").textContent = summary.checked || 0;
      $("normalNum").textContent = summary.normal || 0;
      $("harmonizedNum").textContent = summary.harmonized || 0;
      $("suspiciousNum").textContent = summary.suspicious || 0;
      const bad = (summary.harmonized || 0) + (summary.suspicious || 0);
      if (!summary.total) {
        $("healthPill").textContent = "等待检测";
        $("healthPill").style.background = "#eef2ff";
        $("healthPill").style.color = "#3730a3";
      } else if (bad === 0) {
        $("healthPill").textContent = "链接健康";
        $("healthPill").style.background = "#ecfdf3";
        $("healthPill").style.color = "#067647";
      } else {
        $("healthPill").textContent = `发现 ${bad} 个需处理`;
        $("healthPill").style.background = "#fff7ed";
        $("healthPill").style.color = "#b54708";
      }
    }

    function startPolling(taskId) {
      currentTaskId = taskId;
      stopPolling();
      pollTimer = setInterval(async () => {
        if (!currentTaskId) return;
        try {
          const data = await jsonFetch(`/api/tasks/${currentTaskId}`);
          renderTask(data.task);
        } catch (err) {
          console.warn(err);
        }
      }, 1000);
    }

    function stopPolling() {
      if (pollTimer) clearInterval(pollTimer);
      pollTimer = null;
    }

    async function refreshJobs() {
      const data = await jsonFetch("/api/jobs");
      const select = $("jobSelect");
      select.innerHTML = "";
      data.jobs.forEach(job => {
        const opt = document.createElement("option");
        opt.value = job.id;
        const s = job.summary || {};
        opt.textContent = `${job.name || job.id} · ${s.checked || 0}/${s.total || 0}`;
        select.appendChild(opt);
      });
      if (!currentJobId && data.jobs[0]) currentJobId = data.jobs[0].id;
      if (currentJobId) select.value = currentJobId;
    }

    async function refreshBackups() {
      const data = await jsonFetch("/api/backups");
      lastBackups = data.backups || [];
      const select = $("backupSelect");
      select.innerHTML = "";
      lastBackups.forEach(backup => {
        const opt = document.createElement("option");
        opt.value = backup.path;
        opt.textContent = `${backup.name} · ${backup.total || 0}`;
        select.appendChild(opt);
      });
      renderBackups();
    }

    function renderBackups() {
      const body = $("backupBody");
      if (!body) return;
      body.innerHTML = "";
      if (!lastBackups.length) {
        body.innerHTML = '<tr><td colspan="5" class="muted">暂无备份</td></tr>';
        return;
      }
      lastBackups.forEach(backup => {
        const tr = document.createElement("tr");
        const nameTd = document.createElement("td");
        nameTd.dataset.label = "备份名称";
        nameTd.textContent = backup.name || "";
        const typeTd = document.createElement("td");
        typeTd.dataset.label = "类型";
        typeTd.textContent = backup.type || "";
        const totalTd = document.createElement("td");
        totalTd.dataset.label = "数量";
        totalTd.textContent = backup.total || 0;
        const pathTd = document.createElement("td");
        pathTd.dataset.label = "路径";
        pathTd.textContent = backup.path || "";
        const actionTd = document.createElement("td");
        actionTd.dataset.label = "操作";
        const btn = document.createElement("button");
        btn.textContent = "选择恢复";
        btn.onclick = () => {
          $("restoreDir").value = backup.path || "";
          showView("safetyView");
        };
        const delBtn = document.createElement("button");
        delBtn.className = "danger";
        delBtn.textContent = "删除备份";
        delBtn.style.marginLeft = "6px";
        delBtn.onclick = () => deleteBackup(backup);
        actionTd.appendChild(btn);
        actionTd.appendChild(delBtn);
        tr.append(nameTd, typeTd, totalTd, pathTd, actionTd);
        body.appendChild(tr);
      });
    }

    async function deleteBackup(backup) {
      if (!backup || !backup.path) return;
      const ok = await confirmDanger({
        title: "删除备份文件",
        intro: "你正在删除一个备份目录。删除后，这个备份不能再用于恢复。",
        details: [
          {label: "对象类型", value: "备份文件"},
          {label: "备份名称", value: backup.name || ""},
          {label: "路径", value: backup.path},
          {label: "同步内容", value: "刷新备份文件管理列表"}
        ],
        risk: "删除备份不会影响媒体库文件，但会失去这份备份的恢复能力。",
        okText: "删除备份文件"
      });
      if (!ok) return;
      await jsonFetch("/api/backups/delete", {method: "POST", body: JSON.stringify({backup_dir: backup.path})});
      setFeedback("备份文件已删除，备份列表已刷新。", "success");
      await refreshBackups();
    }

    async function loadResults() {
      if (!currentJobId) return;
      const data = await jsonFetch(`/api/jobs/${currentJobId}/results?category=${currentCategory}&limit=200`);
      renderSummary(data.summary || {});
      const body = $("resultBody");
      body.innerHTML = "";
      if (!data.rows.length) {
        body.innerHTML = '<tr><td colspan="5" class="muted">暂无结果</td></tr>';
        return;
      }
      const labels = {normal: "正常", harmonized: "和谐", suspicious: "可疑"};
      data.rows.forEach(row => {
        const tr = document.createElement("tr");
        tr.innerHTML = `
          <td data-label="类型"><span class="badge ${row.category === "normal" ? "green" : row.category === "harmonized" ? "red" : "amber"}">${labels[row.category] || row.category}</span></td>
          <td data-label="状态">${row.status_text || ""}</td>
          <td data-label="路径">${escapeHtml(row.path || "")}</td>
          <td data-label="URL">${escapeHtml(row.url || "")}</td>
          <td data-label="原因">${escapeHtml(row.reason || "")}</td>
        `;
        body.appendChild(tr);
      });
    }

    async function loadFolders() {
      if (!currentJobId) return;
      const data = await jsonFetch(`/api/jobs/${currentJobId}/folders?status=${currentFolderStatus}&limit=300`);
      renderFolderRisk(data.counts || {}, data.rows || []);
      const body = $("folderBody");
      body.innerHTML = "";
      if (!data.rows.length) {
        body.innerHTML = '<tr><td colspan="5" class="muted">暂无文件夹统计</td></tr>';
        return;
      }
      data.rows.forEach(row => {
        const tr = document.createElement("tr");

        const selectTd = document.createElement("td");
        selectTd.dataset.label = "选择";
        const checkbox = document.createElement("input");
        checkbox.type = "checkbox";
        checkbox.className = "folder-select";
        checkbox.value = row.folder;
        checkbox.disabled = !row.deletable;
        selectTd.appendChild(checkbox);

        const statusTd = document.createElement("td");
        statusTd.dataset.label = "状态";
        const badge = document.createElement("span");
        badge.className = "badge";
        badge.textContent = row.status_label || row.status;
        statusTd.appendChild(badge);

        const folderTd = document.createElement("td");
        folderTd.dataset.label = "文件夹";
        folderTd.textContent = row.folder || "";

        const statsTd = document.createElement("td");
        statsTd.dataset.label = "统计";
        statsTd.textContent = `总 ${row.total || 0} / 正常 ${row.normal || 0} / 和谐 ${row.harmonized || 0} / 可疑 ${row.suspicious || 0} / 未检 ${row.unknown || 0}`;

        const reasonTd = document.createElement("td");
        reasonTd.dataset.label = "保护原因";
        reasonTd.textContent = row.deletable ? "可安全整目录删除" : (row.safety_reason || "");

        tr.append(selectTd, statusTd, folderTd, statsTd, reasonTd);
        body.appendChild(tr);
      });
    }

    function renderFolderRisk(counts, rows) {
      const allBad = counts.all_harmonized || 0;
      const partial = counts.partial_harmonized || 0;
      const suspicious = (counts.suspicious_only || 0) + (counts.mixed_suspicious || 0);
      const deletable = counts.deletable || 0;
      const pending = counts.pending || 0;
      $("folderAllBad").textContent = allBad;
      $("folderPartialBad").textContent = partial;
      $("folderSuspicious").textContent = suspicious;
      $("folderDeletable").textContent = deletable;
      $("folderPending").textContent = pending;
      if (allBad || partial || suspicious) {
        $("folderRiskPill").textContent = `发现 ${allBad + partial + suspicious} 个风险文件夹`;
        $("folderRiskPill").style.background = "#fff7ed";
        $("folderRiskPill").style.color = "#b54708";
      } else if (pending) {
        $("folderRiskPill").textContent = `${pending} 个文件夹待检测`;
        $("folderRiskPill").style.background = "#eef2ff";
        $("folderRiskPill").style.color = "#3730a3";
      } else {
        $("folderRiskPill").textContent = rows.length ? "文件夹健康" : "暂无统计";
        $("folderRiskPill").style.background = "#ecfdf3";
        $("folderRiskPill").style.color = "#067647";
      }
    }

    function selectedFolders() {
      return Array.from(document.querySelectorAll(".folder-select:checked")).map(x => x.value);
    }

    function toggleSelectableFolders() {
      const boxes = Array.from(document.querySelectorAll(".folder-select:not(:disabled)"));
      const shouldCheck = boxes.some(box => !box.checked);
      boxes.forEach(box => box.checked = shouldCheck);
    }

    function escapeHtml(text) {
      return String(text).replace(/[&<>"']/g, ch => ({
        "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
      }[ch]));
    }

    function showView(viewId) {
      document.querySelectorAll(".section-view").forEach(el => el.classList.add("hidden"));
      $(viewId).classList.remove("hidden");
      document.querySelectorAll(".main-view").forEach(btn => btn.classList.toggle("active", btn.dataset.view === viewId));
    }

    async function startCheck() {
      const data = await jsonFetch("/api/check", {method: "POST", body: JSON.stringify(settingsPayload())});
      currentJobId = data.job_id;
      renderTask(data.task);
      startPolling(data.task.id);
    }

    async function startJobAction(kind) {
      if (!currentJobId) throw new Error("请先加载一个任务");
      const categories = selectedCategories();
      if (!categories.length) throw new Error("请至少选择一个分类");
      if (kind === "delete" && categories.includes("normal")) throw new Error("删除操作不允许选择正常文件");
      const payload = {
        categories,
        backup_dir: $("backupDir").value.trim(),
        concurrency: numberValue("concurrency", 96),
        timeout: numberValue("timeout", 15),
        retries: numberValue("retries", 3),
        verify_before_delete: $("verifyBeforeDelete").checked,
        get_fallback: $("getFallback").value === "true"
      };
      const data = await jsonFetch(`/api/jobs/${currentJobId}/${kind}`, {method: "POST", body: JSON.stringify(payload)});
      renderTask(data.task);
      startPolling(data.task.id);
    }

    $("fsModeBtn").onclick = () => setMode("filesystem");
    $("embyModeBtn").onclick = () => setMode("emby");
    $("startBtn").onclick = () => startCheck().catch(err => alert(err.message));
    $("refreshJobsBtn").onclick = () => refreshJobs().catch(err => alert(err.message));
    $("refreshWorkspaceBtn").onclick = () => {
      Promise.all([refreshJobs(), refreshBackups(), loadResults(), loadFolders()])
        .then(() => setFeedback("工作站已刷新。", "success"))
        .catch(err => setFeedback(`刷新失败：${err.message}`, "error"));
    };
    $("showLogsBtn").onclick = () => $("taskPanel").scrollIntoView({behavior: "smooth", block: "start"});
    $("loadJobBtn").onclick = () => {
      currentJobId = $("jobSelect").value;
      loadResults().catch(err => alert(err.message));
      loadFolders().catch(err => alert(err.message));
      showView("resultsView");
    };
    $("resumeBtn").onclick = async () => {
      currentJobId = $("jobSelect").value;
      if (!currentJobId) return;
      const data = await jsonFetch(`/api/jobs/${currentJobId}/resume`, {method: "POST", body: "{}"});
      renderTask(data.task);
      startPolling(data.task.id);
    };
    $("cancelBtn").onclick = async () => {
      if (!currentTaskId) return;
      await jsonFetch(`/api/tasks/${currentTaskId}/cancel`, {method: "POST", body: "{}"});
    };
    $("recheckBtn").onclick = () => startJobAction("recheck").catch(err => alert(err.message));
    $("backupBtn").onclick = () => startJobAction("backup").catch(err => alert(err.message));
    $("deleteBtn").onclick = async () => {
      const categories = selectedCategories();
      if (!categories.length) return alert("请至少选择一个分类");
      if (categories.includes("normal")) return alert("删除操作不允许选择正常文件");
      const verifyText = $("verifyBeforeDelete").checked ? "开启" : "关闭";
      const ok = await confirmDanger({
        title: "删除选中 STRM",
        intro: "你正在删除检测结果中选中的 STRM 文件。工具会先写入备份，再同步更新页面结果。",
        details: [
          {label: "对象类型", value: "STRM 文件"},
          {label: "分类", value: categories.join(", ")},
          {label: "二次审查", value: verifyText},
          {label: "同步内容", value: "链接结果、工作站统计、操作日志"}
        ],
        risk: "删除后原 STRM 文件会从媒体库移除；如需恢复，请使用备份文件管理中的恢复功能。",
        okText: "删除选中 STRM"
      });
      if (!ok) return;
      startJobAction("delete").catch(err => alert(err.message));
    };
    $("refreshBackupsBtn").onclick = () => refreshBackups().catch(err => alert(err.message));
    $("refreshBackupsBtnTop").onclick = () => refreshBackups().catch(err => alert(err.message));
    $("useBackupBtn").onclick = () => {
      if ($("backupSelect").value) $("restoreDir").value = $("backupSelect").value;
    };
    $("restoreBtn").onclick = async () => {
      const payload = {backup_dir: $("restoreDir").value.trim(), overwrite: $("overwriteRestore").checked};
      const data = await jsonFetch("/api/restore", {method: "POST", body: JSON.stringify(payload)});
      renderTask(data.task);
      startPolling(data.task.id);
    };
    $("refreshFoldersBtn").onclick = () => loadFolders().catch(err => alert(err.message));
    $("selectAllFoldersBtn").onclick = toggleSelectableFolders;
    $("deleteFoldersBtn").onclick = async () => {
      if (!currentJobId) return alert("请先加载一个任务");
      const folders = selectedFolders();
      if (!folders.length) return alert("请至少选择一个可删除文件夹");
      const verifyText = $("verifyBeforeDelete").checked ? "开启" : "关闭";
      const ok = await confirmDanger({
        title: "删除选中文件夹",
        intro: "你正在删除文件夹。工具会完整备份文件夹，再同步更新链接结果和文件夹分析。",
        details: [
          {label: "对象类型", value: "文件夹"},
          {label: "数量", value: `${folders.length} 个`},
          {label: "示例路径", value: folders[0]},
          {label: "二次审查", value: verifyText},
          {label: "同步内容", value: "链接结果、文件夹分析、工作站统计、操作日志"}
        ],
        risk: "文件夹删除会连同其中图片、nfo 等元数据一起移除；确认前请检查选中的文件夹。",
        okText: "删除选中文件夹"
      });
      if (!ok) return;
      const payload = {
        folders,
        backup_dir: $("backupDir").value.trim(),
        concurrency: numberValue("concurrency", 96),
        timeout: numberValue("timeout", 15),
        retries: numberValue("retries", 3),
        get_fallback: $("getFallback").value === "true",
        verify_before_delete: $("verifyBeforeDelete").checked
      };
      const data = await jsonFetch(`/api/jobs/${currentJobId}/folders/delete`, {method: "POST", body: JSON.stringify(payload)});
      renderTask(data.task);
      startPolling(data.task.id);
    };
    $("exportBtn").onclick = () => {
      if (!currentJobId) return;
      window.open(withToken(`/api/jobs/${currentJobId}/export?category=${currentCategory}`), "_blank");
    };
    document.querySelectorAll(".result-tab").forEach(btn => {
      btn.onclick = () => {
        document.querySelectorAll(".result-tab").forEach(x => x.classList.remove("active"));
        btn.classList.add("active");
        currentCategory = btn.dataset.cat;
        loadResults().catch(err => alert(err.message));
      };
    });
    document.querySelectorAll(".folder-tab").forEach(btn => {
      btn.onclick = () => {
        document.querySelectorAll(".folder-tab").forEach(x => x.classList.remove("active"));
        btn.classList.add("active");
        currentFolderStatus = btn.dataset.status;
        loadFolders().catch(err => alert(err.message));
      };
    });
    document.querySelectorAll(".main-view").forEach(btn => {
      btn.onclick = () => showView(btn.dataset.view);
    });

    async function resumeActiveTaskIfAny() {
      try {
        const data = await jsonFetch("/api/tasks");
        const list = (data && data.tasks) || [];
        if (!list.length) return;
        const task = list[0];
        if (task.job_id) currentJobId = task.job_id;
        renderTask(task);
        startPolling(task.id);
      } catch (err) {
        console.warn(err);
      }
    }

    Promise.all([refreshJobs(), refreshBackups()]).then(() => {
      resumeActiveTaskIfAny();
      loadResults();
      loadFolders();
    }).catch(() => {});
  </script>
</body>
</html>
"""


def find_free_port(host: str, preferred: int) -> tuple[ThreadingHTTPServer, int]:
    candidates = []
    for port in [preferred, 8765, 8766, 8767, 0]:
        if port not in candidates:
            candidates.append(port)
    for port in candidates:
        try:
            server = ThreadingHTTPServer((host, port), AppHandler)
            return server, server.server_address[1]
        except OSError:
            continue
    raise RuntimeError("找不到可用端口")


def main() -> None:
    global ACCESS_TOKEN

    parser = argparse.ArgumentParser(description=APP_NAME)
    parser.add_argument("--host", default=os.environ.get("STRM_HEALTH_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("STRM_HEALTH_PORT", "8765")))
    parser.add_argument("--token", default=os.environ.get("STRM_HEALTH_TOKEN", ""))
    parser.add_argument("--no-browser", action="store_true", default=os.environ.get("STRM_HEALTH_NO_BROWSER") == "1")
    args = parser.parse_args()

    ensure_dirs()
    ACCESS_TOKEN = args.token.strip()
    if not ACCESS_TOKEN and args.host not in {"127.0.0.1", "localhost", "::1"}:
        ACCESS_TOKEN = secrets.token_urlsafe(18)

    server, port = find_free_port(args.host, args.port)
    display_host = "127.0.0.1" if args.host in {"0.0.0.0", "::"} else args.host
    url = f"http://{display_host}:{port}/"
    if ACCESS_TOKEN:
        url = f"{url}?token={urllib.parse.quote(ACCESS_TOKEN)}"

    print(f"{APP_NAME} 已启动: {url}")
    if args.host in {"0.0.0.0", "::"}:
        print(f"服务器监听: {args.host}:{port}")
        print("远程访问时把地址里的 127.0.0.1 换成服务器 IP 或域名。")
    if ACCESS_TOKEN:
        print(f"访问令牌: {ACCESS_TOKEN}")
    print("关闭窗口或按 Ctrl+C 停止服务。")
    if not args.no_browser:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
