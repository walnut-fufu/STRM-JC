import http.server
import importlib.util
import json
import os
import shutil
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path


MODULE_PATH = Path(__file__).resolve().parent / "strm_health_web.py"
spec = importlib.util.spec_from_file_location("strm_health_web", MODULE_PATH)
app = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(app)


class TestHandler(http.server.BaseHTTPRequestHandler):
    flaky_hits = 0

    def do_HEAD(self):
        if self.path.startswith("/ok"):
            self.send_response(200)
        elif self.path.startswith("/gone"):
            self.send_response(404)
        elif self.path.startswith("/flaky"):
            TestHandler.flaky_hits += 1
            self.send_response(500 if TestHandler.flaky_hits == 1 else 200)
        elif self.path.startswith("/head-not-allowed"):
            self.send_response(405)
        elif self.path.startswith("/now-ok"):
            self.send_response(200)
        elif self.path.startswith("/notfound500"):
            # Simulates the user's apiemby proxy: HTTP 500 + body "文件不存在".
            # HEAD body is suppressed by spec, but server may still set 500 status.
            self.send_response(500)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", "15")
        elif self.path.startswith("/realbroken"):
            self.send_response(500)
        else:
            self.send_response(503)
        self.end_headers()

    def do_GET(self):
        if self.path.startswith("/head-not-allowed"):
            self.send_response(206)
            self.send_header("Content-Length", "1")
            self.end_headers()
            self.wfile.write(b"x")
        elif self.path.startswith("/notfound500"):
            body = "文件不存在".encode("utf-8")
            self.send_response(500)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/realbroken"):
            body = b"Internal Server Error: database connection lost"
            self.send_response(500)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.do_HEAD()

    def log_message(self, fmt, *args):
        return


class StrmHealthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), TestHandler)
        cls.port = cls.httpd.server_address[1]
        cls.server_thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.server_thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="strm_health_test_"))
        self.old_jobs = app.JOBS_DIR
        self.old_backups = app.BACKUPS_DIR
        app.JOBS_DIR = self.tmp / "jobs"
        app.BACKUPS_DIR = self.tmp / "backups"
        app.ensure_dirs()

    def tearDown(self):
        app.JOBS_DIR = self.old_jobs
        app.BACKUPS_DIR = self.old_backups
        shutil.rmtree(self.tmp, ignore_errors=True)

    def url(self, path):
        return f"http://127.0.0.1:{self.port}{path}"

    def wait_task(self, task, seconds=15):
        deadline = threading.Event()
        for _ in range(seconds * 10):
            if task.status in {"completed", "failed", "canceled"}:
                break
            deadline.wait(0.1)
        self.assertEqual(task.status, "completed", task.snapshot())

    def create_job(self, root, name="test"):
        params = {
            "mode": "filesystem",
            "name": name,
            "root": str(root),
            "concurrency": 16,
            "timeout": 2,
            "retries": 1,
            "get_fallback": True,
        }
        job_id = app.create_job_manifest(params)
        task = app.TaskState("check", "健康检查", job_id=job_id, task_id=job_id)
        app.start_task(task, app.run_check_job, job_id, params, False)
        self.wait_task(task)
        return job_id, task

    def test_network_categories_retry_and_get_fallback(self):
        TestHandler.flaky_hits = 0
        ok = app.check_one_url(self.url("/ok"), timeout=2, retries=0)
        gone = app.check_one_url(self.url("/gone"), timeout=2, retries=0)
        flaky = app.check_one_url(self.url("/flaky"), timeout=2, retries=1)
        fallback = app.check_one_url(self.url("/head-not-allowed"), timeout=2, retries=0, get_fallback=True)
        self.assertEqual(ok["category"], "normal")
        self.assertEqual(gone["category"], "harmonized")
        self.assertEqual(flaky["category"], "normal")
        self.assertEqual(fallback["category"], "normal")

    def test_scan_check_backup_delete_restore_roundtrip(self):
        media = self.tmp / "media"
        media.mkdir()
        alive = media / "alive.strm"
        dead = media / "dead.strm"
        alive.write_text(self.url("/ok") + "\n", encoding="utf-8")
        dead.write_text(self.url("/gone") + "\n", encoding="utf-8")

        job_id, _ = self.create_job(media)
        results = app.get_results(job_id)
        self.assertEqual(results["summary"]["normal"], 1)
        self.assertEqual(results["summary"]["harmonized"], 1)

        delete_task = app.TaskState("delete", "备份并删除", job_id=job_id)
        app.start_task(
            delete_task,
            app.backup_or_delete,
            job_id,
            ["harmonized"],
            str(self.tmp / "manual_backups"),
            True,
            {"concurrency": 8, "timeout": 2, "retries": 0, "get_fallback": True, "verify_before_delete": True},
        )
        self.wait_task(delete_task)
        self.assertTrue(alive.exists())
        self.assertFalse(dead.exists())
        backup_dir = Path(delete_task.extra["backup_dir"])
        self.assertTrue((backup_dir / "index.jsonl").exists())

        restore_task = app.TaskState("restore", "恢复文件")
        app.start_task(restore_task, app.run_restore, str(backup_dir), False)
        self.wait_task(restore_task)
        self.assertTrue(dead.exists())
        self.assertEqual(dead.read_text(encoding="utf-8").strip(), self.url("/gone"))

    def test_delete_removes_deleted_strm_from_results(self):
        media = self.tmp / "media_remove_result"
        media.mkdir()
        dead = media / "dead.strm"
        dead.write_text(self.url("/gone") + "\n", encoding="utf-8")
        job_id, _ = self.create_job(media, "remove-result")

        delete_task = app.TaskState("delete", "delete without verify", job_id=job_id)
        app.start_task(
            delete_task,
            app.backup_or_delete,
            job_id,
            ["harmonized"],
            str(app.BACKUPS_DIR),
            True,
            {"concurrency": 4, "timeout": 2, "retries": 0, "get_fallback": True, "verify_before_delete": False},
        )
        self.wait_task(delete_task)
        self.assertFalse(dead.exists())
        results = app.get_results(job_id)
        self.assertEqual(results["summary"]["total"], 0)
        self.assertEqual(results["count"], 0)

    def test_delete_backup_dir_only_inside_default_backups(self):
        backup_dir = app.BACKUPS_DIR / "manual_backup"
        backup_dir.mkdir(parents=True)
        (backup_dir / "manifest.json").write_text("{}", encoding="utf-8")
        (backup_dir / "index.jsonl").write_text("", encoding="utf-8")
        app.delete_backup_dir(str(backup_dir))
        self.assertFalse(backup_dir.exists())

        outside = self.tmp / "outside_backup"
        outside.mkdir()
        (outside / "manifest.json").write_text("{}", encoding="utf-8")
        (outside / "index.jsonl").write_text("", encoding="utf-8")
        with self.assertRaises(ValueError):
            app.delete_backup_dir(str(outside))

    def test_delete_final_verify_skips_link_that_recovered(self):
        media = self.tmp / "media_verify"
        media.mkdir()
        recovered = media / "recovered.strm"
        recovered.write_text(self.url("/now-ok") + "\n", encoding="utf-8")
        job_id = app.create_job_manifest({"mode": "filesystem", "name": "verify", "root": str(media)})
        conn = app.connect_db(job_id)
        try:
            app.init_db(conn)
            app.insert_items(conn, [(str(recovered), self.url("/now-ok"), "filesystem", app.now_iso())])
            app.insert_results(
                conn,
                [
                    (
                        str(recovered),
                        self.url("/now-ok"),
                        "harmonized",
                        404,
                        "404",
                        "旧结果: HTTP 404",
                        1,
                        app.now_iso(),
                    )
                ],
            )
        finally:
            conn.close()

        delete_task = app.TaskState("delete", "备份并删除", job_id=job_id)
        app.start_task(
            delete_task,
            app.backup_or_delete,
            job_id,
            ["harmonized"],
            str(self.tmp / "verify_backups"),
            True,
            {"concurrency": 4, "timeout": 2, "retries": 0, "get_fallback": True, "verify_before_delete": True},
        )
        self.wait_task(delete_task)
        self.assertTrue(recovered.exists(), "删除前最终复核变正常的文件不应被删除")
        self.assertEqual(delete_task.extra.get("deleted", 0), 0)

    def test_large_scan_batches_without_empty_file_slow_path(self):
        media = self.tmp / "large"
        media.mkdir()
        for i in range(2500):
            target = "/ok" if i % 2 == 0 else "/gone"
            (media / f"item_{i:04d}.strm").write_text(self.url(target) + "\n", encoding="utf-8")
        job_id, _ = self.create_job(media, "large")
        summary = app.get_results(job_id, limit=1)["summary"]
        self.assertEqual(summary["total"], 2500)
        self.assertEqual(summary["checked"], 2500)
        self.assertEqual(summary["normal"], 1250)
        self.assertEqual(summary["harmonized"], 1250)

    def test_folder_analysis_delete_and_restore_harmonized_folders(self):
        media = self.tmp / "folder_media"
        movie_dead = media / "Movie Dead"
        show_partial = media / "Show Partial" / "S01"
        movie_ok = media / "Movie OK"
        movie_dead.mkdir(parents=True)
        show_partial.mkdir(parents=True)
        movie_ok.mkdir(parents=True)
        (movie_dead / "movie.strm").write_text(self.url("/gone") + "\n", encoding="utf-8")
        (movie_dead / "poster.jpg").write_bytes(b"poster")
        (movie_dead / "movie.nfo").write_text("<movie />", encoding="utf-8")
        (show_partial / "e01.strm").write_text(self.url("/ok") + "\n", encoding="utf-8")
        (show_partial / "e02.strm").write_text(self.url("/gone") + "\n", encoding="utf-8")
        (movie_ok / "movie.strm").write_text(self.url("/ok") + "\n", encoding="utf-8")

        job_id, _ = self.create_job(media, "folders")
        folders = app.get_folders(job_id, limit=20)["rows"]
        by_folder = {Path(row["folder"]).name: row for row in folders}
        self.assertEqual(by_folder["Movie Dead"]["status"], "all_harmonized")
        self.assertTrue(by_folder["Movie Dead"]["deletable"])
        self.assertEqual(by_folder["S01"]["status"], "partial_harmonized")
        self.assertTrue(by_folder["S01"]["deletable"])
        self.assertEqual(by_folder["Movie OK"]["status"], "normal")

        partial_task = app.TaskState("folder_delete", "备份并删除文件夹", job_id=job_id)
        app.start_task(
            partial_task,
            app.delete_folders,
            job_id,
            [str(show_partial)],
            str(self.tmp / "folder_backups"),
            {"concurrency": 8, "timeout": 2, "retries": 0, "get_fallback": True, "verify_before_delete": True},
        )
        for _ in range(50):
            if partial_task.status in {"completed", "failed", "canceled"}:
                break
            threading.Event().wait(0.1)
        self.assertEqual(partial_task.status, "completed")
        self.assertFalse(show_partial.exists())
        summary_after_partial = app.get_results(job_id, limit=1)["summary"]
        self.assertEqual(summary_after_partial["total"], 2)
        self.assertEqual(summary_after_partial["normal"], 1)
        self.assertEqual(summary_after_partial["harmonized"], 1)

        delete_task = app.TaskState("folder_delete", "备份并删除文件夹", job_id=job_id)
        app.start_task(
            delete_task,
            app.delete_folders,
            job_id,
            [str(movie_dead)],
            str(self.tmp / "folder_backups"),
            {"concurrency": 8, "timeout": 2, "retries": 0, "get_fallback": True, "verify_before_delete": True},
        )
        self.wait_task(delete_task)
        self.assertFalse(movie_dead.exists())
        self.assertFalse(show_partial.exists())
        self.assertTrue(movie_ok.exists())
        summary_after_folders = app.get_results(job_id, limit=1)["summary"]
        self.assertEqual(summary_after_folders["total"], 1)
        self.assertEqual(summary_after_folders["normal"], 1)
        backup_dir = Path(delete_task.extra["backup_dir"])

        restore_task = app.TaskState("restore", "恢复文件夹")
        app.start_task(restore_task, app.run_restore, str(backup_dir), False)
        self.wait_task(restore_task)
        self.assertTrue((movie_dead / "movie.strm").exists())
        self.assertTrue((movie_dead / "poster.jpg").exists())
        self.assertTrue((movie_dead / "movie.nfo").exists())

    def test_filesystem_empty_root_is_rejected(self):
        with self.assertRaises(ValueError):
            app.sanitize_check_params({"mode": "filesystem", "root": ""})
        with self.assertRaises(ValueError):
            app.sanitize_check_params({"mode": "filesystem", "root": "   "})

    def test_single_file_delete_keeps_empty_scan_root(self):
        media = self.tmp / "single_root"
        media.mkdir()
        dead = media / "dead.strm"
        dead.write_text(self.url("/gone") + "\n", encoding="utf-8")

        job_id, _ = self.create_job(media, "single-root")
        delete_task = app.TaskState("delete", "delete single file", job_id=job_id)
        app.start_task(
            delete_task,
            app.backup_or_delete,
            job_id,
            ["harmonized"],
            str(self.tmp / "single_root_backups"),
            True,
            {"concurrency": 4, "timeout": 2, "retries": 0, "get_fallback": True, "verify_before_delete": True},
        )
        self.wait_task(delete_task)
        self.assertTrue(media.exists(), "单文件删除不应该自动删除扫描根目录")
        self.assertFalse(dead.exists())

    def test_empty_categories_are_rejected(self):
        with self.assertRaises(ValueError):
            app.selected_categories({"categories": []})
        with self.assertRaises(ValueError):
            app.selected_categories({"categories": ["invalid"]})

    def test_non_ascii_url_is_percent_encoded(self):
        # URL path containing Chinese / brackets / fullwidth comma must be
        # percent-encoded before urllib sends it (otherwise UnicodeEncodeError).
        raw = "http://127.0.0.1:1/proxy/abc/[32]再见，我所爱的旧物们.mkv"
        encoded = app.encode_url_for_request(raw)
        encoded.encode("ascii")  # must be pure ASCII now
        self.assertIn("%5B32%5D", encoded)
        self.assertIn("%E5%86%8D", encoded)  # 再 = U+518D = E5 86 8D
        # already-encoded sequences must not be double-encoded
        already = "http://x/a/%E4%B8%AD/b"
        self.assertEqual(app.encode_url_for_request(already), already)
        # connection failure (port 1 unreachable) must NOT be UnicodeEncodeError
        result = app.check_one_url(raw, timeout=2, retries=0)
        self.assertEqual(result["category"], "suspicious")
        self.assertNotIn("UnicodeEncodeError", result["reason"])

    def test_url_with_spaces_and_brackets_is_encoded(self):
        # Real case: "Fate strange Fake - 09.mkv" — Python's http.client treats
        # ASCII space (and other 0x00-0x20) as "control characters" in URLs.
        raw = "http://127.0.0.1:1/proxy/abc/[Yange] Blue Lock [01].mkv"
        encoded = app.encode_url_for_request(raw)
        encoded.encode("ascii")
        self.assertNotIn(" ", encoded)
        self.assertIn("%20", encoded)
        self.assertIn("%5BYange%5D", encoded)
        result = app.check_one_url(raw, timeout=2, retries=0)
        self.assertEqual(result["category"], "suspicious")  # connect refused
        self.assertNotIn("InvalidURL", result["reason"])
        self.assertNotIn("control characters", result["reason"])

    def test_proxy_5xx_with_not_found_body_classified_as_harmonized(self):
        # Reproduces the user's apiemby.walnut.lat proxy: returns HTTP 500 + body "文件不存在"
        # for resources that have actually been removed. Tool should call it harmonized.
        result = app.check_one_url(self.url("/notfound500"), timeout=2, retries=1, get_fallback=True)
        self.assertEqual(result["category"], "harmonized")
        self.assertIn("文件不存在", result["reason"])

    def test_openlist_5xx_object_not_found_html_body(self):
        # Real-world: openlist.emby10086.xyz returns HTTP 500 with HTML body
        # containing "object not found".
        self.assertTrue(app.is_not_found_body(
            '<!DOCTYPE html><html><body><h1>500 Internal Server Error</h1>'
            '<p>failed link: failed to get file: object not found</p></body></html>'
        ))

    def test_real_5xx_without_not_found_marker_stays_suspicious(self):
        # A genuinely broken server (5xx + non-not-found body) must remain suspicious,
        # so we don't accidentally delete files when the proxy is just down.
        result = app.check_one_url(self.url("/realbroken"), timeout=2, retries=0, get_fallback=True)
        self.assertEqual(result["category"], "suspicious")

    def test_is_not_found_body_helper(self):
        self.assertTrue(app.is_not_found_body("文件不存在"))
        self.assertTrue(app.is_not_found_body("File Not Found"))
        self.assertTrue(app.is_not_found_body("<html>资源已删除</html>"))
        self.assertTrue(app.is_not_found_body("NoSuchKey"))
        self.assertTrue(app.is_not_found_body("404 Not Found"))
        self.assertFalse(app.is_not_found_body(""))
        self.assertFalse(app.is_not_found_body("Internal Server Error"))
        self.assertFalse(app.is_not_found_body("Connection timed out"))

    def test_no_false_harmonization_on_auth_or_db_errors(self):
        # CRITICAL safety: these bodies must NEVER be classified as harmonized.
        # Earlier loose patterns ("does not exist", "has been deleted", "已被删除")
        # would have falsely matched these and risked deleting good files.
        for body in [
            "Session does not exist",
            "User does not exist",
            "Account has been deleted",
            "API key has been removed",
            "Your subscription has been deleted",
            "Database connection lost",
            "Internal Server Error",
            "Bad Gateway",
            "Service Unavailable",
            "评论已被删除",
            "用户已被删除",
            "你的访问已被删除",
            "数据库连接已取消",  # generic "已取消" alone shouldn't match
            "请求已取消",
            "订单已取消",
            "your transaction has been canceled",
        ]:
            self.assertFalse(app.is_not_found_body(body),
                             f"FALSE POSITIVE on: {body!r}")

    def test_cloud_share_canceled_is_harmonized(self):
        # cloud189 proxy: HTTP 500 + body "分享已取消" — file truly gone
        for body in [
            "分享已取消",
            "该分享已取消",
            "分享链接已失效",
            "分享已删除",
            "分享已过期",
            "链接已失效",
            "share has expired",
            "share link expired",
            "share not found",
        ]:
            self.assertTrue(app.is_not_found_body(body),
                            f"FALSE NEGATIVE on: {body!r}")

    def test_huge_body_with_keyword_does_not_match(self):
        # A huge HTML page that happens to contain "file not found" deep inside
        # must NOT match — we cap inspection length.
        chunk = "Lorem ipsum dolor sit amet consectetur adipiscing elit. " * 1024
        body = chunk + "<p>file not found</p>" + chunk  # > 32KB
        self.assertFalse(app.is_not_found_body(body))

    def test_pending_folder_not_classified_as_risk(self):
        # Bug repro: a folder where most STRMs are still unchecked must NOT be
        # reported as "mixed_suspicious". It belongs to "pending".
        # Mostly unchecked, only one normal so far:
        s, l = app.classify_folder(total=12, normal=1, harmonized=0, suspicious=0, unknown=11)
        self.assertEqual(s, "pending")
        # All unchecked:
        s2, _ = app.classify_folder(total=10, normal=0, harmonized=0, suspicious=0, unknown=10)
        self.assertEqual(s2, "pending")
        # Real risk: one suspicious confirmed, even with unknowns
        s3, _ = app.classify_folder(total=12, normal=1, harmonized=0, suspicious=1, unknown=10)
        self.assertEqual(s3, "mixed_suspicious")
        # Fully checked, all normal -> normal
        s4, _ = app.classify_folder(total=5, normal=5, harmonized=0, suspicious=0, unknown=0)
        self.assertEqual(s4, "normal")
        # Harmonized + unknown -> partial_harmonized (not yet deletable, but not pending either)
        s5, _ = app.classify_folder(total=5, normal=0, harmonized=2, suspicious=0, unknown=3)
        self.assertEqual(s5, "partial_harmonized")
        # All checked + all harmonized -> all_harmonized (deletable candidate)
        s6, _ = app.classify_folder(total=3, normal=0, harmonized=3, suspicious=0, unknown=0)
        self.assertEqual(s6, "all_harmonized")
        # All checked, only suspicious -> suspicious_only
        s7, _ = app.classify_folder(total=3, normal=0, harmonized=0, suspicious=3, unknown=0)
        self.assertEqual(s7, "suspicious_only")
        # Empty
        s8, _ = app.classify_folder(total=0, normal=0, harmonized=0, suspicious=0, unknown=0)
        self.assertEqual(s8, "empty")

    def test_running_tasks_are_listed(self):
        # Lets the page resume polling after a refresh.
        media = self.tmp / "active"
        media.mkdir()
        (media / "a.strm").write_text(self.url("/ok"), encoding="utf-8")
        params = {"mode": "filesystem", "name": "active", "root": str(media), "concurrency": 4, "timeout": 2, "retries": 0}
        job_id = app.create_job_manifest(params)
        task = app.TaskState("check", "x", job_id=job_id, task_id=job_id)
        with app.TASKS_LOCK:
            app.TASKS[task.id] = task
        try:
            task.status = "running"
            with app.TASKS_LOCK:
                active = [t for t in app.TASKS.values() if t.status in app.RUNNING_STATUSES]
            self.assertTrue(any(t.id == task.id for t in active))
            task.status = "completed"
            with app.TASKS_LOCK:
                active2 = [t for t in app.TASKS.values() if t.status in app.RUNNING_STATUSES]
            self.assertFalse(any(t.id == task.id for t in active2))
        finally:
            with app.TASKS_LOCK:
                app.TASKS.pop(task.id, None)


if __name__ == "__main__":
    unittest.main(verbosity=2)
