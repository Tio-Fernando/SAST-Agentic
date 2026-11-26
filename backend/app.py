import datetime
import json
import os
import re
import shutil
import sqlite3
import threading
import urllib.error
import urllib.request
import uuid
import zipfile
from flask import Flask, jsonify, request
from flask_cors import CORS
from ai_agent import analyze_code_with_ai

app = Flask(__name__)
CORS(app)

UPLOAD_FOLDER = 'uploads'
DB_PATH = 'sast_agentic.db'
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

ALLOWED_EXTENSIONS = {'zip'}

IGNORED_DIRS = {
    'node_modules',
    'vendor',
    '.git',
    'storage',
    'public/storage',
    'tests',
    'bootstrap/cache',
    '__pycache__',
    '.idea',
    '.vscode'
}

IGNORED_EXTENSIONS = {
    '.png', '.jpg', '.jpeg', '.gif', '.bmp', '.svg',
    '.ico', '.pdf', '.doc', '.docx', '.xls', '.xlsx',
    '.ppt', '.pptx', '.mp3', '.mp4', '.avi', '.mov',
    '.wmv', '.flv', '.mkv', '.zip', '.rar', '.7z',
    '.tar.gz', '.tar.bz2', '.webp', '.gz', '.tar',
    '.woff', '.woff2', '.eot', '.ttf', '.otf',
    '.lock', '.log', '.tmp', '.bak',
}

TARGET_EXTENSIONS = ('.php', '.js', '.html', '.css', '.py', '.java', '.c', '.cpp')
MAX_CODE_PAYLOAD_CHARS = 60000

jobs = {}
jobs_lock = threading.Lock()
db_lock = threading.Lock()


def get_db_connection():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with db_lock:
        conn = get_db_connection()
        try:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS scan_history(
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    job_id TEXT UNIQUE NOT NULL,
                    target TEXT NOT NULL,
                    scanned_files INTEGER DEFAULT 0,
                    status TEXT NOT NULL,
                    deploy_gate TEXT DEFAULT 'UNKNOWN',
                    commit_json TEXT,
                    message TEXT,
                    report TEXT,
                    created_at TEXT NOT NULL,
                    completed_at TEXT
                )
            """)
            existing_cols = {
                row["name"] for row in conn.execute("PRAGMA table_info(scan_history)").fetchall()
            }
            if "deploy_gate" not in existing_cols:
                conn.execute("ALTER TABLE scan_history ADD COLUMN deploy_gate TEXT DEFAULT 'UNKNOWN'")
            if "commit_json" not in existing_cols:
                conn.execute("ALTER TABLE scan_history ADD COLUMN commit_json TEXT")
            conn.commit()
        finally:
            conn.close()


def save_or_update_history(
    job_id,
    target,
    status,
    message,
    report=None,
    scanned_files=0,
    completed_at=None,
    deploy_gate="UNKNOWN",
    commit_meta=None
):
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    commit_str = json.dumps(commit_meta) if commit_meta is not None else None
    with db_lock:
        conn = get_db_connection()
        try:
            existing = conn.execute(
                "SELECT job_id FROM scan_history WHERE job_id = ?",
                (job_id,)
            ).fetchone()

            if existing is None:
                conn.execute("""
                    INSERT INTO scan_history (
                        job_id, target, scanned_files, status, deploy_gate, commit_json, message, report, created_at, completed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (job_id, target, scanned_files, status, deploy_gate, commit_str, message, report, now_str, completed_at))
            else:
                conn.execute("""
                    UPDATE scan_history
                    SET status = ?,
                        deploy_gate = COALESCE(?, deploy_gate),
                        commit_json = COALESCE(?, commit_json),
                        message = ?,
                        report = COALESCE(?, report),
                        completed_at = COALESCE(?, completed_at)
                    WHERE job_id = ?
                """, (status, deploy_gate, commit_str, message, report, completed_at, job_id))

            conn.commit()
        finally:
            conn.close()


def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


def should_ignore(relative_path):
    path_parts = os.path.normpath(relative_path).split(os.sep)
    for part in path_parts:
        if part in IGNORED_DIRS:
            return True
    _, ext = os.path.splitext(relative_path)
    if ext.lower() in IGNORED_EXTENSIONS:
        return True
    return False


def parse_github_repo_url(repo_url):
    if not isinstance(repo_url, str) or not repo_url.strip():
        return None, None

    cleaned = repo_url.strip()
    match = re.match(
        r'^https?://(?:www\.)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$',
        cleaned,
        re.IGNORECASE
    )
    if not match:
        return None, None

    return match.group(1), match.group(2)


def github_api_request(url, binary=False):
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "SAST-Agentic-CICD-Gate",
    }
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=25) as resp:
        raw_data = resp.read()
        if binary:
            return raw_data
        return json.loads(raw_data.decode("utf-8", errors="replace"))


def fetch_latest_github_commit(owner, repo, branch):
    candidate_branches = [branch]
    if branch == "main":
        candidate_branches.append("master")

    last_error = None
    for br in candidate_branches:
        api_url = f"https://api.github.com/repos/{owner}/{repo}/commits/{br}"
        try:
            data = github_api_request(api_url, binary=False)
            commit_info = data.get("commit", {})
            author_info = commit_info.get("author", {})
            sha_full = data.get("sha", "")
            return {
                "branch": br,
                "sha": sha_full,
                "short_sha": sha_full[:7] if sha_full else "latest",
                "message": (commit_info.get("message") or "").splitlines()[0] if commit_info.get("message") else "-",
                "author": author_info.get("name") or (data.get("author") or {}).get("login") or "unknown",
                "date": author_info.get("date") or "",
                "html_url": data.get("html_url") or f"https://github.com/{owner}/{repo}/commit/{sha_full}",
            }
        except urllib.error.HTTPError as e:
            last_error = e
            if e.code == 404:
                continue
            raise

    if last_error:
        raise last_error
    raise RuntimeError("Commit terakhir tidak ditemukan.")


def collect_code_from_directory(base_dir):
    scanned_code_summary = ""
    scanned_files_count = 0

    for root, dirs, files in os.walk(base_dir):
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
        for f in files:
            file_full_path = os.path.join(root, f)
            relative_path = os.path.relpath(file_full_path, base_dir)
            if should_ignore(relative_path):
                continue
            if not f.endswith(TARGET_EXTENSIONS):
                continue
            try:
                with open(file_full_path, 'r', encoding='utf-8', errors='ignore') as code_file:
                    content = code_file.read()
                    scanned_code_summary += f"\n\n--- FILE: {relative_path} ---\n{content}"
                    scanned_files_count += 1
            except Exception:
                pass

    return scanned_code_summary, scanned_files_count


def evaluate_deployment_gate(report_text, commit_meta=None):
    text = str(report_text or "")
    has_critical = bool(re.search(r'\bcritical\b', text, re.IGNORECASE))
    has_high = bool(re.search(r'\bhigh\b', text, re.IGNORECASE))
    has_medium = bool(re.search(r'\bmedium\b', text, re.IGNORECASE))
    has_low = bool(re.search(r'\blow\b', text, re.IGNORECASE))
    has_vulnerable_keyword = bool(
        re.search(
            r'\b(rentan|vulnerable|vulnerability|exploit|rce|sqli|sql injection|xss|csrf|ssrf|idor|auth bypass)\b',
            text,
            re.IGNORECASE
        )
    )

    commit_label = ""
    if commit_meta:
        commit_label = f" pada commit {commit_meta.get('short_sha', 'latest')} ({commit_meta.get('branch', 'main')})"

    if has_critical or has_high:
        return {
            "gate": "BLOCK",
            "should_block_deploy": True,
            "severity_detected": {
                "critical": has_critical,
                "high": has_high,
                "medium": has_medium,
                "low": has_low,
            },
            "warning_message": (
                f"PERINGATAN KERAS PRE-DEPLOY: Terdeteksi celah berisiko tinggi/kritis{commit_label}. "
                f"Segera ganti atau perbaiki kode sebelum deploy ke produksi!"
            ),
        }

    if has_medium or has_vulnerable_keyword:
        return {
            "gate": "WARN",
            "should_block_deploy": False,
            "severity_detected": {
                "critical": has_critical,
                "high": has_high,
                "medium": has_medium,
                "low": has_low,
            },
            "warning_message": (
                f"PERINGATAN PRE-DEPLOY: Ditemukan potensi celah keamanan{commit_label}. "
                f"Tinjau dan perbaiki kode berisiko sebelum melanjutkan deploy ke produksi."
            ),
        }

    return {
        "gate": "PASS",
        "should_block_deploy": False,
        "severity_detected": {
            "critical": has_critical,
            "high": has_high,
            "medium": has_medium,
            "low": has_low,
        },
        "warning_message": (
            f"GATE PASSED: Tidak ditemukan celah kritis/tinggi{commit_label}. "
            f"Kode siap untuk proses deploy lanjutan."
        ),
    }


def run_ai_analysis_job(job_id, code_payload):
    try:
        with jobs_lock:
            jobs[job_id]["status"] = "processing"
            jobs[job_id]["message"] = "AI sedang menganalisis struktur dan kerentanan kode, mohon tunggu..."
            target_name = jobs[job_id]["target"]
            commit_meta = jobs[job_id].get("commit")

        save_or_update_history(
            job_id=job_id,
            target=target_name,
            status="processing",
            message="AI sedang menganalisis struktur dan kerentanan kode, mohon tunggu...",
            commit_meta=commit_meta
        )

        report = analyze_code_with_ai(code_payload)
        report_str = str(report)
        gate_result = evaluate_deployment_gate(report_str, commit_meta)
        gate_status = gate_result["gate"]
        done_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        done_msg = (
            f"Analisis selesai [Gate: {gate_status}]. {gate_result['warning_message']}"
            if commit_meta
            else "Analisis kerentanan selesai."
        )

        with jobs_lock:
            jobs[job_id]["status"] = "completed"
            jobs[job_id]["deploy_gate"] = gate_status
            jobs[job_id]["gate_info"] = gate_result
            jobs[job_id]["message"] = done_msg
            jobs[job_id]["report"] = report_str

        save_or_update_history(
            job_id=job_id,
            target=target_name,
            status="completed",
            message=done_msg,
            report=report_str,
            completed_at=done_at,
            deploy_gate=gate_status,
            commit_meta=commit_meta
        )
    except Exception as e:
        err_msg = f"Terjadi kesalahan saat menganalisis kode: {str(e)}"
        done_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        with jobs_lock:
            jobs[job_id]["status"] = "failed"
            jobs[job_id]["message"] = err_msg
            target_name = jobs[job_id].get("target", "unknown")
            commit_meta = jobs[job_id].get("commit")

        save_or_update_history(
            job_id=job_id,
            target=target_name,
            status="failed",
            message=err_msg,
            completed_at=done_at,
            deploy_gate="ERROR",
            commit_meta=commit_meta
        )


@app.route('/api/analyze/github', methods=['POST'])
def analyze_github_repo():
    payload = request.get_json(silent=True) or {}
    repo_url = payload.get("repo_url", "")
    requested_branch = (payload.get("branch") or "main").strip() or "main"

    owner, repo = parse_github_repo_url(repo_url)
    if not owner or not repo:
        return jsonify({"error": "URL repositori GitHub tidak valid. Gunakan format https://github.com/owner/repo"}), 400

    try:
        commit_meta = fetch_latest_github_commit(owner, repo, requested_branch)
        ref_for_archive = commit_meta["sha"] or commit_meta["branch"]
        zipball_url = f"https://api.github.com/repos/{owner}/{repo}/zipball/{ref_for_archive}"
        zip_bytes = github_api_request(zipball_url, binary=True)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return jsonify({
                "error": f"Repositori {owner}/{repo} atau branch '{requested_branch}' tidak ditemukan / bersifat privat."
            }), 404
        if e.code == 403:
            return jsonify({
                "error": "Akses GitHub API dibatasi (rate limit). Coba lagi nanti atau set GITHUB_TOKEN."
            }), 429
        return jsonify({"error": f"Gagal menghubungi GitHub API (HTTP {e.code})."}), 502
    except Exception as e:
        return jsonify({"error": f"Gagal mengambil data commit/repositori GitHub: {str(e)}"}), 502

    job_id = str(uuid.uuid4())
    work_dir = os.path.join(app.config['UPLOAD_FOLDER'], f"gh_{job_id}")
    zip_path = os.path.join(work_dir, "repo.zip")
    extract_dir = os.path.join(work_dir, "extracted")
    os.makedirs(extract_dir, exist_ok=True)

    try:
        with open(zip_path, "wb") as f:
            f.write(zip_bytes)
        with zipfile.ZipFile(zip_path, "r") as zip_ref:
            zip_ref.extractall(extract_dir)
    except Exception as e:
        shutil.rmtree(work_dir, ignore_errors=True)
        return jsonify({"error": f"Gagal mengekstrak arsip repositori GitHub: {str(e)}"}), 500

    scanned_code_summary, scanned_files_count = collect_code_from_directory(extract_dir)
    shutil.rmtree(work_dir, ignore_errors=True)

    if not scanned_code_summary.strip():
        return jsonify({"error": "Tidak ditemukan file source code yang didukung pada commit terakhir repositori!"}), 400

    commit_header = (
        f"[GITHUB CI/CD COMMIT CHECK]\n"
        f"Repository : {owner}/{repo}\n"
        f"Branch     : {commit_meta['branch']}\n"
        f"Commit SHA : {commit_meta['short_sha']} ({commit_meta['sha']})\n"
        f"Author     : {commit_meta['author']}\n"
        f"Message    : {commit_meta['message']}\n"
        f"Date       : {commit_meta['date']}\n"
        f"URL        : {commit_meta['html_url']}\n"
    )

    combined_payload = commit_header + scanned_code_summary
    if len(combined_payload) > MAX_CODE_PAYLOAD_CHARS:
        combined_payload = combined_payload[:MAX_CODE_PAYLOAD_CHARS] + "\n\n[Output terpotong karena terlalu panjang]"

    target_label = f"{owner}/{repo}@{commit_meta['branch']} ({commit_meta['short_sha']})"
    queued_msg = (
        f"Commit terakhir {commit_meta['short_sha']} ({commit_meta['branch']}) diambil. "
        f"Analisis keamanan masuk antrean..."
    )

    with jobs_lock:
        jobs[job_id] = {
            "job_id": job_id,
            "target": target_label,
            "scanned_files": scanned_files_count,
            "status": "queued",
            "deploy_gate": "PENDING",
            "message": queued_msg,
            "report": None,
            "commit": commit_meta,
        }

    save_or_update_history(
        job_id=job_id,
        target=target_label,
        status="queued",
        message=queued_msg,
        scanned_files=scanned_files_count,
        deploy_gate="PENDING",
        commit_meta=commit_meta
    )

    threading.Thread(
        target=run_ai_analysis_job,
        args=(job_id, combined_payload),
        daemon=True
    ).start()

    return jsonify({
        "status": "queued",
        "job_id": job_id,
        "commit": commit_meta,
        "message": queued_msg
    }), 202


@app.route('/api/analyze', methods=['POST'])
def analyze_code():
    job_id = str(uuid.uuid4())

    if 'file' not in request.files:
        if request.is_json:
            data = request.get_json()
            source_code = data.get("code", "")
            if not source_code:
                return jsonify({"error": "Source code atau File ZIP tidak boleh kosong"}), 400

            queued_msg = "Analisis kode telah dimasukkan ke dalam antrean. Silahkan periksa statusnya nanti."
            with jobs_lock:
                jobs[job_id] = {
                    "job_id": job_id,
                    "target": "source_code",
                    "status": "pending",
                    "deploy_gate": "PENDING",
                    "message": queued_msg,
                    "report": None
                }

            save_or_update_history(
                job_id=job_id,
                target="source_code",
                status="pending",
                message=queued_msg,
                scanned_files=0,
                deploy_gate="PENDING"
            )

            threading.Thread(
                target=run_ai_analysis_job,
                args=(job_id, source_code),
                daemon=True
            ).start()

            return jsonify({
                "status": "queued",
                "job_id": job_id,
                "message": queued_msg
            }), 202

        return jsonify({"error": "Tidak ada file ZIP yang diunggah"}), 400

    file = request.files['file']

    if file.filename == '':
        return jsonify({"error": "Nama file tidak valid"}), 400

    if file and allowed_file(file.filename):
        filename = file.filename
        zip_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(zip_path)

        extract_dir = os.path.join(app.config['UPLOAD_FOLDER'], filename.rsplit('.', 1)[0])
        os.makedirs(extract_dir, exist_ok=True)

        try:
            with zipfile.ZipFile(zip_path, 'r') as zip_ref:
                zip_ref.extractall(extract_dir)
        except Exception as e:
            return jsonify({"error": f"Gagal mengekstrak file ZIP: {str(e)}"}), 500

        scanned_code_summary, scanned_files_count = collect_code_from_directory(extract_dir)

        if not scanned_code_summary.strip():
            return jsonify({"error": "Tidak ditemukan file source code yang didukung di dalam ZIP!"}), 400

        if len(scanned_code_summary) > MAX_CODE_PAYLOAD_CHARS:
            scanned_code_summary = scanned_code_summary[:MAX_CODE_PAYLOAD_CHARS] + "\n\n[Output terpotong karena terlalu panjang]"

        queued_msg = "Analisis kode telah dimasukkan ke dalam antrean. Silahkan periksa statusnya nanti."
        with jobs_lock:
            jobs[job_id] = {
                "job_id": job_id,
                "target": filename,
                "scanned_files": scanned_files_count,
                "status": "queued",
                "deploy_gate": "PENDING",
                "message": queued_msg,
                "report": None
            }

        save_or_update_history(
            job_id=job_id,
            target=filename,
            status="queued",
            message=queued_msg,
            scanned_files=scanned_files_count,
            deploy_gate="PENDING"
        )

        threading.Thread(
            target=run_ai_analysis_job,
            args=(job_id, scanned_code_summary),
            daemon=True
        ).start()

        return jsonify({
            "status": "queued",
            "job_id": job_id,
            "message": queued_msg
        }), 202

    return jsonify({"error": "Format file tidak didukung. Harap unggah file ZIP."}), 400


def _hydrate_row_gate_and_commit(row_dict):
    commit_meta = None
    raw_commit = row_dict.get("commit_json")
    if raw_commit:
        try:
            commit_meta = json.loads(raw_commit)
        except Exception:
            commit_meta = None

    report_text = row_dict.get("report")
    gate_info = evaluate_deployment_gate(report_text, commit_meta) if report_text else None
    row_dict["commit"] = commit_meta
    row_dict["gate_info"] = gate_info
    if gate_info and (not row_dict.get("deploy_gate") or row_dict.get("deploy_gate") in ("UNKNOWN", "PENDING")):
        row_dict["deploy_gate"] = gate_info["gate"]
    return row_dict


@app.route('/api/status/<job_id>', methods=['GET'])
def get_job_status(job_id):
    with jobs_lock:
        job = jobs.get(job_id)

    if job:
        payload = dict(job)
        if payload.get("report") and not payload.get("gate_info"):
            payload["gate_info"] = evaluate_deployment_gate(payload["report"], payload.get("commit"))
        return jsonify(payload), 200

    with db_lock:
        conn = get_db_connection()
        try:
            row = conn.execute(
                "SELECT job_id, target, scanned_files, status, deploy_gate, commit_json, message, report, created_at, completed_at FROM scan_history WHERE job_id = ?",
                (job_id,)
            ).fetchone()
        finally:
            conn.close()

    if not row:
        return jsonify({"error": "Job ID tidak ditemukan"}), 404

    return jsonify(_hydrate_row_gate_and_commit(dict(row))), 200


@app.route('/api/history', methods=['GET'])
def get_scan_history():
    with db_lock:
        conn = get_db_connection()
        try:
            rows = conn.execute("""
                SELECT job_id, target, scanned_files, status, deploy_gate, commit_json, message, created_at, completed_at
                FROM scan_history
                ORDER BY id DESC
                LIMIT 30
            """).fetchall()
        finally:
            conn.close()

    return jsonify({"history": [_hydrate_row_gate_and_commit(dict(r)) for r in rows]}), 200


@app.route('/api/history/<job_id>', methods=['GET'])
def get_history_detail(job_id):
    with db_lock:
        conn = get_db_connection()
        try:
            row = conn.execute("""
                SELECT job_id, target, scanned_files, status, deploy_gate, commit_json, message, report, created_at, completed_at
                FROM scan_history
                WHERE job_id = ?
            """, (job_id,)).fetchone()
        finally:
            conn.close()

    if not row:
        return jsonify({"error": "Riwayat tidak ditemukan"}), 404

    return jsonify(_hydrate_row_gate_and_commit(dict(row))), 200


@app.route('/api/history/<job_id>', methods=['DELETE'])
def delete_history_item(job_id):
    with db_lock:
        conn = get_db_connection()
        try:
            cursor = conn.execute(
                "DELETE FROM scan_history WHERE job_id = ?",
                (job_id,)
            )
            conn.commit()
            deleted_count = cursor.rowcount
        finally:
            conn.close()

    with jobs_lock:
        jobs.pop(job_id, None)

    if deleted_count == 0:
        return jsonify({"error": "Riwayat tidak ditemukan"}), 404

    return jsonify({"message": "Riwayat berhasil dihapus", "job_id": job_id}), 200


@app.route('/api/history', methods=['GET', 'DELETE'])
def clear_all_history():
    with db_lock:
        conn = get_db_connection()
        try:
            conn.execute("DELETE FROM scan_history")
            conn.commit()
        finally:
            conn.close()

    with jobs_lock:
        jobs.clear()

    return jsonify({"message": "Semua riwayat pemindaian berhasil dihapus"}), 200


init_db()

if __name__ == '__main__':
    app.run(debug=True, port=5000)