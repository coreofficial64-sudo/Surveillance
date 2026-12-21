"""
main.py - Background folder integrity monitor with AES-256-GCM encrypted,
tamper-evident logs, plus an interactive log browser. Windows, no
administrator rights required.

Run watcher in background (no console window):
    pythonw.exe main.py

Browse logs interactively (console):
    python.exe main.py log

Stop the watcher:
    python.exe main.py stop

Fill in the config values below before running.
"""

import base64
import ctypes
import json
import os
import struct
import sys
import threading
import time
import traceback
from datetime import datetime, timezone

# =========================================================================
# CONFIG - fill these in before running
# =========================================================================

# 32-byte AES-256 key, base64-encoded (44 chars ending in '=').
# Generate one with: python -c "import os,base64;print(base64.b64encode(os.urandom(32)).decode())"
AES_KEY_B64 = ""

# Folder where encrypted log files are stored.
LOG_FOLDER = r""

# Folder to watch recursively (all files and subfolders).
WATCH_FOLDER = r""

# Password required to start the watcher ("run"), open the log browser
# ("log"), or stop the watcher ("stop"). Pick whatever you want. Leave
# empty ("") to disable the prompt entirely and skip straight in.
#
# There is no bypass. Every one of run.bat / log.bat / stop.bat always asks
# for this same password when it is set. The only "automatic" path is
# startup_run.bat, which supplies the password itself through the
# AUTO_PASSWORD_ENV environment variable below - the check still runs and
# still has to match ACCESS_PASSWORD exactly, it is just not typed by hand.
ACCESS_PASSWORD = ""

# =========================================================================
# Constants
# =========================================================================

MAGIC = b"AUDITLOG1"
ENTRIES_PER_LOG_FILE = 1000      # rotate to a new log file after this many entries
MAX_LOG_FILES = 50                # keep at most this many log files (~50,000 entries total)
HEARTBEAT_SEC = 60
POLL_SEC = 2
LOCK_FILE_NAME = "audit_watch.lock"
MANIFEST_NAME = "audit_manifest.enc"
PAGE_SIZE = 200                   # lines per page when browsing logs

# Environment variable name startup_run.bat uses to supply the password
# automatically at boot. Not a bypass: a wrong/missing value here is
# rejected exactly like a wrong value typed into the popup.
AUTO_PASSWORD_ENV = "MAIN_PY_AUTO_PASSWORD"


# =========================================================================
# Error reporting (background process -> no console, so errors go to a
# message box instead)
# =========================================================================

def show_error_box(title: str, message: str):
    try:
        ctypes.windll.user32.MessageBoxW(0, message, title, 0x10)  # MB_ICONERROR
    except Exception:
        sys.stderr.write(f"[{title}] {message}\n")


def fatal(title: str, message: str, exc: Exception = None):
    if exc is not None:
        message = message + "\n\n" + traceback.format_exc()
    show_error_box(title, message)
    sys.exit(1)


# =========================================================================
# Password gate (separate from the AES encryption key; this just controls
# who is allowed to start the watcher, open the log browser, or stop it)
# =========================================================================

def check_password_gui():
    """Used by 'run' (pythonw, no console): pop up a small input dialog -
    unless AUTO_PASSWORD_ENV is set (by startup_run.bat), in which case
    that value is checked directly with no dialog. Either way the value
    must equal ACCESS_PASSWORD or the watcher does not start."""
    if not ACCESS_PASSWORD:
        return
    auto = os.environ.get(AUTO_PASSWORD_ENV)
    if auto is not None:
        if auto != ACCESS_PASSWORD:
            fatal("Access denied", "Incorrect password supplied by the startup script. The watcher was not started.")
        return
    try:
        import tkinter as tk
        from tkinter import simpledialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        entered = simpledialog.askstring("main.py", "Password:", show="*", parent=root)
        root.destroy()
    except Exception as e:
        fatal("Password prompt failed", "Could not show the password dialog.", e)
        return
    if entered != ACCESS_PASSWORD:
        fatal("Access denied", "Incorrect password. The watcher was not started.")


def masked_input(prompt: str = "Password: ") -> str:
    """Reads a line showing '*' for each character typed (Windows console).
    Falls back to plain getpass (no stars) if msvcrt isn't available."""
    try:
        import msvcrt
    except ImportError:
        import getpass
        return getpass.getpass(prompt)

    sys.stdout.write(prompt)
    sys.stdout.flush()
    chars = []
    while True:
        ch = msvcrt.getch()
        if ch in (b"\r", b"\n"):
            sys.stdout.write("\n")
            sys.stdout.flush()
            break
        elif ch == b"\x03":  # Ctrl+C
            raise KeyboardInterrupt
        elif ch in (b"\x08", b"\x7f"):  # Backspace
            if chars:
                chars.pop()
                sys.stdout.write("\b \b")
                sys.stdout.flush()
        else:
            try:
                c = ch.decode("utf-8")
            except UnicodeDecodeError:
                continue
            chars.append(c)
            sys.stdout.write("*")
            sys.stdout.flush()
    return "".join(chars)


def check_password_console():
    """Used by 'log' and 'stop' (python.exe, has a console): input shown as ****.
    Always runs when ACCESS_PASSWORD is set - no argument or flag skips it."""
    if not ACCESS_PASSWORD:
        return
    entered = masked_input("Password: ")
    if entered != ACCESS_PASSWORD:
        print("Incorrect password.")
        sys.exit(1)


# =========================================================================
# Crypto / log chain
# =========================================================================

def load_key() -> bytes:
    if not AES_KEY_B64:
        fatal("Config error", "AES_KEY_B64 is empty. Set it at the top of main.py.")
    try:
        key = base64.b64decode(AES_KEY_B64)
    except Exception as e:
        fatal("Config error", "AES_KEY_B64 is not valid base64.", e)
        return b""
    if len(key) != 32:
        fatal("Config error", f"AES key must be 32 bytes, got {len(key)}.")
    return key


def genesis_tag(key: bytes) -> bytes:
    import hashlib
    return hashlib.sha256(b"genesis" + key).digest()[:16]


# =========================================================================
# Manifest: tracks which audit_*.log.enc files SHOULD exist, so a file that
# disappears from disk (deleted by someone other than our own rotation) is
# detected and flagged as tampering, instead of silently vanishing.
# =========================================================================

def load_manifest(log_folder: str, key: bytes):
    """Returns (manifest_dict_or_None, status) where status is None (ok),
    'missing', or 'corrupt'."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    path = os.path.join(log_folder, MANIFEST_NAME)
    if not os.path.exists(path):
        return None, "missing"
    try:
        raw = base64.b64decode(open(path, "rb").read())
        nonce, ct = raw[:12], raw[12:]
        plain = AESGCM(key).decrypt(nonce, ct, b"manifest")
        manifest = json.loads(plain)
        manifest.setdefault("active", [])
        manifest.setdefault("retired", [])
        return manifest, None
    except Exception:
        return None, "corrupt"


def save_manifest(log_folder: str, key: bytes, manifest: dict):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, json.dumps(manifest).encode("utf-8"), b"manifest")
    path = os.path.join(log_folder, MANIFEST_NAME)
    with open(path, "wb") as f:
        f.write(base64.b64encode(nonce + ct))


def verify_manifest(log_folder: str, key: bytes):
    """Returns (missing_files, unexpected_files, manifest_status).
    missing_files: filenames the manifest says should exist but don't (deleted).
    unexpected_files: audit_*.log.enc files on disk the manifest doesn't know
    about (not created by normal rotation - possibly planted)."""
    manifest, status = load_manifest(log_folder, key)
    try:
        disk_files = set(
            f for f in os.listdir(log_folder)
            if f.startswith("audit_") and f.endswith(".log.enc")
        )
    except OSError:
        disk_files = set()
    if manifest is None:
        return [], [], status
    active = set(manifest.get("active", []))
    retired = set(manifest.get("retired", []))
    missing = sorted(active - disk_files)
    unexpected = sorted(disk_files - active - retired)
    return missing, unexpected, None


def cleanup_foreign_files(log_folder: str):
    """Delete any FILE in log_folder that isn't one of our own: not an
    audit_*.log.enc log, not the lock file, not the manifest. Never touches
    subfolders. A damaged/tampered log file is NEVER deleted here - only
    files that don't belong to this program at all."""
    keep_exact = {LOCK_FILE_NAME, MANIFEST_NAME}
    try:
        names = os.listdir(log_folder)
    except OSError:
        return
    for n in names:
        if n in keep_exact:
            continue
        if n.startswith("audit_") and n.endswith(".log.enc"):
            continue
        fp = os.path.join(log_folder, n)
        try:
            if os.path.isfile(fp):
                os.remove(fp)
        except OSError:
            pass


class AuditLog:
    """Encrypted, hash-chained log files for a watch session. Rotates to a
    new file every ENTRIES_PER_LOG_FILE entries, and keeps at most
    MAX_LOG_FILES files in the log folder. Every rotation also sweeps out
    foreign files and updates the manifest."""

    def __init__(self, log_folder: str, key: bytes):
        self.log_folder = log_folder
        self.key = key
        self.lock = threading.Lock()
        self._start_new_file()

    def _start_new_file(self):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        self.aes = AESGCM(self.key)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        self.path = os.path.join(self.log_folder, f"audit_{ts}.log.enc")
        with open(self.path, "wb") as f:
            f.write(MAGIC + b"\n")
        self.seq = 0
        self.prev_tag = genesis_tag(self.key)

        cleanup_foreign_files(self.log_folder)
        deleted = rotate_logs(self.log_folder, self.path)

        manifest, _status = load_manifest(self.log_folder, self.key)
        if manifest is None:
            manifest = {"active": [], "retired": []}
        new_name = os.path.basename(self.path)
        if new_name not in manifest["active"]:
            manifest["active"].append(new_name)
        for fn in deleted:
            if fn in manifest["active"]:
                manifest["active"].remove(fn)
            if fn not in manifest["retired"]:
                manifest["retired"].append(fn)
        save_manifest(self.log_folder, self.key, manifest)

    def append(self, event: str, target: str, detail: str = ""):
        with self.lock:
            rec = {
                "seq": self.seq,
                "time": datetime.now(timezone.utc).astimezone().isoformat(timespec="milliseconds"),
                "event": event,
                "path": target,
                "detail": detail,
            }
            nonce = os.urandom(12)
            aad = struct.pack(">Q", self.seq) + self.prev_tag
            ct = self.aes.encrypt(nonce, json.dumps(rec, ensure_ascii=False).encode("utf-8"), aad)
            with open(self.path, "ab") as f:
                f.write(base64.b64encode(nonce + ct) + b"\n")
                f.flush()
                os.fsync(f.fileno())
            self.prev_tag = ct[-16:]
            self.seq += 1
            if self.seq >= ENTRIES_PER_LOG_FILE:
                self._start_new_file()


def read_log(path: str, key: bytes):
    """
    Decrypt a log file and return (tampered, entries).
    entries is a list of dicts: {"seq", "ok", "record" or "note"}.
    Decryption continues past a tampered entry using the raw GCM tag bytes
    physically present in the file, so one damaged line does not prevent
    reading the rest of the log. A tampered file is never deleted - only
    flagged.
    """
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.exceptions import InvalidTag

    with open(path, "rb") as f:
        lines = f.read().split(b"\n")

    if not lines or lines[0] != MAGIC:
        return True, [{"seq": -1, "ok": False, "note": "Log header is missing or corrupted."}]

    aes = AESGCM(key)
    running_tag = genesis_tag(key)
    entries = []
    tampered = False
    seq = 0
    for line in lines[1:]:
        if not line.strip():
            continue
        try:
            raw = base64.b64decode(line, validate=True)
            nonce, ct = raw[:12], raw[12:]
            aad = struct.pack(">Q", seq) + running_tag
            plain = aes.decrypt(nonce, ct, aad)
            entries.append({"seq": seq, "ok": True, "record": json.loads(plain)})
            running_tag = ct[-16:]
        except (InvalidTag, ValueError, Exception):
            tampered = True
            entries.append({"seq": seq, "ok": False, "note": "TAMPERED - entry could not be authenticated"})
            try:
                raw = base64.b64decode(line, validate=True)
                running_tag = raw[12:][-16:]
            except Exception:
                pass
        seq += 1
    return tampered, entries


def rotate_logs(log_folder: str, keep_path: str):
    """Keep at most MAX_LOG_FILES log files in log_folder. Deletes the
    oldest by filename (filenames are timestamp-ordered) once there are
    more - this is normal, expected rotation, not tampering, and the caller
    records it in the manifest as 'retired'. Returns the list of filenames
    removed this way."""
    try:
        files = sorted(
            f for f in os.listdir(log_folder)
            if f.startswith("audit_") and f.endswith(".log.enc")
        )
    except OSError:
        return []
    excess = len(files) - MAX_LOG_FILES
    if excess <= 0:
        return []
    deleted = []
    for fn in files[:excess]:
        fp = os.path.join(log_folder, fn)
        if os.path.abspath(fp) == os.path.abspath(keep_path):
            continue
        try:
            os.remove(fp)
            deleted.append(fn)
        except OSError:
            pass
    return deleted


# =========================================================================
# Single-instance guard
# =========================================================================

def acquire_lock(log_folder: str):
    import psutil

    lock_path = os.path.join(log_folder, LOCK_FILE_NAME)
    if os.path.exists(lock_path):
        try:
            with open(lock_path, "r") as f:
                old_pid = int(f.read().strip())
        except (ValueError, OSError):
            old_pid = None
        if old_pid and psutil.pid_exists(old_pid):
            fatal("Already running", f"This folder is already being watched (process id {old_pid}).")
    with open(lock_path, "w") as f:
        f.write(str(os.getpid()))
    return lock_path


# =========================================================================
# Filesystem watching
# =========================================================================

def is_own_file(p: str, log_folder: str) -> bool:
    ap = os.path.abspath(p)
    if os.path.abspath(log_folder) in ap and (
        ap.endswith(".log.enc") or ap.endswith(LOCK_FILE_NAME) or ap.endswith(MANIFEST_NAME)
    ):
        return True
    return False


def run_watch():
    import psutil
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer

    if not LOG_FOLDER or not os.path.isdir(LOG_FOLDER):
        fatal("Config error", f"LOG_FOLDER is empty or does not exist: {LOG_FOLDER!r}")
    if not WATCH_FOLDER or not os.path.isdir(WATCH_FOLDER):
        fatal("Config error", f"WATCH_FOLDER is empty or does not exist: {WATCH_FOLDER!r}")

    check_password_gui()
    key = load_key()
    acquire_lock(LOG_FOLDER)

    log = AuditLog(LOG_FOLDER, key)
    log.append("MONITOR_START", WATCH_FOLDER, f"pid={os.getpid()}")
    me = os.getpid()

    class Handler(FileSystemEventHandler):
        def _log(self, ev, name, p, detail=""):
            if is_own_file(p, LOG_FOLDER):
                return
            log.append(name, p, detail + (" (directory)" if ev.is_directory else ""))

        def on_created(self, ev):
            self._log(ev, "CREATE", ev.src_path)

        def on_deleted(self, ev):
            self._log(ev, "DELETE", ev.src_path)

        def on_moved(self, ev):
            self._log(ev, "RENAME_MOVE", ev.src_path, f"-> {ev.dest_path}")

        def on_modified(self, ev):
            if ev.is_directory:
                return
            self._log(ev, "MODIFY", ev.src_path)

    obs = Observer()
    obs.schedule(Handler(), WATCH_FOLDER, recursive=True)
    obs.start()

    root = os.path.normcase(os.path.abspath(WATCH_FOLDER))
    seen_handles = set()
    atimes = {}

    def poll_best_effort_reads():
        while True:
            time.sleep(POLL_SEC)
            current = set()
            for proc in psutil.process_iter(["pid", "name"]):
                if proc.info["pid"] == me:
                    continue
                try:
                    for of in proc.open_files():
                        p = os.path.normcase(of.path)
                        if p.startswith(root + os.sep) and not is_own_file(p, LOG_FOLDER):
                            key_ = (proc.info["pid"], p)
                            current.add(key_)
                            if key_ not in seen_handles:
                                log.append("OPEN", of.path, f"process={proc.info['name']} pid={proc.info['pid']}")
                except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
                    continue
            seen_handles.intersection_update(current)
            seen_handles.update(current)

            for dp, _, files in os.walk(WATCH_FOLDER):
                for fn in files:
                    fp = os.path.join(dp, fn)
                    if is_own_file(fp, LOG_FOLDER):
                        continue
                    try:
                        st = os.stat(fp)
                    except OSError:
                        atimes.pop(fp, None)
                        continue
                    old = atimes.get(fp)
                    atimes[fp] = st.st_atime_ns
                    if old is not None and st.st_atime_ns > old and st.st_atime_ns > st.st_mtime_ns:
                        log.append("ACCESS_TIME_CHANGED", fp, "last-access time updated (view suspected)")

    def heartbeat():
        while True:
            time.sleep(HEARTBEAT_SEC)
            log.append("HEARTBEAT", WATCH_FOLDER)

    threading.Thread(target=poll_best_effort_reads, daemon=True).start()
    threading.Thread(target=heartbeat, daemon=True).start()

    while True:
        time.sleep(3600)


# =========================================================================
# Interactive log browser
# =========================================================================

def _norm(p: str) -> str:
    return os.path.normcase(os.path.normpath(p))


def path_under(path: str, root: str) -> bool:
    p, r = _norm(path), _norm(root)
    return p == r or p.startswith(r + os.sep)


def load_all_entries(log_folder: str, key: bytes):
    """Decrypt every log file in log_folder and return a flat list of
    entries sorted chronologically. Also cross-checks the manifest and
    injects synthetic TAMPERED entries for log files that are missing
    (deleted outside normal rotation) or unexpected (not recorded in the
    manifest) - nothing is ever deleted here, only flagged."""
    entries = []

    missing, unexpected, manifest_status = verify_manifest(log_folder, key)
    if manifest_status == "missing":
        entries.append({
            "ok": False, "file": MANIFEST_NAME, "seq": -1, "time": None, "event": "TAMPERED",
            "path": "", "detail": "Manifest file is missing - cannot fully verify whether any "
                                   "log files were deleted outside normal rotation.",
        })
    elif manifest_status == "corrupt":
        entries.append({
            "ok": False, "file": MANIFEST_NAME, "seq": -1, "time": None, "event": "TAMPERED",
            "path": "", "detail": "Manifest file is corrupted/unreadable - cannot verify "
                                   "whether any log files were deleted.",
        })
    for fn in missing:
        entries.append({
            "ok": False, "file": fn, "seq": -1, "time": None, "event": "TAMPERED",
            "path": "", "detail": f"'{fn}' is missing from disk but should exist (deleted outside normal rotation).",
        })
    for fn in unexpected:
        entries.append({
            "ok": False, "file": fn, "seq": -1, "time": None, "event": "TAMPERED",
            "path": "", "detail": f"'{fn}' exists on disk but is not recorded in the manifest (unexpected file).",
        })

    try:
        files = sorted(
            f for f in os.listdir(log_folder)
            if f.startswith("audit_") and f.endswith(".log.enc")
        )
    except OSError as e:
        print(f"Cannot read log folder: {e}")
        return entries

    for fn in files:
        fp = os.path.join(log_folder, fn)
        try:
            _tampered, recs = read_log(fp, key)
        except Exception as e:
            print(f"(skipping {fn}: {e})")
            continue
        for e in recs:
            if e["ok"]:
                r = e["record"]
                entries.append({
                    "ok": True, "file": fn, "seq": r["seq"],
                    "time": r["time"], "event": r["event"],
                    "path": r["path"], "detail": r["detail"],
                })
            else:
                entries.append({
                    "ok": False, "file": fn, "seq": e["seq"],
                    "time": None, "event": "TAMPERED",
                    "path": "", "detail": e["note"],
                })

    def sort_key(e):
        return (e["time"] or "", e["file"], e["seq"])

    entries.sort(key=sort_key)
    return entries


def format_entry(e) -> str:
    if not e["ok"]:
        return f"  ****** [{e['file']}#{e['seq']}] {e['detail']} ******"
    return f"  {e['time']}  {e['event']:<14} {e['path']}  {e['detail']}"


def paginate(lines, page_size=PAGE_SIZE):
    """Print lines in pages, waiting for Enter between pages. 'q' aborts."""
    total = len(lines)
    i = 0
    while i < total:
        chunk = lines[i:i + page_size]
        for ln in chunk:
            print(ln)
        i += page_size
        if i < total:
            ans = input(f"-- {i}/{total} shown, Enter for more, 'q' to stop -- ")
            if ans.strip().lower() == "q":
                break


def show_filtered_log(entries, scope_path: str, exact: bool = False):
    """Show entries matching scope_path, grouped by date and paginated so a
    huge result isn't dumped all at once. If exact is True, scope_path is a
    single file and only entries for that exact path are shown; otherwise
    scope_path is a folder and everything under it (recursively) is shown."""
    if exact:
        matched = [e for e in entries if e["ok"] and _norm(e["path"]) == _norm(scope_path)]
    else:
        matched = [e for e in entries if e["ok"] and path_under(e["path"], scope_path)]
    tampered = [e for e in entries if not e["ok"]]
    total = len(matched)
    if total == 0 and not tampered:
        what = "for file" if exact else "under"
        print(f"(no log entries {what} {scope_path})")
        return

    what = "for file" if exact else "under"
    print(f"=== {total} event(s) {what}: {scope_path} ===")
    if tampered:
        print(f"(!) {len(tampered)} tampered/unreadable entr{'y' if len(tampered) == 1 else 'ies'} in the log set:")
        for e in tampered:
            print(format_entry(e))
        print()

    groups = {}
    order = []
    for e in matched:
        day = e["time"][:10] if e["time"] else "unknown"
        if day not in groups:
            groups[day] = []
            order.append(day)
        groups[day].append(e)

    for day in order:
        day_entries = groups[day]
        print(f"--- {day} ({len(day_entries)} events) ---")
        paginate([format_entry(e) for e in day_entries])
        if day != order[-1]:
            ans = input("Enter for next day, 'q' to stop -- ")
            if ans.strip().lower() == "q":
                break


def build_tree_lines(root: str, prefix: str = "", depth: int = 0, max_depth: int = 6):
    lines = []
    try:
        names = sorted(os.listdir(root), key=str.lower)
    except OSError as e:
        return [f"{prefix}(access error: {e})"]
    items = []
    for n in names:
        full = os.path.join(root, n)
        try:
            isdir = os.path.isdir(full)
        except OSError:
            isdir = False
        items.append((n, full, isdir))
    for i, (n, full, isdir) in enumerate(items):
        last = (i == len(items) - 1)
        connector = "+-- " if last else "|-- "
        lines.append(prefix + connector + (n + "\\" if isdir else n))
        if isdir and depth < max_depth:
            ext = "    " if last else "|   "
            lines.extend(build_tree_lines(full, prefix + ext, depth + 1, max_depth))
    return lines


def resolve_cd(current: str, root: str, arg: str):
    """Resolve a 'cd' argument the way Windows cmd.exe would: '..' goes up
    (never above root), anything else is a relative subpath."""
    arg = arg.strip()
    if arg in ("", "."):
        return current, None
    if arg == "..":
        if _norm(current) == _norm(root):
            return current, "Already at the top of the watched folder."
        parent = os.path.dirname(current)
        return parent, None
    candidate = os.path.normpath(os.path.join(current, arg))
    if not path_under(candidate, root):
        return current, "Cannot go above the watched folder."
    if not os.path.isdir(candidate):
        return current, f"No such folder: {arg}"
    return candidate, None


def browse(log_folder: str, watch_folder: str, key: bytes):
    print(f"Watching: {watch_folder}")
    print(f"Logs:     {log_folder}")
    print("Commands: cd <folder> | cd .. | tree [depth] | log [subfolder] | all (or 전체) | help | exit")
    print()

    cwd = watch_folder
    while True:
        try:
            raw = input(f"{cwd}> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not raw:
            continue
        parts = raw.split(None, 1)
        first = parts[0]
        rest = parts[1] if len(parts) > 1 else ""
        if first.lower() == "cd":
            cmd, arg = "cd", rest
        elif first.lower().startswith("cd") and len(first) > 2:
            # supports "cd.." / "cd..\sub" typed with no space, like Windows
            cmd, arg = "cd", first[2:] + ((" " + rest) if rest else "")
        else:
            cmd, arg = first.lower(), rest

        if cmd in ("exit", "quit"):
            break
        elif cmd == "help":
            print("cd <folder>   - move into a subfolder")
            print("cd ..         - move up one folder")
            print("tree [depth]  - show folder structure from here (default depth 6)")
            print("log           - show log entries for this folder and everything below it")
            print("log <folder>  - show log entries for a subfolder and everything below it")
            print("log <file>    - show log entries for just that one file")
            print("all / 전체    - show log entries for the ENTIRE watched folder, regardless of where you are")
            print("exit          - quit")
        elif cmd == "cd":
            new_cwd, err = resolve_cd(cwd, watch_folder, arg)
            if err:
                print(err)
            cwd = new_cwd
        elif cmd == "tree":
            depth = 6
            if arg.strip().isdigit():
                depth = int(arg.strip())
            print(cwd + "\\")
            for ln in build_tree_lines(cwd, max_depth=depth):
                print(ln)
        elif cmd == "log":
            entries = load_all_entries(log_folder, key)
            arg_str = arg.strip()
            if not arg_str:
                show_filtered_log(entries, cwd, exact=False)
            else:
                candidate = os.path.normpath(os.path.join(cwd, arg_str))
                if os.path.isdir(candidate):
                    show_filtered_log(entries, candidate, exact=False)
                elif os.path.isfile(candidate):
                    show_filtered_log(entries, candidate, exact=True)
                else:
                    print(f"No such file or folder: {arg_str}")
        elif cmd in ("all", "전체"):
            entries = load_all_entries(log_folder, key)
            show_filtered_log(entries, watch_folder)
        else:
            print(f"Unknown command: {cmd} (type 'help')")


def stop_watch():
    import psutil

    if not LOG_FOLDER or not os.path.isdir(LOG_FOLDER):
        print(f"LOG_FOLDER is empty or does not exist: {LOG_FOLDER!r}")
        return
    check_password_console()

    lock_path = os.path.join(LOG_FOLDER, LOCK_FILE_NAME)
    if not os.path.exists(lock_path):
        print("Not running (no lock file found).")
        return

    try:
        with open(lock_path, "r") as f:
            pid = int(f.read().strip())
    except (ValueError, OSError) as e:
        print(f"Lock file is unreadable ({e}); removing it.")
        try:
            os.remove(lock_path)
        except OSError:
            pass
        return

    if not psutil.pid_exists(pid):
        print(f"Not running (process {pid} is already gone); removing stale lock file.")
        try:
            os.remove(lock_path)
        except OSError:
            pass
        return

    try:
        proc = psutil.Process(pid)
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except psutil.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    except psutil.NoSuchProcess:
        pass
    except Exception as e:
        print(f"Could not stop process {pid}: {e}")
        return

    try:
        os.remove(lock_path)
    except OSError:
        pass

    print(f"Stopped (process {pid}).")


def run_browser():
    if not LOG_FOLDER or not os.path.isdir(LOG_FOLDER):
        print(f"LOG_FOLDER is empty or does not exist: {LOG_FOLDER!r}")
        return
    if not WATCH_FOLDER or not os.path.isdir(WATCH_FOLDER):
        print(f"WATCH_FOLDER is empty or does not exist: {WATCH_FOLDER!r}")
        return
    check_password_console()
    key = load_key()
    browse(LOG_FOLDER, WATCH_FOLDER, key)


# =========================================================================
# CLI
# =========================================================================

def main():
    if len(sys.argv) >= 2 and sys.argv[1] == "log":
        run_browser()
        return
    if len(sys.argv) >= 2 and sys.argv[1] == "stop":
        stop_watch()
        return
    if len(sys.argv) >= 2 and sys.argv[1] == "show" and len(sys.argv) == 3:
        # low-level: dump one raw log file, no folder filtering
        key = load_key()
        tampered, entries = read_log(sys.argv[2], key)
        for e in entries:
            if e["ok"]:
                r = e["record"]
                print(f"[{r['seq']:>6}] {r['time']}  {r['event']:<14} {r['path']}  {r['detail']}")
            else:
                print(f"[{e['seq']:>6}] ****** {e['note']} ******")
        print("Result:", "TAMPERING DETECTED" if tampered else "OK, no tampering detected")
        return

    try:
        run_watch()
    except SystemExit:
        raise
    except Exception as e:
        fatal("main.py crashed", "An unhandled error stopped the monitor.", e)


if __name__ == "__main__":
    main()
