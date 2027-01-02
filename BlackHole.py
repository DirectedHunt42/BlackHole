import datetime
import base64
import csv
import io
import mimetypes
import os
import shutil
import sys
import json
import threading
import webbrowser
import customtkinter as ctk
import sqlite3
import zipfile
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from base64 import urlsafe_b64encode, urlsafe_b64decode
from tkinter import messagebox, StringVar, filedialog, Listbox, END
from docx import Document
from odf.opendocument import OpenDocumentText, OpenDocumentSpreadsheet, OpenDocumentPresentation
from odf.text import P
from odf.table import Table, TableRow, TableCell
from odf.draw import Page, Frame, TextBox, Image
from odf.style import MasterPage
from PIL import Image, ImageTk, ImageDraw, ImageOps
import urllib
import urllib.request # Added for potential server calls
from urllib.parse import urlsplit
import tempfile
import time
from concurrent.futures import Future
import ctypes
import queue
import openpyxl
import pandas as pd
from pptx import Presentation
from pptx.util import Inches
import platform
import darkdetect
import secrets # Added for password generator
import string # Added for password generator
import hashlib # Added for simple key hashing
import webview
if platform.system() != "Windows":
    raise SystemExit("Black Hole currently supports Windows only.")
LEGACY_APP_DATA_FOLDER_NAME = "NovaFoundry"
# Lightweight bootstrap logger used during early startup (before full app logger exists)
def _bootstrap_log(msg: str):
    try:
        la = os.getenv("LOCALAPPDATA") or os.getenv("APPDATA") or os.path.expanduser("~")
        app_logdir = os.path.join(la, "BlackHole")
        legacy_logdir = os.path.join(la, LEGACY_APP_DATA_FOLDER_NAME)
        logdir = legacy_logdir if not os.path.exists(app_logdir) and os.path.isdir(legacy_logdir) else app_logdir
        os.makedirs(logdir, exist_ok=True)
        logpath = os.path.join(logdir, "BlackHole_debug.log")
        from datetime import datetime
        s = f"{datetime.utcnow().isoformat()}Z - {msg}\n"
        with open(logpath, "a", encoding="utf-8") as lf:
            lf.write(s)
            lf.flush()
        # Also print to stderr/console for immediate visibility
        try:
            print(s.strip(), file=sys.stderr, flush=True)
        except Exception:
            pass
    except Exception:
        try:
            print(f"BlackHole log: {msg}", file=sys.stderr, flush=True)
        except Exception:
            pass
if platform.system() == "Windows":
    from ctypes import *
    from ctypes.wintypes import *
    import winreg
    user32 = windll.user32
    shell32 = windll.shell32
    kernel32 = windll.kernel32
    WM_USER = 0x0400
    WM_COMMAND = 0x0111
    WM_CLOSE = 0x0010
    WM_LBUTTONDBLCLK = 0x0203
    WM_RBUTTONDOWN = 0x0204
    NIM_ADD = 0
    NIM_MODIFY = 1
    NIM_DELETE = 2
    NIF_MESSAGE = 0x00000001
    NIF_ICON = 0x00000002
    NIF_TIP = 0x00000004
    NIF_INFO = 0x00000010
    NIIF_INFO = 0x00000001
    IDI_APPLICATION = 32512
    MF_STRING = 0x00000000
    MF_POPUP = 0x00000010
    IMAGE_ICON = 1
    LR_LOADFROMFILE = 0x00000010
    LR_DEFAULTSIZE = 0x00000040
    class POINT(Structure):
        _fields_ = [("x", LONG), ("y", LONG)]
    class NOTIFYICONDATA(Structure):
        _fields_ = [
            ("cbSize", DWORD),
            ("hWnd", HWND),
            ("uID", UINT),
            ("uFlags", UINT),
            ("uCallbackMessage", UINT),
            ("hIcon", HICON),
            ("szTip", c_char * 64),
            ("dwState", DWORD),
            ("dwStateMask", DWORD),
            ("szInfo", c_char * 256),
            ("uVersion", UINT),
            ("szInfoTitle", c_char * 64),
            ("dwInfoFlags", DWORD),
        ]
    HWND = c_void_p
    UINT = c_uint
    WPARAM = c_ulonglong
    LPARAM = c_longlong
    WNDPROC = WINFUNCTYPE(c_longlong, HWND, UINT, WPARAM, LPARAM)
    user32.CallWindowProcA.argtypes = [c_void_p, HWND, UINT, WPARAM, LPARAM]
    user32.CallWindowProcA.restype = c_longlong
    # Added argtypes/restype for single-instance handling
    user32.FindWindowW.argtypes = [c_wchar_p, c_wchar_p]
    user32.FindWindowW.restype = HWND
    user32.PostMessageW.argtypes = [HWND, UINT, WPARAM, LPARAM]
    user32.PostMessageW.restype = BOOL
    # Definitions for missing types moved here before usage
    class SECURITY_ATTRIBUTES(Structure):
        _fields_ = [
            ("nLength", DWORD),
            ("lpSecurityDescriptor", LPVOID),
            ("bInheritHandle", BOOL),
        ]
    LPSECURITY_ATTRIBUTES = POINTER(SECURITY_ATTRIBUTES)
    UINT_PTR = c_ulonglong
    HMENU = c_void_p
    LPVOID = c_void_p
    HINSTANCE = c_void_p
    HICON = c_void_p
    HANDLE = c_void_p
    BOOL = c_int
    kernel32.CreateMutexW.argtypes = [LPSECURITY_ATTRIBUTES, BOOL, c_wchar_p]
    kernel32.CreateMutexW.restype = HANDLE
    kernel32.GetLastError.argtypes = []
    kernel32.GetLastError.restype = DWORD
    user32.GetWindowLongPtrA.argtypes = [HWND, c_int]
    user32.GetWindowLongPtrA.restype = c_longlong
    user32.SetWindowLongPtrA.argtypes = [HWND, c_int, c_longlong]
    user32.SetWindowLongPtrA.restype = c_longlong
    user32.RegisterWindowMessageA.argtypes = [c_char_p]
    user32.RegisterWindowMessageA.restype = UINT
    shell32.Shell_NotifyIconA.argtypes = [DWORD, POINTER(NOTIFYICONDATA)]
    shell32.Shell_NotifyIconA.restype = BOOL
    user32.LoadImageA.argtypes = [HINSTANCE, c_char_p, UINT, c_int, c_int, UINT]
    user32.LoadImageA.restype = HANDLE
    user32.CreatePopupMenu.argtypes = []
    user32.CreatePopupMenu.restype = HMENU
    user32.AppendMenuA.argtypes = [HMENU, UINT, UINT_PTR, c_char_p]
    user32.AppendMenuA.restype = BOOL
    user32.GetCursorPos.argtypes = [POINTER(POINT)]
    user32.GetCursorPos.restype = BOOL
    user32.SetForegroundWindow.argtypes = [HWND]
    user32.SetForegroundWindow.restype = BOOL
    user32.TrackPopupMenu.argtypes = [HMENU, UINT, c_int, c_int, c_int, HWND, c_void_p]
    user32.TrackPopupMenu.restype = BOOL
    user32.PostMessageA.argtypes = [HWND, UINT, WPARAM, LPARAM]
    user32.PostMessageA.restype = BOOL
    user32.DestroyMenu.argtypes = [HMENU]
    user32.DestroyMenu.restype = BOOL
# Single instance enforcement using mutex
if platform.system() == "Windows":
    ERROR_ALREADY_EXISTS = 183
    mutex_name = "BlackHole_SingleInstance_Mutex"
    mutex = kernel32.CreateMutexW(None, True, mutex_name)
    err = kernel32.GetLastError()
    if err == ERROR_ALREADY_EXISTS:
        _bootstrap_log("Detected existing single-instance mutex; attempting to locate running instance(s) and close them.")
        # Try to find the existing window. First try exact match, then enumerate windows by process exe name
        hwnd = None
        try:
            hwnd = user32.FindWindowW(None, "Black Hole Password Manager")
            if hwnd:
                _bootstrap_log(f"Found window by title: hwnd={hwnd}")
        except Exception:
            hwnd = None
        if not hwnd:
            # Enumerate top-level windows and match by process executable name
            found = {"hwnd": None}
            EnumWindowsProc = WINFUNCTYPE(BOOL, HWND, LPARAM)
            # Prepare function prototypes we will use
            try:
                user32.EnumWindows.argtypes = [EnumWindowsProc, LPARAM]
            except Exception:
                pass
            try:
                user32.GetWindowThreadProcessId.argtypes = [HWND, POINTER(DWORD)]
            except Exception:
                pass
            # Process access flags
            PROCESS_QUERY_INFORMATION = 0x0400
            PROCESS_VM_READ = 0x0010
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            desired_access = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ
            # Current executable basename
            try:
                our_exe = os.path.basename(sys.executable).lower()
            except Exception:
                our_exe = None
            def _enum_proc(h, lparam):
                try:
                    # Skip invisible windows
                    if not user32.IsWindowVisible(h):
                        return True
                    pid = DWORD()
                    user32.GetWindowThreadProcessId(h, byref(pid))
                    p = pid.value
                    if p == 0:
                        return True
                    # Open process to get executable name
                    try:
                        ph = kernel32.OpenProcess(desired_access, False, p)
                        if not ph:
                            # Try limited info access
                            ph = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, p)
                        if ph:
                            # Query full image name
                            buf_len = DWORD(260)
                            buf = create_unicode_buffer(buf_len.value)
                            if kernel32.QueryFullProcessImageNameW(ph, 0, buf, byref(buf_len)):
                                exe_path = buf.value
                                exe_base = os.path.basename(exe_path).lower()
                                # Match either the actual exe name or the common packaged name 'blackhole.exe'
                                if (our_exe and exe_base == our_exe) or exe_base == 'blackhole.exe' or exe_base.endswith('blackhole.exe'):
                                    found['hwnd'] = h
                                    _bootstrap_log(f"Matched window by exe name: {exe_base} (pid={p}) hwnd={h}")
                                    kernel32.CloseHandle(ph)
                                    return False
                            try:
                                kernel32.CloseHandle(ph)
                            except Exception:
                                pass
                    except Exception:
                        pass
                except Exception:
                    pass
                return True
            try:
                user32.EnumWindows(EnumWindowsProc(_enum_proc), 0)
                hwnd = found.get("hwnd")
                if hwnd:
                    _bootstrap_log(f"Found hwnd via enumeration: {hwnd}")
            except Exception as e:
                _bootstrap_log(f"EnumWindows failed: {e}")
                hwnd = None
        # Collect candidate PIDs for instances of the same exe
        candidate_pids = set()
        try:
            # If we have an hwnd, get its pid
            if hwnd:
                pid_holder = DWORD()
                try:
                    user32.GetWindowThreadProcessId(hwnd, byref(pid_holder))
                    if pid_holder.value and pid_holder.value != os.getpid():
                        candidate_pids.add(pid_holder.value)
                        _bootstrap_log(f"Added pid from hwnd: {pid_holder.value}")
                except Exception as e:
                    _bootstrap_log(f"Failed to get pid from hwnd: {e}")
            # Also try to find running processes by name via tasklist as a fallback
            try:
                import subprocess, csv
                out = subprocess.check_output(["tasklist", "/FO", "CSV", "/NH"], universal_newlines=True)
                for line in out.splitlines():
                    try:
                        cols = list(csv.reader([line]))[0]
                        exe_name = cols[0].strip('"').lower()
                        pid = int(cols[1].strip('"'))
                        # Match either our detected exe name or 'blackhole.exe' as seen in Task Manager
                        if pid != os.getpid() and ( (our_exe and exe_name == our_exe) or exe_name == 'blackhole.exe' or exe_name.startswith('blackhole')):
                            candidate_pids.add(pid)
                    except Exception:
                        continue
                _bootstrap_log(f"Candidate pids from tasklist: {candidate_pids}")
            except Exception as e:
                _bootstrap_log(f"tasklist enumeration failed: {e}")
        except Exception as e:
            _bootstrap_log(f"candidate pid collection failed: {e}")
        # For each candidate, attempt graceful WM_CLOSE via EnumWindows and then wait and terminate if needed
        try:
            EnumWindowsProc = WINFUNCTYPE(BOOL, HWND, LPARAM)
            def _post_close(h, lparam):
                try:
                    pid_local = DWORD()
                    user32.GetWindowThreadProcessId(h, byref(pid_local))
                    if pid_local.value == lparam and user32.IsWindowVisible(h):
                        try:
                            user32.PostMessageW(h, WM_CLOSE, 0, 0)
                            _bootstrap_log(f"Posted WM_CLOSE to hwnd={h} (pid={lparam})")
                        except Exception as e:
                            _bootstrap_log(f"Failed to post WM_CLOSE to hwnd={h}: {e}")
                except Exception as e:
                    _bootstrap_log(f"_post_close error: {e}")
                return True
            for p in list(candidate_pids):
                try:
                    _bootstrap_log(f"Attempting graceful close for pid {p}")
                    # Post WM_CLOSE to windows belonging to that PID
                    try:
                        user32.EnumWindows(EnumWindowsProc(_post_close), p)
                    except Exception as e:
                        _bootstrap_log(f"EnumWindows during post_close failed for pid {p}: {e}")
                    # Try waiting for process to exit, otherwise terminate it
                    PROCESS_TERMINATE = 0x0001
                    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
                    SYNCHRONIZE = 0x00100000
                    access = PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE
                    ph = kernel32.OpenProcess(access, False, p)
                    if ph:
                        _bootstrap_log(f"Opened process handle for pid {p} with access {access}")
                        # Wait up to 3s for exit
                        kernel32.WaitForSingleObject.argtypes = [HANDLE, DWORD]
                        kernel32.WaitForSingleObject.restype = DWORD
                        WAIT_OBJECT_0 = 0x00000000
                        WAIT_TIMEOUT = 0x00000102
                        WAIT_FAILED = 0xFFFFFFFF
                        res = kernel32.WaitForSingleObject(ph, 3000)
                        if res == WAIT_OBJECT_0:
                            _bootstrap_log(f"PID {p} exited after WM_CLOSE (WAIT_OBJECT_0)")
                        elif res == WAIT_TIMEOUT:
                            _bootstrap_log(f"PID {p} did not exit in time; attempting TerminateProcess")
                            try:
                                kernel32.TerminateProcess.argtypes = [HANDLE, UINT]
                                kernel32.TerminateProcess.restype = BOOL
                                ok = kernel32.TerminateProcess(ph, 1)
                                _bootstrap_log(f"TerminateProcess called on pid {p}, success={bool(ok)}")
                                # wait briefly after termination
                                res2 = kernel32.WaitForSingleObject(ph, 2000)
                                if res2 == WAIT_OBJECT_0:
                                    _bootstrap_log(f"PID {p} exited after TerminateProcess")
                                else:
                                    _bootstrap_log(f"After TerminateProcess, Wait returned {res2}")
                            except Exception as e:
                                _bootstrap_log(f"Failed to terminate pid {p}: {e}")
                        elif res == WAIT_FAILED:
                            err = kernel32.GetLastError()
                            _bootstrap_log(f"WaitForSingleObject failed for pid {p}, GetLastError={err}")
                            # Try to inspect exit code
                            try:
                                kernel32.GetExitCodeProcess.argtypes = [HANDLE, POINTER(DWORD)]
                                kernel32.GetExitCodeProcess.restype = BOOL
                                exit_code = DWORD()
                                if kernel32.GetExitCodeProcess(ph, byref(exit_code)):
                                    if exit_code.value != 259: # STILL_ACTIVE
                                        _bootstrap_log(f"Process pid {p} is not active anymore, exit_code={exit_code.value}")
                                    else:
                                        _bootstrap_log(f"Process pid {p} still active (STILL_ACTIVE). Attempting TerminateProcess")
                                        try:
                                            kernel32.TerminateProcess.argtypes = [HANDLE, UINT]
                                            kernel32.TerminateProcess.restype = BOOL
                                            ok = kernel32.TerminateProcess(ph, 1)
                                            _bootstrap_log(f"TerminateProcess called on pid {p}, success={bool(ok)}")
                                        except Exception as e:
                                            _bootstrap_log(f"TerminateProcess exception for pid {p}: {e}")
                                else:
                                    err2 = kernel32.GetLastError()
                                    _bootstrap_log(f"GetExitCodeProcess failed for pid {p}, GetLastError={err2}")
                            except Exception as e:
                                _bootstrap_log(f"GetExitCodeProcess error for pid {p}: {e}")
                        else:
                            _bootstrap_log(f"Wait returned unexpected value {res} for pid {p}")
                        try:
                            kernel32.CloseHandle(ph)
                        except Exception:
                            pass
                except Exception as e:
                    _bootstrap_log(f"Error handling pid {p}: {e}")
        except Exception as e:
            _bootstrap_log(f"Error enumerating candidate windows/pids: {e}")
        # Small pause to allow other instances to exit and file locks to clear
        try:
            import time
            time.sleep(0.3)
        except Exception:
            pass
        _bootstrap_log("Instance close/termination attempts complete; proceeding with startup.")
# Set working directory to the script/exe directory
SCRIPT_DIR = os.path.dirname(os.path.abspath(sys.argv[0]))
RESOURCE_DIR = getattr(sys, "_MEIPASS", SCRIPT_DIR)
WEB_UI_DIR = os.path.join(RESOURCE_DIR, "webui")
os.chdir(SCRIPT_DIR)
# --- App Icon ---
APP_ICON_PATH = os.path.join(SCRIPT_DIR, "Icons", "BlackHole_Icon.ico")
BLACK_HOLE_LOGO = os.path.join(SCRIPT_DIR, "Icons", "BlackHole_Transparent_Light.png")
HAWKING_ICON_PATH = os.path.join(SCRIPT_DIR, "Icons", "Hawking_Icon.png")
FONT_REGULAR = os.path.join(SCRIPT_DIR, "Fonts", "Nunito-Regular.ttf")
FONT_MEDIUM = os.path.join(SCRIPT_DIR, "Fonts", "Nunito-Medium.ttf")
FONT_BOLD = os.path.join(SCRIPT_DIR, "Fonts", "Nunito-Black.ttf")
FONT_LIGHT = os.path.join(SCRIPT_DIR, "Fonts", "Nunito-Light.ttf")
FONT_ITALIC = os.path.join(SCRIPT_DIR, "Fonts", "Nunito-Italic.ttf")
FONT_SEMIBOLD = os.path.join(SCRIPT_DIR, "Fonts", "Nunito-SemiBold.ttf")
LICENSE_TEXT = os.path.join(SCRIPT_DIR, "LICENSE.txt")
VERSION = "2.0.1"
# Load all the font files for Tkinter (on Windows)
if platform.system() == "Windows":
    fonts = [FONT_REGULAR, FONT_MEDIUM, FONT_BOLD, FONT_LIGHT, FONT_ITALIC, FONT_SEMIBOLD]
    for font_path in fonts:
        ctypes.windll.gdi32.AddFontResourceA(font_path.encode('utf-8'))
    # Broadcast font change
    HWND_BROADCAST = 0xFFFF
    WM_FONTCHANGE = 0x001D
    ctypes.windll.user32.PostMessageA(HWND_BROADCAST, WM_FONTCHANGE, 0, 0)
# --- Paths ---
local_appdata = os.getenv("LOCALAPPDATA") or os.getenv("APPDATA")
if not local_appdata:
    raise RuntimeError("Windows user application data path is not available.")
legacy_app_data_dir = os.path.join(local_appdata, LEGACY_APP_DATA_FOLDER_NAME)
app_data_dir = os.path.join(local_appdata, "BlackHole")
if not os.path.exists(app_data_dir) and os.path.isdir(legacy_app_data_dir):
    try:
        os.rename(legacy_app_data_dir, app_data_dir)
    except OSError:
        # Keep the existing data usable if the one-time move cannot complete.
        app_data_dir = legacy_app_data_dir
os.makedirs(app_data_dir, exist_ok=True)
stored_icons_path = os.path.join(app_data_dir, "StoredIcons")
os.makedirs(stored_icons_path, exist_ok=True)
settings_path = os.path.join(app_data_dir, "settings.json")
order_path = os.path.join(app_data_dir, "order.json")
pinned_path = os.path.join(app_data_dir, "pinned.json")
# --- Themes ---
THEMES = {
    "dark": {
        "BG": "#0b1020",
        "CARD": "#141c2f",
        "CARD_HOVER": "#1b2740",
        "ACCENT": "#67d5c5",
        "ACCENT_DIM": "#42a99a",
        "TEXT": "#f1f5f9",
        "BLACK_HOLE_WIDE_LOGO": os.path.join(SCRIPT_DIR, "Icons", "BlackHole_Transparent_Wide.png"),
    },
    "light": {
        "BG": "#f3f6fb",
        "CARD": "#ffffff",
        "CARD_HOVER": "#e8eef7",
        "ACCENT": "#176b87",
        "ACCENT_DIM": "#145368",
        "TEXT": "#172033",
        "BLACK_HOLE_WIDE_LOGO": os.path.join(SCRIPT_DIR, "Icons", "BlackHole_Transparent_Wide_Dark.png"),
    }
}
# Default to dark theme (will be overridden by settings)
current_theme = "dark"
BG = THEMES["dark"]["BG"]
CARD = THEMES["dark"]["CARD"]
CARD_HOVER = THEMES["dark"]["CARD_HOVER"]
ACCENT = THEMES["dark"]["ACCENT"]
ACCENT_DIM = THEMES["dark"]["ACCENT_DIM"]
TEXT = THEMES["dark"]["TEXT"]
BLACK_HOLE_WIDE_LOGO = THEMES["dark"]["BLACK_HOLE_WIDE_LOGO"]
# --- Tooltip Class (Fixed version with delay to prevent sticking) ---
class Tooltip:
    def __init__(self, widget, text, wait_time=500):
        self.widget = widget
        self.text = text
        self.wait_time = wait_time
        self.tooltip = None
        self.id = None
        self.widget.bind("<Enter>", self.schedule_show)
        self.widget.bind("<Leave>", self.hide_tooltip)
    def schedule_show(self, event):
        if self.id is not None:
            self.widget.after_cancel(self.id)
        self.id = self.widget.after(self.wait_time, lambda: self.show_tooltip(event))
    def show_tooltip(self, event):
        self.id = None
        if self.tooltip:
            return
        x = event.x_root + 20
        y = event.y_root + 20
        self.tooltip = ctk.CTkToplevel(self.widget)
        self.tooltip.wm_overrideredirect(True)
        self.tooltip.wm_geometry(f"+{x}+{y}")
        label = ctk.CTkLabel(self.tooltip, text=self.text, corner_radius=0, fg_color=CARD, text_color=TEXT, padx=10, pady=5)
        label.pack()
    def hide_tooltip(self, event):
        if self.id is not None:
            self.widget.after_cancel(self.id)
            self.id = None
        if self.tooltip:
            self.tooltip.destroy()
            self.tooltip = None
# --- Helper: Derive Key from master password ---
def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=390000,
        backend=default_backend()
    )
    return urlsafe_b64encode(kdf.derive(password.encode()))
# --- Helper: Center Popup ---
def center_popup(popup):
    popup.update_idletasks()
    width = popup.winfo_reqwidth()
    height = popup.winfo_reqheight()
    x = (popup.winfo_screenwidth() // 2) - (width // 2)
    y = (popup.winfo_screenheight() // 2) - (height // 2)
    popup.geometry(f"{width}x{height}+{x}+{y}")
def safe_modal(popup):
    center_popup(popup)
    popup.update_idletasks()
    popup.update()
    popup.grab_set()
# --- Password Manager App ---
class PasswordManager(ctk.CTk):
    @staticmethod
    def set_window_icon(window):
        if os.path.exists(APP_ICON_PATH):
            try:
                window.after(250, lambda: window.iconbitmap(APP_ICON_PATH))
            except:
                pass
    def __init__(self):
        super().__init__()
        self._tk_thread_id = threading.get_ident()
        self.webview_mode = True
        self.webview_window = None
        self.webview_loaded = False
        self._allow_webview_close = False
        # load settings first (to get theme preference)
        self.settings = {"master_password_set": False}
        if os.path.exists(settings_path):
            try:
                with open(settings_path, "r") as f:
                    self.settings = json.load(f)
                if "salt" in self.settings:
                    self.salt = urlsafe_b64decode(self.settings["salt"])
                if "db_path" in self.settings:
                    self.db_path = self.settings["db_path"]
            except Exception:
                self.settings = {"master_password_set": False}
   
        # Apply theme based on settings (default to 'system' if not set)
        theme_pref = self.settings.get("theme", "system")
        self._apply_theme(theme_pref)
   
        # Hide main window until auth succeeds
        self.title("Black Hole Password Manager")
        self.geometry("900x560")
        self.minsize(540, 420)
        PasswordManager.set_window_icon(self)
        self.withdraw()
        # encryption / state
        self._clipboard_clear_after = None
        self.fernet = None
        self.salt = None
        self.db_path = None
        self.conn = None
        self.c = None
        self.authenticated = False
        self.ui_built = False
        self.needs_setup = False
        self.in_singularity_export = False
        # load settings
        self.settings = {"master_password_set": False}
        if os.path.exists(settings_path):
            try:
                with open(settings_path, "r") as f:
                    self.settings = json.load(f)
                if "salt" in self.settings:
                    self.salt = urlsafe_b64decode(self.settings["salt"])
                if "db_path" in self.settings:
                    self.db_path = self.settings["db_path"]
            except Exception:
                self.settings = {"master_password_set": False}
        # load order settings
        self.order_mode = "default"
        self.custom_order = []
        if os.path.exists(order_path):
            try:
                with open(order_path, "r") as f:
                    data = json.load(f)
                    self.order_mode = data.get("mode", "default")
                    self.custom_order = data.get("custom_order", [])
            except Exception:
                pass
        # load pinned
        self.pinned = []
        if os.path.exists(pinned_path):
            try:
                with open(pinned_path, "r") as f:
                    self.pinned = json.load(f).get("pinned", [])
            except Exception:
                pass
        self.configure(fg_color=BG)
        # Initialize DB early (titles are plaintext)
        if self.db_path:
            self._init_db()
        # Authentication and first-run setup are presented by the WebView UI.
        # Keep the Tk root as a hidden backend only; never show a second app window.
        self.needs_setup = not self.settings.get("master_password_set", False) or not self.db_path
        # Tray setup
        if platform.system() == "Windows":
            self.hwnd = None
            self.callback_message = None
            self.new_wndproc_ptr = None
            self.original_wndproc = None
            self.msg_taskbar_created = None
            self.tray_added = False
            self.protocol("WM_DELETE_WINDOW", self.on_close)
            self.message_queue = queue.Queue()
            self.after(100, self.process_message_queue)
            self.add_tray() # Always add tray to persist
        # Minimize on start if applicable
        if '--minimize' in sys.argv and self.settings.get("minimize_to_tray", False):
            self.withdraw()
    def process_message_queue(self):
        while not self.message_queue.empty():
            msg_type, data = self.message_queue.get()
            if msg_type == 'tray_msg':
                self.handle_tray_msg(data)
            elif msg_type == 'menu_cmd':
                self.handle_menu_cmd(data)
            elif msg_type == 'taskbar_created':
                self.remove_tray()
                self.add_tray()
        self.after(100, self.process_message_queue)
    def on_close(self):
        if self.settings.get("minimize_to_tray", False):
            self.authenticated = False
            self.withdraw()
        else:
            self.exit_app()
    def exit_app(self):
        self._allow_webview_close = True
        if platform.system() == "Windows":
            self.remove_tray()
        if self.webview_window is not None:
            try:
                self.webview_window.destroy()
            except Exception:
                pass
        self.destroy()
    # --- Tray functions ---
    def add_tray(self):
        if platform.system() != "Windows" or self.tray_added:
            return
        self.hwnd = self.winfo_id()
        self.msg_taskbar_created = user32.RegisterWindowMessageA(b"TaskbarCreated")
        self.callback_message = WM_USER + 1
        def new_wndproc(hwnd, msg, wparam, lparam):
            if msg == self.callback_message:
                self.message_queue.put(('tray_msg', lparam))
                return 0
            elif msg == WM_COMMAND:
                cmd = wparam & 0xFFFF
                self.message_queue.put(('menu_cmd', cmd))
                return 0
            elif msg == self.msg_taskbar_created:
                self.message_queue.put(('taskbar_created', None))
                return 0
            return user32.CallWindowProcA(c_void_p(self.original_wndproc), hwnd, msg, wparam, lparam)
        self.new_wndproc_ptr = WNDPROC(new_wndproc)
        self.original_wndproc = user32.GetWindowLongPtrA(self.hwnd, -4)
        user32.SetWindowLongPtrA(self.hwnd, -4, c_longlong(cast(self.new_wndproc_ptr, c_void_p).value))
        nid = NOTIFYICONDATA()
        nid.cbSize = sizeof(NOTIFYICONDATA)
        nid.hWnd = self.hwnd
        nid.uID = 99
        nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP
        nid.uCallbackMessage = self.callback_message
        nid.szTip = b"Black Hole Password Manager\0"
        nid.hIcon = user32.LoadImageA(0, APP_ICON_PATH.encode('utf-8'), IMAGE_ICON, 0, 0, LR_LOADFROMFILE | LR_DEFAULTSIZE)
        shell32.Shell_NotifyIconA(NIM_ADD, byref(nid))
        self.tray_added = True
    def remove_tray(self):
        if platform.system() != "Windows" or not self.tray_added:
            return
        nid = NOTIFYICONDATA()
        nid.cbSize = sizeof(NOTIFYICONDATA)
        nid.hWnd = self.hwnd
        nid.uID = 99
        shell32.Shell_NotifyIconA(NIM_DELETE, byref(nid))
        user32.SetWindowLongPtrA(self.hwnd, -4, self.original_wndproc)
        self.tray_added = False
    def handle_tray_msg(self, lparam):
        if lparam == WM_LBUTTONDBLCLK:
            self.restore_from_tray()
        elif lparam == WM_RBUTTONDOWN:
            self.show_tray_menu()
    def handle_menu_cmd(self, cmd):
        if cmd == 1001:
            self.restore_from_tray()
        elif cmd == 1002:
            self.exit_app()
        elif cmd >= 2000 and cmd < 2000 + len(self.pinned):
            id_ = self.pinned[cmd - 2000]
            self.copy_pinned(id_)
    def show_tray_menu(self):
        try:
            uxtheme = ctypes.windll.uxtheme
            SetPreferredAppMode = uxtheme[135]
            FlushMenuThemes = uxtheme[132]
            mode = 2 if darkdetect.isDark() else 1
            SetPreferredAppMode(mode)
            FlushMenuThemes()
        except:
            pass
        menu = user32.CreatePopupMenu()
        pinned_menu = user32.CreatePopupMenu()
        # Pinned items
        for idx, id_ in enumerate(self.pinned):
            row = self.c.execute("SELECT title FROM passwords WHERE id=?", (id_,)).fetchone()
            if row:
                title = row[0][:50].encode('utf-8') # Truncate if too long
                user32.AppendMenuA(pinned_menu, MF_STRING, 2000 + idx, title)
        if len(self.pinned) == 0:
            user32.AppendMenuA(pinned_menu, MF_STRING, 0, b"No pinned accounts")
        user32.AppendMenuA(menu, MF_STRING | MF_POPUP, pinned_menu, b"Pinned Accounts")
        user32.AppendMenuA(menu, MF_STRING, 1001, b"Open")
        user32.AppendMenuA(menu, MF_STRING, 1002, b"Exit")
        pt = POINT()
        user32.GetCursorPos(byref(pt))
        user32.SetForegroundWindow(self.hwnd)
        user32.TrackPopupMenu(menu, 0, pt.x, pt.y, 0, self.hwnd, None)
        user32.PostMessageA(self.hwnd, 0, 0, 0)
        user32.DestroyMenu(menu)
        user32.DestroyMenu(pinned_menu)
    def restore_from_tray(self):
        if self.webview_mode and self.webview_window is not None:
            try:
                _center_webview_lock_window(self.webview_window)
                self.webview_window.show()
                _center_webview_lock_window(self.webview_window)
                if getattr(self, "_webview_api", None) is not None:
                    self._webview_api._is_maximized = False
                self.webview_window.run_js("window.setWindowMaximized && window.setWindowMaximized(false)")
            except Exception:
                pass
            return
        if self.webview_mode:
            return
        if not self.authenticated:
            success = self._show_master_password_modal()
            if not success:
                return
            self.authenticated = True
        if not self.ui_built:
            if self.webview_mode:
                self._build_ui()
            else:
                self._build_legacy_ui()
                self.deiconify()
            self.load_cards()
            self.ui_built = True
        if not self.webview_mode:
            self.after(250, lambda: self.state('zoomed'))
            self.deiconify()
            self.lift()

    def _copy_to_clipboard(self, value):
        value = str(value)
        try:
            self.clipboard_clear()
            self.clipboard_append(value)
            if self._clipboard_clear_after is not None:
                try:
                    self.after_cancel(self._clipboard_clear_after)
                except Exception:
                    pass

            def clear_if_unchanged():
                self._clipboard_clear_after = None
                try:
                    if self.clipboard_get() == value:
                        self.clipboard_clear()
                except Exception:
                    pass

            self._clipboard_clear_after = self.after(30_000, clear_if_unchanged)
            return True
        except Exception:
            return False

    def copy_pinned(self, id_):
        if self.webview_mode:
            if self.webview_window is not None:
                try:
                    self.authenticated = False
                    self.fernet = None
                    if getattr(self, "_webview_api", None) is not None:
                        self._webview_api._pending_spreadsheet = None
                    _center_webview_lock_window(self.webview_window)
                    self.webview_window.show()
                    _center_webview_lock_window(self.webview_window)
                    if getattr(self, "_webview_api", None) is not None:
                        self._webview_api._is_maximized = False
                    self.webview_window.run_js(
                        f"window.setWindowMaximized && window.setWindowMaximized(false); window.lockVault && window.lockVault(); window.requestTrayUnlock && window.requestTrayUnlock({int(id_)})"
                    )
                except Exception:
                    pass
            return
        # Use master-password verification and show icon in the modal when copying from tray
        if self._verify_master_password(icon_id=id_):
            row = self.c.execute("SELECT title, password FROM passwords WHERE id=?", (id_,)).fetchone()
            if row:
                title, pwd_enc = row
                pwd = self.fernet.decrypt(pwd_enc.encode()).decode() if pwd_enc else ""
                # Copy silently and show non-blocking notification
                try:
                    self._copy_to_clipboard(pwd)
                    self.show_balloon("Copied", "Password copied to clipboard!")
                except Exception:
                    pass
    def show_balloon(self, title, msg):
        nid = NOTIFYICONDATA()
        nid.cbSize = sizeof(NOTIFYICONDATA)
        nid.hWnd = self.hwnd
        nid.uID = 99
        nid.uFlags = NIF_INFO
        nid.uVersion = 3
        nid.szInfoTitle = title.encode('utf-8')[:64]
        nid.szInfo = msg.encode('utf-8')[:256]
        nid.dwInfoFlags = NIIF_INFO
        shell32.Shell_NotifyIconA(NIM_MODIFY, byref(nid))
    # --- Setup modal: New or Import ---
    def _show_setup_modal(self):
        popup = ctk.CTkToplevel(self)
        popup.title("Black Hole — Setup")
        popup.configure(fg_color=BG)
        popup.resizable(False, False)
        popup.attributes("-topmost", True)
        PasswordManager.set_window_icon(popup)
        closed_by_user = {"val": True}
        def on_close():
            closed_by_user["val"] = True
            popup.grab_release()
            popup.destroy()
        popup.protocol("WM_DELETE_WINDOW", on_close)
        # Header
        ctk.CTkLabel(popup, text="Black Hole — Setup",
                     font=("Nunito", 16, "bold"),
                     text_color=TEXT, fg_color=BG).pack(pady=(16,6))
        ctk.CTkLabel(popup, text="Set up a new vault or import an existing one?",
                     text_color=ACCENT_DIM, fg_color=BG).pack(pady=(0,12))
        # Buttons
        btn_frame = ctk.CTkFrame(popup, fg_color=BG, corner_radius=0)
        btn_frame.pack(pady=(12,12))
        def setup_new():
            closed_by_user["val"] = False
            popup.grab_release()
            popup.destroy()
            self._setup_new()
        def setup_import():
            closed_by_user["val"] = False
            popup.grab_release()
            popup.destroy()
            self._setup_import()
        ctk.CTkButton(btn_frame, text="New Vault", command=setup_new,
                       fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=200).pack(side="left", padx=12)
        ctk.CTkButton(btn_frame, text="Import Vault", command=setup_import,
                       fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=200).pack(side="left", padx=12)
        safe_modal(popup)
        self.wait_window(popup)
        return not closed_by_user["val"]
    # --- Setup New ---
    def _setup_new(self):
        dir_path = filedialog.askdirectory(title="Select Folder for New Vault")
        if not dir_path:
            return False
        self.db_path = os.path.join(dir_path, "BlackHolePasswords.db")
        if os.path.exists(self.db_path):
            if not messagebox.askyesno("Overwrite?", "Database already exists. Overwrite?"):
                return False
        success = self._show_master_create_modal()
        if success:
            self._init_db()
            sync_key = urlsafe_b64encode(self.salt).decode()
            self._show_sync_key_display_popup(sync_key)
            # Persist settings (atomic write handled by helper)
            try:
                self._save_settings()
            except Exception:
                pass
        return success
    # --- Setup Import ---
    def _setup_import(self):
        file_path = filedialog.askopenfilename(title="Select Existing Vault DB", filetypes=[("Database Files", "*.db")])
        if not file_path:
            return False
        self.db_path = file_path
        # Prompt for sync key
        key_success = self._show_sync_key_modal()
        if not key_success:
            return False
        # Show master unlock modal
        unlock_success = self._show_master_unlock_modal()
        if not unlock_success:
            return False
        # Connect to DB and verify if possible
        self._init_db()
        try:
            row = self.c.execute("SELECT password FROM passwords WHERE password IS NOT NULL LIMIT 1").fetchone()
            if row and row[0]:
                self.fernet.decrypt(row[0].encode())
        except Exception:
            messagebox.showerror("Error", "Incorrect sync key or master password!")
            self.conn.close()
            self.conn = None
            self.c = None
            return False
        # Generate local verification
        self.settings["verification"] = self.fernet.encrypt(b"VERIFICATION").decode()
        self.settings["salt"] = urlsafe_b64encode(self.salt).decode()
        self.settings["db_path"] = self.db_path
        self.settings["master_password_set"] = True
        # Persist settings (atomic write handled by helper)
        try:
            self._save_settings()
        except Exception:
            pass
        return True
    # --- Sync Key input modal ---
    def _show_sync_key_modal(self):
        popup = ctk.CTkToplevel(self)
        popup.configure(fg_color=BG)
        popup.resizable(False, False)
        popup.title("Black Hole - Sync Key")
        popup.attributes("-topmost", True)
        PasswordManager.set_window_icon(popup)
        closed_by_user = {"val": True}
        def on_close():
            popup.grab_release()
            popup.destroy()
        popup.protocol("WM_DELETE_WINDOW", on_close)
        ctk.CTkLabel(popup, text="Enter Sync Key",
                     font=("Nunito", 16, "bold"),
                     text_color=TEXT, fg_color=BG).pack(pady=(16,6))
        frame = ctk.CTkFrame(popup, fg_color=CARD, corner_radius=8)
        frame.pack(padx=20, pady=8, fill="both", expand=False)
        sync_var = StringVar()
        sync_entry = ctk.CTkEntry(frame, placeholder_text="Sync Key",
                                  textvariable=sync_var, width=360, justify="center")
        sync_entry.pack(padx=12, pady=(12,6))
        def submit():
            try:
                decoded_salt = urlsafe_b64decode(sync_var.get())
                if len(decoded_salt) != 16:
                    raise ValueError("The sync key must contain a 16-byte salt.")
                self.salt = decoded_salt
                closed_by_user["val"] = False
                popup.grab_release()
                popup.destroy()
            except Exception:
                messagebox.showerror("Error", "Invalid sync key!", parent=popup)
        ctk.CTkButton(frame, text="Submit", command=submit,
                       fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM).pack(pady=(0,10))
        sync_entry.focus_set()
        safe_modal(popup)
        self.wait_window(popup)
        return not closed_by_user["val"]
    # --- Sync Key display popup ---
    def _show_sync_key_display_popup(self, sync_key):
        popup = ctk.CTkToplevel(self)
        popup.grab_set()
        popup.title("Black Hole - Sync Key")
        popup.configure(fg_color=BG)
        popup.resizable(False, False)
        popup.attributes("-topmost", True)
        PasswordManager.set_window_icon(popup)
        def on_close():
            popup.grab_release()
            popup.destroy()
        popup.protocol("WM_DELETE_WINDOW", on_close)
        ctk.CTkLabel(popup, text="Your Sync Key",
                     font=("Nunito", 16, "bold"),
                     text_color=TEXT, fg_color=BG).pack(pady=(16,6))
        ctk.CTkLabel(popup, text="Save this key securely to import on other devices.",
                     text_color=ACCENT_DIM, fg_color=BG).pack(pady=(0,12))
        frame = ctk.CTkFrame(popup, fg_color=CARD, corner_radius=8)
        frame.pack(padx=20, pady=8, fill="both", expand=False)
        key_var = StringVar(value=sync_key)
        key_entry = ctk.CTkEntry(frame, textvariable=key_var, width=360, justify="center", state="readonly")
        key_entry.pack(padx=12, pady=(12,6))
        def copy_key():
            self._copy_to_clipboard(sync_key)
            messagebox.showinfo("Copied", "Sync key copied to clipboard!", parent=popup)
        ctk.CTkButton(frame, text="Copy to Clipboard", command=copy_key,
                       fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM).pack(pady=(0,10))
        btn_frame = ctk.CTkFrame(popup, fg_color=BG, corner_radius=0)
        btn_frame.pack(pady=(12,12))
        ctk.CTkButton(btn_frame, text="OK", command=on_close,
                       fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=200).pack(side="left", padx=12)
        safe_modal(popup)
        self.wait_window(popup)
    # --- Master Create modal ---
    def _show_master_create_modal(self):
        popup = ctk.CTkToplevel(self)
        popup.grab_set()
        popup.title("Black Hole - Create Master Password")
        popup.configure(fg_color=BG)
        popup.resizable(False, False)
        popup.attributes("-topmost", True)
        PasswordManager.set_window_icon(popup)
        closed_by_user = {"val": True}
        def on_close():
            popup.grab_release()
            popup.destroy()
        popup.protocol("WM_DELETE_WINDOW", on_close)
        ctk.CTkLabel(popup, text="Black Hole — Master Password",
                     font=("Nunito", 16, "bold"),
                     text_color=TEXT, fg_color=BG).pack(pady=(16,6))
        ctk.CTkLabel(popup, text="Create a master password for your vault",
                     text_color=ACCENT_DIM, fg_color=BG).pack(pady=(0,12))
        frame = ctk.CTkFrame(popup, fg_color=CARD, corner_radius=8)
        frame.pack(padx=20, pady=8, fill="both", expand=False)
        pwd_var = StringVar()
        pwd_entry = ctk.CTkEntry(frame, placeholder_text="Master Password",
                                 show="*", textvariable=pwd_var,
                                 width=360, justify="center")
        pwd_entry.pack(padx=12, pady=(12,6))
        original_entry_color = pwd_entry.cget("fg_color")
        def toggle_pwd():
            pwd_entry.configure(show="" if pwd_entry.cget("show")=="*" else "*")
        ctk.CTkButton(frame, text="Show/Hide", width=120,
                       command=toggle_pwd, fg_color=ACCENT, text_color=BG,
                       hover_color=ACCENT_DIM).pack(pady=(0,10))
        btn_frame = ctk.CTkFrame(popup, fg_color=BG, corner_radius=0)
        btn_frame.pack(pady=(12,12))
        def mark_wrong():
            pwd_entry.configure(fg_color="#7a2d2d")
            try:
                geo_string = popup.geometry()
                parts = geo_string.split('+')
                size_part = parts[0]
                original_x = int(parts[1])
                original_y = int(parts[2])
            except Exception:
                return
            def shake_animation(step=0):
                try:
                    offsets = [10, -10, 10, -10, 5, -5, 0]
                    if step < len(offsets):
                        dx = offsets[step]
                        popup.geometry(f"{size_part}+{original_x + dx}+{original_y}")
                        popup.after(50, shake_animation, step + 1)
                    elif step == len(offsets):
                        popup.after(1000, lambda: pwd_entry.configure(fg_color=original_entry_color))
                except Exception:
                    pass
            shake_animation(0)
        def create_master():
            pwd = pwd_var.get() or ""
            if len(pwd) < 12:
                mark_wrong()
                messagebox.showerror("Error", "Use a master password with at least 12 characters.", parent=popup)
                return
            try:
                self.salt = os.urandom(16)
                key = derive_key(pwd, self.salt)
                self.fernet = Fernet(key)
                verif_enc = self.fernet.encrypt(b"VERIFICATION").decode()
                self.settings["salt"] = urlsafe_b64encode(self.salt).decode()
                self.settings["verification"] = verif_enc
                self.settings["db_path"] = self.db_path
                self.settings["master_password_set"] = True
            except Exception as e:
                mark_wrong()
                messagebox.showerror("Error", f"Failed to derive key: {e}", parent=popup)
                return
            closed_by_user["val"] = False
            popup.grab_release()
            popup.destroy()
        ctk.CTkButton(btn_frame, text="Create & Continue", command=create_master,
                       fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=200).pack(side="left", padx=12)
        ctk.CTkButton(btn_frame, text="Cancel", command=on_close, fg_color="#3a3a3a", width=120).pack(side="left", padx=6)
        pwd_entry.focus_set()
        pwd_entry.bind("<Return>", lambda e: create_master())
        safe_modal(popup)
        self.wait_window(popup)
        return not closed_by_user["val"] and self.fernet is not None
    # --- Master Unlock modal ---
    def _show_master_unlock_modal(self):
        popup = ctk.CTkToplevel(self)
        popup.grab_set()
        popup.configure(fg_color=BG)
        popup.resizable(False, False)
        popup.title("Black Hole - Master Password")
        popup.attributes("-topmost", True)
        PasswordManager.set_window_icon(popup)
        closed_by_user = {"val": True}
        def on_close():
            popup.grab_release()
            popup.destroy()
        popup.protocol("WM_DELETE_WINDOW", on_close)
        ctk.CTkLabel(popup, text="Black Hole — Master Password",
                     font=("Nunito", 16, "bold"),
                     text_color=TEXT, fg_color=BG).pack(pady=(16,6))
        ctk.CTkLabel(popup, text="Enter your master password to unlock",
                     text_color=ACCENT_DIM, fg_color=BG).pack(pady=(0,12))
        frame = ctk.CTkFrame(popup, fg_color=CARD, corner_radius=8)
        frame.pack(padx=20, pady=8, fill="both", expand=False)
        pwd_var = StringVar()
        pwd_entry = ctk.CTkEntry(frame, placeholder_text="Master Password",
                                 show="*", textvariable=pwd_var,
                                 width=360, justify="center")
        pwd_entry.pack(padx=12, pady=(12,6))
        original_entry_color = pwd_entry.cget("fg_color")
        def toggle_pwd():
            pwd_entry.configure(show="" if pwd_entry.cget("show")=="*" else "*")
        ctk.CTkButton(frame, text="Show/Hide", width=120,
                       command=toggle_pwd, fg_color=ACCENT, text_color=BG,
                       hover_color=ACCENT_DIM).pack(pady=(0,10))
        btn_frame = ctk.CTkFrame(popup, fg_color=BG, corner_radius=0)
        btn_frame.pack(pady=(12,12))
        pwd_entry.bind("<Return>", lambda event: unlock_master())
        def mark_wrong():
            pwd_entry.configure(fg_color="#7a2d2d")
            try:
                geo_string = popup.geometry()
                parts = geo_string.split('+')
                size_part = parts[0]
                original_x = int(parts[1])
                original_y = int(parts[2])
            except Exception:
                return
            def shake_animation(step=0):
                try:
                    offsets = [10, -10, 10, -10, 5, -5, 0]
                    if step < len(offsets):
                        dx = offsets[step]
                        popup.geometry(f"{size_part}+{original_x + dx}+{original_y}")
                        popup.after(50, shake_animation, step + 1)
                    elif step == len(offsets):
                        popup.after(1000, lambda: pwd_entry.configure(fg_color=original_entry_color))
                except Exception:
                    pass
            shake_animation(0)
        def unlock_master():
            pwd = pwd_var.get() or ""
            if not pwd:
                mark_wrong()
                messagebox.showerror("Error", "Master password required!", parent=popup)
                return
            try:
                key = derive_key(pwd, self.salt)
                fernet_test = Fernet(key)
                # For import / singularity, no verification yet, so skip or assume
                if "verification" in self.settings:
                    verif_dec = fernet_test.decrypt(self.settings["verification"].encode()).decode()
                    if verif_dec != "VERIFICATION":
                        raise ValueError("Verification failed")
                self.fernet = fernet_test
                closed_by_user["val"] = False
                popup.grab_release()
                popup.destroy()
            except Exception as e:
                mark_wrong()
                messagebox.showerror("Error", "Incorrect master password!", parent=popup)
        ctk.CTkButton(btn_frame, text="Unlock", command=unlock_master,
                       fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=200).pack(side="left", padx=12)
        ctk.CTkButton(btn_frame, text="Cancel", command=on_close, fg_color="#3a3a3a", width=120).pack(side="left", padx=6)
        pwd_entry.focus_set()
        safe_modal(popup)
        self.wait_window(popup)
        return not closed_by_user["val"] and self.fernet is not None
    # --- Auth modal for normal unlock ---
    def _show_master_password_modal(self):
        # This is for normal unlock after setup
        return self._show_master_unlock_modal()
    def _verify_master_password(self, icon_id=None):
        if getattr(self, 'in_singularity_export', False):
            return True
        if self.webview_mode:
            return bool(self.authenticated and self.fernet is not None)
        popup = ctk.CTkToplevel(self)
        popup.grab_set()
        popup.title("Black Hole - Master Password")
        popup.configure(fg_color=BG)
        popup.resizable(False, False)
        popup.attributes("-topmost", True)
        PasswordManager.set_window_icon(popup)
        verified = False
        closed_by_user = {"val": True}
        def on_close():
            popup.grab_release()
            popup.destroy()
        popup.protocol("WM_DELETE_WINDOW", on_close)
        # If an icon id was provided (e.g. copying from tray), try to load and show a small icon
        if icon_id is not None:
            try:
                icon_path = None
                for ext in ['.png', '.jpg', '.jpeg']:
                    possible = os.path.join(stored_icons_path, f"{icon_id}{ext}")
                    if os.path.exists(possible):
                        icon_path = possible
                        break
                if icon_path:
                    pil_img = Image.open(icon_path)
                    ctk_img = ctk.CTkImage(light_image=pil_img, size=(48, 48))
                    header_frame = ctk.CTkFrame(popup, fg_color=BG)
                    header_frame.pack(pady=(12,6))
                    ctk.CTkLabel(header_frame, image=ctk_img, text="").pack(side="left", padx=(8,12))
                    ctk.CTkLabel(header_frame, text="Verify Master Password",
                                 font=("Nunito", 14, "bold"),
                                 text_color=TEXT, fg_color=BG).pack(side="left")
                    ctk.CTkLabel(popup, text="Enter your master password to proceed",
                                 text_color=ACCENT_DIM, fg_color=BG).pack(pady=(6,8))
                else:
                    ctk.CTkLabel(popup, text="Verify Master Password",
                                 font=("Nunito", 16, "bold"),
                                 text_color=TEXT, fg_color=BG).pack(pady=(16,6))
                    ctk.CTkLabel(popup, text="Enter your master password to proceed",
                                 text_color=ACCENT_DIM, fg_color=BG).pack(pady=(0,12))
            except Exception:
                ctk.CTkLabel(popup, text="Verify Master Password",
                             font=("Nunito", 16, "bold"),
                             text_color=TEXT, fg_color=BG).pack(pady=(16,6))
                ctk.CTkLabel(popup, text="Enter your master password to proceed",
                                 text_color=ACCENT_DIM, fg_color=BG).pack(pady=(0,12))
        else:
            ctk.CTkLabel(popup, text="Verify Master Password",
                         font=("Nunito", 16, "bold"),
                         text_color=TEXT, fg_color=BG).pack(pady=(16,6))
            ctk.CTkLabel(popup, text="Enter your master password to proceed",
                         text_color=ACCENT_DIM, fg_color=BG).pack(pady=(0,12))
        frame = ctk.CTkFrame(popup, fg_color=CARD, corner_radius=8)
        frame.pack(padx=20, pady=8, fill="both", expand=False)
        pwd_var = StringVar()
        pwd_entry = ctk.CTkEntry(frame, placeholder_text="Master Password",
                                 show="*", textvariable=pwd_var,
                                 width=360, justify="center")
        pwd_entry.pack(padx=12, pady=(12,6))
        original_entry_color = pwd_entry.cget("fg_color")
        def toggle_pwd():
            pwd_entry.configure(show="" if pwd_entry.cget("show")=="*" else "*")
        ctk.CTkButton(frame, text="Show/Hide", width=120,
                       command=toggle_pwd, fg_color=ACCENT, text_color=BG,
                       hover_color=ACCENT_DIM).pack(pady=(0,10))
        btn_frame = ctk.CTkFrame(popup, fg_color=BG, corner_radius=0)
        btn_frame.pack(pady=(12,12))
        def mark_wrong():
            pwd_entry.configure(fg_color="#7a2d2d")
            try:
                geo_string = popup.geometry()
                parts = geo_string.split('+')
                size_part = parts[0]
                original_x = int(parts[1])
                original_y = int(parts[2])
            except Exception:
                return
            def shake_animation(step=0):
                try:
                    offsets = [10, -10, 10, -10, 5, -5, 0]
                    if step < len(offsets):
                        dx = offsets[step]
                        popup.geometry(f"{size_part}+{original_x + dx}+{original_y}")
                        popup.after(50, shake_animation, step + 1)
                    elif step == len(offsets):
                        popup.after(1000, lambda: pwd_entry.configure(fg_color=original_entry_color))
                except Exception:
                    pass
            shake_animation(0)
        def verify_master():
            nonlocal verified
            pwd = pwd_var.get() or ""
            if not pwd:
                mark_wrong()
                messagebox.showerror("Error", "Master password required!", parent=popup)
                return
            try:
                key = derive_key(pwd, self.salt)
                fernet_test = Fernet(key)
                if "verification" in self.settings:
                    verif_dec = fernet_test.decrypt(self.settings["verification"].encode()).decode()
                    if verif_dec != "VERIFICATION":
                        raise ValueError("Verification failed")
                self.fernet = fernet_test
                self.authenticated = True
                verified = True
                closed_by_user["val"] = False
                popup.grab_release()
                popup.destroy()
            except Exception as e:
                mark_wrong()
                messagebox.showerror("Error", "Incorrect master password!", parent=popup)
        ctk.CTkButton(btn_frame, text="Verify", command=verify_master,
                       fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=200).pack(side="left", padx=12)
        ctk.CTkButton(btn_frame, text="Cancel", command=on_close, fg_color="#3a3a3a", width=120).pack(side="left", padx=6)
        pwd_entry.focus_set()
        pwd_entry.bind("<Return>", lambda e: verify_master())
        safe_modal(popup)
        self.wait_window(popup)
        return not closed_by_user["val"] and verified
    # --- Initialize DB ---
    def _init_db(self):
        had_passwords_table = False
        self.conn = sqlite3.connect(self.db_path)
        self.c = self.conn.cursor()
        self.c.execute("PRAGMA secure_delete=ON")
        self.c.execute("PRAGMA foreign_keys=ON")
        had_passwords_table = self.c.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='passwords'"
        ).fetchone() is not None
        self.c.execute('''
            CREATE TABLE IF NOT EXISTS passwords (
                id INTEGER PRIMARY KEY,
                title TEXT,
                username TEXT,
                password TEXT,
                notes TEXT
            )
        ''')
        self.c.execute('''
            CREATE TABLE IF NOT EXISTS vault_metadata (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
        ''')
        self.c.execute('''
            CREATE TABLE IF NOT EXISTS vault_sections (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                icon TEXT NOT NULL,
                position INTEGER NOT NULL DEFAULT 0
            )
        ''')
        self.c.execute('''
            CREATE TABLE IF NOT EXISTS section_entries (
                section_id INTEGER NOT NULL REFERENCES vault_sections(id) ON DELETE CASCADE,
                entry_id INTEGER NOT NULL REFERENCES passwords(id) ON DELETE CASCADE,
                position INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (section_id, entry_id)
            )
        ''')
        self.c.execute(
            "INSERT OR IGNORE INTO vault_metadata (key, value) VALUES ('encryption_version', ?)",
            ("1" if had_passwords_table else "2",),
        )
        self.conn.commit()
        # Migration: Drop icon_path column if it exists from old databases
        try:
            self.c.execute("PRAGMA table_info(passwords)")
            columns = [col[1] for col in self.c.fetchall()]
            if "icon_path" in columns:
                # Create new table without icon_path
                self.c.execute('''
                    CREATE TABLE passwords_new (
                        id INTEGER PRIMARY KEY,
                        title TEXT,
                        username TEXT,
                        password TEXT,
                        notes TEXT
                    )
                ''')
                # Copy data from old table
                self.c.execute("INSERT INTO passwords_new SELECT id, title, username, password, notes FROM passwords")
                # Drop old table and rename new one
                self.c.execute("DROP TABLE passwords")
                self.c.execute("ALTER TABLE passwords_new RENAME TO passwords")
                self.conn.commit()
        except Exception as e:
            pass
        # Clean up any orphaned stored icons not associated with DB ids
        try:
            self._cleanup_orphaned_icons()
        except Exception:
            pass
        self._finish_vault_encryption_cleanup()

    def _vault_encryption_version(self):
        if self.c is None:
            return 1
        try:
            row = self.c.execute(
                "SELECT value FROM vault_metadata WHERE key='encryption_version'"
            ).fetchone()
        except sqlite3.Error:
            return 1
        if not row:
            return 1
        try:
            version = int(row[0])
        except (TypeError, ValueError) as error:
            raise RuntimeError("This vault has an invalid encryption version marker.") from error
        if version not in (1, 2):
            raise RuntimeError(f"This vault uses unsupported encryption version {version}.")
        return version

    def _set_vault_encryption_version(self, version):
        if version not in (1, 2) or self.c is None or self.conn is None:
            raise ValueError("Unsupported vault encryption version.")
        self.c.execute(
            "INSERT OR REPLACE INTO vault_metadata (key, value) VALUES ('encryption_version', ?)",
            (str(version),),
        )
        self.conn.commit()

    def _vault_encryption_cleanup_pending(self):
        if self.c is None:
            return False
        try:
            row = self.c.execute(
                "SELECT value FROM vault_metadata WHERE key='encryption_cleanup_pending'"
            ).fetchone()
            return bool(row and row[0] == "1")
        except sqlite3.Error:
            return False

    def _finish_vault_encryption_cleanup(self):
        if not self._vault_encryption_cleanup_pending():
            return True
        try:
            def checkpoint_wal():
                checkpoint = self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                try:
                    result = checkpoint.fetchone()
                    if result and result[0]:
                        raise sqlite3.OperationalError("The vault database is still in use.")
                finally:
                    checkpoint.close()

            secure_delete = self.conn.execute("PRAGMA secure_delete=ON")
            try:
                secure_delete.fetchall()
            finally:
                secure_delete.close()
            checkpoint_wal()
            self.conn.execute("VACUUM")
            checkpoint_wal()
            self.c.execute(
                "UPDATE vault_metadata SET value='0' WHERE key='encryption_cleanup_pending'"
            )
            self.conn.commit()
            return True
        except Exception as error:
            try:
                self.conn.rollback()
            except Exception:
                pass
            _bootstrap_log(f"Vault encryption cleanup will be retried: {error}")
            return False

    def _encrypt_vault_field(self, value, always=False, version=None):
        value = "" if value is None else str(value)
        encryption_version = self._vault_encryption_version() if version is None else version
        if not value or (not always and encryption_version < 2):
            return value
        if self.fernet is None:
            raise RuntimeError("Unlock the vault before encrypting its fields.")
        return self.fernet.encrypt(value.encode("utf-8")).decode("ascii")

    def _decrypt_vault_field(self, value, always=False, version=None):
        if value is None or value == "":
            return ""
        encryption_version = self._vault_encryption_version() if version is None else version
        if not always and encryption_version < 2:
            return str(value)
        if self.fernet is None:
            raise RuntimeError("Unlock the vault before decrypting its fields.")
        return self.fernet.decrypt(str(value).encode("ascii")).decode("utf-8")

    def _decode_vault_entry_fields(self, title, username, password, notes, version=None):
        version = self._vault_encryption_version() if version is None else version
        return (
            "" if title is None else str(title),
            self._decrypt_vault_field(username, version=version),
            self._decrypt_vault_field(password, always=True, version=version),
            self._decrypt_vault_field(notes, version=version),
        )

    def _fernet_valid_for_vault(self, candidate):
        verification = self.settings.get("verification")
        try:
            if verification:
                return candidate.decrypt(verification.encode("ascii")) == b"VERIFICATION"
            version = self._vault_encryption_version()
            if version >= 2:
                rows = self.c.execute(
                    "SELECT username, password, notes FROM passwords WHERE "
                    "COALESCE(username, '') != '' OR COALESCE(password, '') != '' OR COALESCE(notes, '') != '' LIMIT 1"
                ).fetchone()
            else:
                rows = self.c.execute(
                    "SELECT password FROM passwords WHERE password IS NOT NULL AND password != '' LIMIT 1"
                ).fetchone()
            if not rows:
                return False
            token = next((value for value in rows if value), None)
            if token is None:
                return False
            candidate.decrypt(str(token).encode("ascii"))
            return True
        except Exception:
            return False
    def _cleanup_orphaned_icons(self):
        """Remove image files in `stored_icons_path` that are not associated with any password id in the DB."""
        try:
            # Fetch all ids from the passwords table
            self.c.execute("SELECT id FROM passwords")
            rows = self.c.fetchall()
            valid_ids = {str(r[0]) for r in rows}
            # Allowed image extensions
            exts = {'.png', '.jpg', '.jpeg'}
            for fname in os.listdir(stored_icons_path):
                try:
                    base, ext = os.path.splitext(fname)
                    if ext.lower() not in exts:
                        continue
                    # If basename is not a valid id, remove the file
                    if base not in valid_ids:
                        path = os.path.join(stored_icons_path, fname)
                        try:
                            os.remove(path)
                        except Exception:
                            pass
                except Exception:
                    # Ignore malformed filenames
                    pass
        except Exception:
            # If DB not ready or other error, silently skip cleanup
            pass
    # --- Save Order ---
    def _save_order(self):
        data = {
            "mode": self.order_mode,
            "custom_order": self.custom_order
        }
        try:
            with open(order_path, "w", encoding="utf-8") as f:
                json.dump(data, f)
        except Exception:
            pass
    # --- Save Pinned ---
    def _save_pinned(self):
        try:
            with open(pinned_path, "w", encoding="utf-8") as f:
                json.dump({"pinned": self.pinned}, f)
        except Exception:
            pass
    # --- Save Settings ---
    def _save_settings(self):
        """Persist settings atomically and ensure data is flushed to disk."""
        try:
            temp_path = settings_path + ".tmp"
            # Write to a temp file first to avoid truncation / partial writes
            with open(temp_path, "w", encoding="utf-8") as f:
                json.dump(self.settings, f, indent=2)
                f.flush()
                os.fsync(f.fileno())
            # Replace atomically
            os.replace(temp_path, settings_path)
        except Exception as e:
            # Best-effort fallback and write a diagnostic to stderr for troubleshooting
            try:
                with open(settings_path, "w", encoding="utf-8") as f:
                    json.dump(self.settings, f, indent=2)
                    f.flush()
                    os.fsync(f.fileno())
            except Exception:
                pass
            try:
                print(f"Failed to save settings: {e}", file=sys.stderr)
            except Exception:
                pass
    # --- Apply Theme ---
    def _apply_theme(self, theme_mode):
        """Apply theme based on mode: 'light', 'dark', or 'system'"""
        global current_theme, BG, CARD, CARD_HOVER, ACCENT, ACCENT_DIM, TEXT, BLACK_HOLE_WIDE_LOGO
   
        if theme_mode == "system":
            # Use CTK default appearance (respects system settings)
            ctk.set_appearance_mode("system")
        elif theme_mode == "light":
            ctk.set_appearance_mode("light")
        else: # "dark" or any other value defaults to dark
            ctk.set_appearance_mode("dark")
   
        # Detect the actual appearance mode
        current_theme = "dark" if ctk.get_appearance_mode() == "Dark" else "light"
   
        # Update global color variables
        theme_colors = THEMES[current_theme]
        BG = theme_colors["BG"]
        CARD = theme_colors["CARD"]
        CARD_HOVER = theme_colors["CARD_HOVER"]
        ACCENT = theme_colors["ACCENT"]
        ACCENT_DIM = theme_colors["ACCENT_DIM"]
        TEXT = theme_colors["TEXT"]
        BLACK_HOLE_WIDE_LOGO = theme_colors["BLACK_HOLE_WIDE_LOGO"]
   
        try:
            ctk.set_default_color_theme("dark-blue")
        except Exception:
            pass
    # --- WebView UI and legacy fallback ---
    def _build_ui(self):
        self.webview_mode = True

    def _build_legacy_ui(self):
        header = ctk.CTkFrame(self, fg_color=BG)
        header.pack(fill="x", padx=16, pady=(14, 0))

        top_row = ctk.CTkFrame(header, fg_color=BG)
        top_row.pack(fill="x")
        pil_image_bh = Image.open(BLACK_HOLE_WIDE_LOGO)
        bh_width, bh_height = pil_image_bh.size
        new_width_bh = 144
        new_height_bh = int((new_width_bh / bh_width) * bh_height)
        bh_ctk_image = ctk.CTkImage(
            light_image=pil_image_bh,
            dark_image=pil_image_bh,
            size=(new_width_bh, new_height_bh)
        )
        bh_label = ctk.CTkLabel(top_row, image=bh_ctk_image, text="")
        bh_label.pack(side="left", padx=(2, 12), pady=(2, 6))

        actions = ctk.CTkFrame(top_row, fg_color=BG)
        actions.pack(side="right", padx=(8, 0))
        ctk.CTkButton(
            actions, text="Add Entry", command=self.create_new_card,
            fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM,
            width=98, height=34, font=("Nunito", 12, "bold")
        ).pack(side="left", padx=4)
        self.more_actions = ctk.CTkOptionMenu(
            actions,
            values=["Import", "Export", "Show Sync Key", "About"],
            command=self._handle_more_action,
            width=108,
            height=34,
            font=("Nunito", 12),
            fg_color=CARD,
            button_color=ACCENT,
            button_hover_color=ACCENT_DIM,
            text_color=TEXT,
            variable=StringVar(value="More"),
        )
        self.more_actions.pack(side="left", padx=4)
        ctk.CTkButton(
            actions, text="Settings", command=self.show_settings_popup,
            fg_color=CARD, text_color=TEXT, hover_color=CARD_HOVER,
            width=80, height=34, font=("Nunito", 12)
        ).pack(side="left", padx=4)

        search_subframe = ctk.CTkFrame(header, fg_color=BG)
        search_subframe.pack(pady=(8, 0), fill="x")
        self.search_var = StringVar()
        self.search_entry = ctk.CTkEntry(
            search_subframe,
            textvariable=self.search_var,
            placeholder_text="Search entries by title",
            height=36,
        )
        self.search_entry.pack(side="left", fill="x", expand=True)
        self.search_timer = None
        self.search_entry.bind("<KeyRelease>", lambda e: self.debounced_search())

        self.clear_search_btn = ctk.CTkButton(
            search_subframe,
            text="Clear",
            command=self._clear_search,
            fg_color=CARD,
            text_color=TEXT,
            hover_color=CARD_HOVER,
            width=58,
            height=36,
            font=("Nunito", 11),
        )
        self.clear_search_btn.pack(side="left", padx=(6, 12))

        sort_frame = ctk.CTkFrame(search_subframe, fg_color=BG)
        sort_frame.pack(side="right")
        ctk.CTkLabel(sort_frame, text="Sort", font=("Nunito", 12), text_color=TEXT).pack(side="left", padx=(4, 6))
        sort_values = ["Default", "Title A-Z", "Title Z-A", "Custom"]
        display_mode = {
            "default": "Default",
            "a-z": "Title A-Z",
            "z-a": "Title Z-A",
            "custom": "Custom"
        }.get(self.order_mode, "Default")
        self.sort_var = StringVar(value=display_mode)
        self.sort_combo = ctk.CTkComboBox(
            sort_frame,
            values=sort_values,
            variable=self.sort_var,
            width=118,
            height=36,
            font=("Nunito", 12),
            command=self._change_sort,
            state="readonly",
        )
        self.sort_combo.pack(side="left")
        if self.order_mode == "custom":
            self.edit_order_btn = ctk.CTkButton(
                sort_frame,
                text="Edit Order",
                command=self.edit_custom_order,
                fg_color=ACCENT,
                text_color=BG,
                hover_color=ACCENT_DIM,
                width=84,
                height=36,
                font=("Nunito", 11),
            )
            self.edit_order_btn.pack(side="left", padx=(6, 0))

        self._update_search_buttons()

        self.cards_frame = ctk.CTkScrollableFrame(self, fg_color=BG, corner_radius=10)
        self.cards_frame.pack(padx=16, pady=(12, 16), fill="both", expand=True)
        self._card_reflow_after = None
        self._cards_scroll_after = None
        self._cards_scroll_pending_units = 0
        self._back_to_top_scroll_after = None
        self._back_to_top_after = None
        self._last_card_columns = None
        self._last_card_width = None
        self.cards_frame.bind("<Configure>", self._schedule_card_reflow)

        # Back to top button
        self.back_to_top_btn = ctk.CTkButton(self, text="Back to Top", command=self.scroll_to_top, width=140, height=44, fg_color=ACCENT, text_color=BG, font=("Nunito", 13, "bold"), corner_radius=8, border_width=2, border_color=BG)
        self.back_to_top_btn.place(relx=0.5, rely=1.0, anchor="center") # start below screen
        self.back_to_top_btn.place_forget() # hide initially
        canvas = self.cards_frame._parent_canvas
        # Replace CustomTkinter's one-unit wheel handler with a faster eased scroll.
        canvas.configure(yscrollincrement=20)
        for sequence in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
            canvas.unbind(sequence)
            canvas.bind(sequence, self._on_cards_mousewheel, add="+")
        self.bind_all("<MouseWheel>", self._on_cards_mousewheel, add="+")
        self.bind_all("<Button-4>", self._on_cards_mousewheel, add="+")
        self.bind_all("<Button-5>", self._on_cards_mousewheel, add="+")
        self.cards_frame._parent_canvas.bind("<ButtonRelease-1>", lambda _e: self.check_back_to_top(), add="+")
        scrollbar = getattr(self.cards_frame, "_scrollbar", None)
        if scrollbar is not None:
            scrollbar.bind("<ButtonRelease-1>", lambda _e: self.check_back_to_top(), add="+")
        # Keyboard bindings for main window
        self.bind("<Control-f>", lambda e: self.search_entry.focus())
        self.bind("<Control-s>", lambda e: self.export_popup())
        self.bind("<Prior>", lambda e: self._scroll_cards(-1, "pages"))
        self.bind("<Next>", lambda e: self._scroll_cards(1, "pages"))
        if self.settings.get("check_updates_on_startup", True):
            self.check_for_update(True)

    def _activate_legacy_ui(self):
        self.webview_mode = False
        self.webview_window = None
        self.webview_loaded = False
        messagebox.showwarning(
            "WebView2 unavailable",
            "Black Hole could not start the embedded Microsoft Edge WebView2 window, so it opened the built-in compatibility interface. Install the Microsoft Edge WebView2 Runtime and restart Black Hole for the new interface.",
            parent=self,
        )
        if self.authenticated:
            self._build_legacy_ui()
            self.deiconify()
            self.state("zoomed")
            self.load_cards()
            self.ui_built = True

    def _handle_webview_closing(self):
        if self._allow_webview_close:
            return True
        if self.settings.get("minimize_to_tray", False):
            self.after(0, self._hide_webview_to_tray)
        else:
            self.after(0, self.exit_app)
        return False

    def _hide_webview_to_tray(self):
        self.authenticated = False
        self.fernet = None
        if getattr(self, "_webview_api", None) is not None:
            self._webview_api._pending_spreadsheet = None
        if self.webview_window is not None:
            try:
                self.webview_window.run_js("window.lockVault && window.lockVault()")
            except Exception:
                pass
            try:
                self.webview_window.hide()
            except Exception:
                pass

    def _mark_webview_loaded(self):
        self.webview_loaded = True

    def _refresh_webview(self):
        if self.webview_window is not None and self.webview_loaded:
            try:
                self.webview_window.run_js("window.refreshEntries && window.refreshEntries(true)")
            except Exception:
                pass

    def _open_web_dialog(self, action):
        if self.webview_window is None or not self.webview_loaded:
            return False
        try:
            self.webview_window.run_js(f"window.openAction && window.openAction({json.dumps(str(action))})")
            return True
        except Exception:
            return False

    def _handle_more_action(self, action):
        actions = {
            "Import": self.import_popup,
            "Export": self.export_popup,
            "Show Sync Key": self.reshow_sync_key_display_popup,
            "About": self.show_about,
        }
        if action in actions:
            actions[action]()
        self.more_actions.set("More")

    def _card_layout_for_width(self, width):
        gap = 20
        min_card_width = 280
        max_card_width = 360
        available_width = max(min_card_width, width - 20)
        columns = max(1, min(6, (available_width + gap) // (min_card_width + gap)))
        card_width = min(max_card_width, (available_width - gap * (columns - 1)) // columns)
        return int(columns), int(max(min_card_width, card_width))

    def _schedule_card_reflow(self, _event=None):
        if self._card_reflow_after is not None:
            self.after_cancel(self._card_reflow_after)
        self._card_reflow_after = self.after(220, self._reflow_cards_if_needed)

    def _reflow_cards_if_needed(self):
        self._card_reflow_after = None
        if not hasattr(self, "cards_frame"):
            return
        columns, card_width = self._card_layout_for_width(self.cards_frame.winfo_width())
        if columns == self._last_card_columns and card_width == self._last_card_width:
            return
        current_scroll = self.cards_frame._parent_canvas.yview()[0]
        self.load_cards()
        self.cards_frame._parent_canvas.yview_moveto(current_scroll)
        self.check_back_to_top()
    def scroll_to_top(self):
        if self._cards_scroll_after is not None:
            try:
                self.after_cancel(self._cards_scroll_after)
            except Exception:
                pass
            self._cards_scroll_after = None
        if self._back_to_top_scroll_after is not None:
            try:
                self.after_cancel(self._back_to_top_scroll_after)
            except Exception:
                pass
            self._back_to_top_scroll_after = None
        self._cards_scroll_pending_units = 0
        start = self.cards_frame._parent_canvas.yview()[0]
        if start <= 0:
            self.check_back_to_top()
            return
        started = time.perf_counter()

        def step():
            progress = min(1.0, (time.perf_counter() - started) / 0.2)
            eased = 1 - (1 - progress) ** 3
            self.cards_frame._parent_canvas.yview_moveto(start * (1 - eased))
            self.check_back_to_top()
            if progress < 1.0:
                self._back_to_top_scroll_after = self.after(16, step)
            else:
                self._back_to_top_scroll_after = None
                self.check_back_to_top()

        step()

    def _bind_card_mousewheel(self, widget):
        for sequence in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
            widget.bind(sequence, self._on_cards_mousewheel, add="+")
        for child in widget.winfo_children():
            self._bind_card_mousewheel(child)

    def _scroll_cards(self, amount, what="units"):
        distance = self.cards_frame._parent_canvas.winfo_height() * 0.85 if what == "pages" else 48
        self._animate_cards_scroll_by(amount * distance)
        return "break"

    def _animate_cards_scroll_by(self, distance):
        if self._back_to_top_scroll_after is not None:
            try:
                self.after_cancel(self._back_to_top_scroll_after)
            except Exception:
                pass
            self._back_to_top_scroll_after = None
        units = int(round(distance / 20))
        if units == 0:
            return
        self._cards_scroll_pending_units += units
        if self._cards_scroll_after is not None:
            return

        def step():
            self._cards_scroll_after = None
            pending = self._cards_scroll_pending_units
            scroll_units = max(-2, min(2, pending))
            self.cards_frame._parent_canvas.yview_scroll(scroll_units, "units")
            self._cards_scroll_pending_units -= scroll_units
            self.check_back_to_top()
            if self._cards_scroll_pending_units:
                self._cards_scroll_after = self.after(16, step)
            else:
                self._cards_scroll_after = None

        step()

    def _on_cards_mousewheel(self, event):
        try:
            if event.widget.winfo_toplevel() is not self:
                return None
            left = self.cards_frame.winfo_rootx()
            top = self.cards_frame.winfo_rooty()
            right = left + self.cards_frame.winfo_width()
            bottom = top + self.cards_frame.winfo_height()
            if not (left <= event.x_root <= right and top <= event.y_root <= bottom):
                return None
        except Exception:
            return None
        if getattr(event, "num", None) == 4:
            distance = -110
        elif getattr(event, "num", None) == 5:
            distance = 110
        else:
            delta = getattr(event, "delta", 0)
            if not delta:
                return None
            distance = -(delta / 120) * 110
        self._animate_cards_scroll_by(distance)
        return "break"

    def check_back_to_top(self):
        if not hasattr(self, "cards_frame"):
            return
        yview = self.cards_frame._parent_canvas.yview()
        if yview[0] > 0.1: # scrolled down more than 10%
            if not self.back_to_top_btn.winfo_ismapped(): # if not visible
                self.animate_button_in()
        else:
            if self._back_to_top_after is not None:
                try:
                    self.after_cancel(self._back_to_top_after)
                except Exception:
                    pass
                self._back_to_top_after = None
            self.back_to_top_btn.place_forget()
    def animate_button_in(self):
        self.back_to_top_btn.place(relx=0.5, rely=1.0, anchor="center")
        self.back_to_top_btn.lift() # bring to front
        started = time.perf_counter()
        def step():
            self._back_to_top_after = None
            progress = min(1.0, (time.perf_counter() - started) / 0.18)
            eased = 1 - (1 - progress) ** 3
            self.back_to_top_btn.place(relx=0.5, rely=1.0 - 0.05 * eased, anchor="center")
            if progress < 1.0:
                self._back_to_top_after = self.after(16, step)
            else:
                self.back_to_top_btn.place(relx=0.5, rely=0.95, anchor="center")
        step()
    def import_popup(self):
        if self.webview_mode:
            self._open_web_dialog("Import")
            return
        popup = ctk.CTkToplevel(self)
        popup.title("Import")
        popup.configure(fg_color=BG)
        popup.resizable(False, False)
        PasswordManager.set_window_icon(popup)
        ctk.CTkLabel(popup, text="Import Options", font=("Nunito", 16, "bold"),
                     text_color=TEXT).pack(pady=(14, 6))
        frame = ctk.CTkFrame(popup, fg_color=CARD, corner_radius=8)
        frame.pack(padx=16, pady=(0, 12), fill="both", expand=True)
        def open_import_passwords():
            popup.destroy()
            self.after(50, self.import_spreadsheet)
        def open_import_icons():
            popup.destroy()
            self.after(50, self.import_icon_bundle)
        def open_decode_singularity():
            popup.destroy()
            self.after(50, self.decode_singularity)
        ctk.CTkButton(frame, text="Import Passwords (Spreadsheet)", command=open_import_passwords,
                      fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=260).pack(pady=(12, 6), padx=12)
        ctk.CTkButton(frame, text="Import Icon Pack (.hawking)", command=open_import_icons,
                      fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=260).pack(pady=(0, 12), padx=12)
        ctk.CTkButton(frame, text="Decode Singularity (.singularity)", command=open_decode_singularity,
                      fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=260).pack(pady=(0, 12), padx=12)
        safe_modal(popup)
        self.wait_window(popup)
    def import_spreadsheet(self):
        file_path = filedialog.askopenfilename(title="Select Spreadsheet", filetypes=[("Excel files", "*.xlsx"), ("CSV files", "*.csv")])
        if not file_path:
            return
        ext = os.path.splitext(file_path)[1].lower()
        try:
            if ext == '.xlsx':
                df = pd.read_excel(file_path)
            elif ext == '.csv':
                df = pd.read_csv(file_path)
            else:
                messagebox.showerror("Error", "Unsupported file type")
                return
        except Exception as e:
            messagebox.showerror("Error", f"Failed to read file: {e}")
            return
        columns = list(df.columns)
        columns = [str(col) for col in columns]
        popup = ctk.CTkToplevel(self)
        popup.title("Map Columns")
        popup.configure(fg_color=BG)
        popup.resizable(False, False)
        PasswordManager.set_window_icon(popup)
        ctk.CTkLabel(popup, text="Map Spreadsheet Columns", font=("Nunito", 16, "bold"), text_color=TEXT).pack(pady=(16,6))
        frame = ctk.CTkFrame(popup, fg_color=CARD, corner_radius=8)
        frame.pack(padx=20, pady=8, fill="both")
        # Title
        ctk.CTkLabel(frame, text="Title (required):", text_color=TEXT).pack(anchor="w", padx=12, pady=(12,0))
        title_var = StringVar()
        title_combo = ctk.CTkComboBox(frame, values=columns, variable=title_var, width=360)
        title_combo.pack(padx=12, pady=(0,6))
        # Username
        ctk.CTkLabel(frame, text="Username:", text_color=TEXT).pack(anchor="w", padx=12, pady=(6,0))
        user_var = StringVar(value="None")
        user_combo = ctk.CTkComboBox(frame, values=["None"] + columns, variable=user_var, width=360)
        user_combo.pack(padx=12, pady=(0,6))
        # Password
        ctk.CTkLabel(frame, text="Password:", text_color=TEXT).pack(anchor="w", padx=12, pady=(6,0))
        pwd_var = StringVar(value="None")
        pwd_combo = ctk.CTkComboBox(frame, values=["None"] + columns, variable=pwd_var, width=360)
        pwd_combo.pack(padx=12, pady=(0,6))
        # Notes
        ctk.CTkLabel(frame, text="Notes:", text_color=TEXT).pack(anchor="w", padx=12, pady=(6,0))
        notes_var = StringVar(value="None")
        notes_combo = ctk.CTkComboBox(frame, values=["None"] + columns, variable=notes_var, width=360)
        notes_combo.pack(padx=12, pady=(0,12))
        def do_import():
            title_col = title_var.get()
            if not title_col:
                messagebox.showerror("Error", "Title column required!", parent=popup)
                return
            user_col = user_var.get() if user_var.get() != "None" else None
            pwd_col = pwd_var.get() if pwd_var.get() != "None" else None
            notes_col = notes_var.get() if notes_var.get() != "None" else None
            count = 0
            new_ids = []
            for _, row in df.iterrows():
                title = row[title_col] if title_col in row else ""
                if pd.isna(title) or not str(title).strip():
                    continue
                user = row[user_col] if user_col and user_col in row else ""
                pwd = row[pwd_col] if pwd_col and pwd_col in row else ""
                notes = row[notes_col] if notes_col and notes_col in row else ""
                version = self._vault_encryption_version()
                enc_user = self._encrypt_vault_field(str(user), version=version)
                enc_pwd = self._encrypt_vault_field(str(pwd), always=True, version=version)
                enc_notes = self._encrypt_vault_field(str(notes), version=version)
                self.c.execute("INSERT INTO passwords (title, username, password, notes) VALUES (?, ?, ?, ?)",
                               (str(title), enc_user, enc_pwd, enc_notes))
                self.conn.commit()
                count += 1
                if self.order_mode == "custom":
                    new_ids.append(self.c.lastrowid)
            if self.order_mode == "custom" and new_ids:
                self.custom_order.extend(new_ids)
                self._save_order()
            popup.destroy()
            self.load_cards()
            messagebox.showinfo("Imported", f"Imported {count} entries successfully.")
        ctk.CTkButton(popup, text="Import", command=do_import, fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM).pack(pady=(0,12))
        safe_modal(popup)
        self.wait_window(popup)
    def decode_singularity(self):
        file_path = filedialog.askopenfilename(
            title="Select Singularity Vault",
            filetypes=[("Black Hole Vaults", "*.singularity *.singularity2")]
        )
        if not file_path:
            return
        progress_popup = ctk.CTkToplevel(self)
        progress_popup.title("Loading Singularity")
        progress_popup.configure(fg_color=BG)
        progress_popup.resizable(False, False)
        PasswordManager.set_window_icon(progress_popup)
        ctk.CTkLabel(progress_popup, text="Loading singularity file...",
                     font=("Nunito", 14, "bold"), text_color=TEXT).pack(pady=(12, 6), padx=16)
        progress_bar = ctk.CTkProgressBar(progress_popup, width=320, mode="indeterminate")
        progress_bar.pack(pady=(0, 12), padx=16)
        progress_bar.start()
        safe_modal(progress_popup)
        progress_popup.update_idletasks()
        try:
            conn = sqlite3.connect(file_path)
            cur = conn.cursor()
            cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='passwords'")
            if not cur.fetchone():
                raise Exception("Missing passwords table")
        except Exception as e:
            progress_bar.stop()
            progress_popup.destroy()
            messagebox.showerror("Error", f"Invalid singularity file: {e}")
            return
        finally:
            try:
                conn.close()
            except Exception:
                pass
        progress_bar.stop()
        progress_popup.destroy()

        # === NEW: Prompt for singularity-specific sync key + master password ===
        old_salt = self.salt
        old_fernet = self.fernet
        old_verif = self.settings.get("verification")
        foreign_fernet = None
        success = False
        try:
            # 1. Sync key (salt)
            if not self._show_sync_key_modal():
                return
            foreign_salt_temp = self.salt

            # Temporarily remove verification so unlock modal skips check
            if "verification" in self.settings:
                del self.settings["verification"]

            # 2. Master password
            if not self._show_master_unlock_modal():
                return
            foreign_fernet = self.fernet

            # 3. Quick sanity test against an encrypted field in the vault.
            temp_conn = sqlite3.connect(file_path)
            temp_c = temp_conn.cursor()
            metadata = temp_c.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='vault_metadata'"
            ).fetchone()
            version_row = temp_c.execute(
                "SELECT value FROM vault_metadata WHERE key='encryption_version'"
            ).fetchone() if metadata else None
            foreign_version = int(version_row[0]) if version_row else 1
            if foreign_version >= 2:
                row = temp_c.execute(
                    "SELECT username, password, notes FROM passwords WHERE "
                    "COALESCE(username, '') != '' OR COALESCE(password, '') != '' OR COALESCE(notes, '') != '' LIMIT 1"
                ).fetchone()
                token = next((value for value in row if value), None) if row else None
            else:
                row = temp_c.execute(
                    "SELECT password FROM passwords WHERE password IS NOT NULL AND password != '' LIMIT 1"
                ).fetchone()
                token = row[0] if row else None
            temp_conn.close()
            if token:
                foreign_fernet.decrypt(token.encode())  # will raise if wrong key

            success = True
        except Exception as e:
            messagebox.showerror("Error", f"Incorrect sync key or master password for this singularity vault!\n\n{e}")
            return
        finally:
            # Restore original vault state
            self.salt = old_salt
            self.fernet = old_fernet
            if old_verif is not None:
                self.settings["verification"] = old_verif
            else:
                self.settings.pop("verification", None)

        if success and foreign_fernet:
            self._singularity_export_popup(file_path, foreign_fernet=foreign_fernet)
    def _singularity_export_popup(self, file_path, foreign_fernet=None):
        popup = ctk.CTkToplevel(self)
        popup.title("Decode Singularity")
        popup.configure(fg_color=BG)
        popup.geometry("920x500")
        popup.resizable(False, False)
        PasswordManager.set_window_icon(popup)
        ctk.CTkLabel(popup, text="Export From Singularity", font=("Nunito", 14, "bold"),
                     text_color=TEXT, fg_color=BG).pack(pady=(12, 6))
        export_frame = ctk.CTkScrollableFrame(popup, fg_color=BG, width=400, height=210)
        export_frame.pack(pady=12, padx=12, fill="both", expand=True)
        def add_section(parent, name):
            section = ctk.CTkFrame(parent, fg_color=CARD, corner_radius=8)
            section.pack(fill="x", pady=10, padx=10)
            ctk.CTkLabel(section, text=name, font=("Nunito", 16, "bold"),
                         text_color=TEXT).pack(pady=5)
            btn_frame = ctk.CTkFrame(section, fg_color=CARD)
            btn_frame.pack(pady=5)
            return btn_frame
        def run_export(export_func):
            self._run_singularity_export(file_path, export_func, foreign_fernet=foreign_fernet)
        doc_btns = add_section(export_frame, "Documents")
        ctk.CTkButton(doc_btns, text=".docx", command=lambda: run_export(self.export_docx),
                      fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM,
                      width=120).pack(side="left", padx=5)
        ctk.CTkButton(doc_btns, text=".odt", command=lambda: run_export(self.export_odt),
                      fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM,
                      width=120).pack(side="left", padx=5)
        ctk.CTkButton(doc_btns, text=".txt", command=lambda: run_export(self.export_txt),
                      fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM,
                      width=120).pack(side="left", padx=5)
        sheet_btns = add_section(export_frame, "Spreadsheets")
        ctk.CTkButton(sheet_btns, text=".xlsx", command=lambda: run_export(self.export_xlsx),
                      fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM,
                      width=120).pack(side="left", padx=5)
        ctk.CTkButton(sheet_btns, text=".ods", command=lambda: run_export(self.export_ods),
                      fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM,
                      width=120).pack(side="left", padx=5)
        ctk.CTkButton(sheet_btns, text=".csv", command=lambda: run_export(self.export_csv),
                      fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM,
                      width=120).pack(side="left", padx=5)
        ctk.CTkButton(popup, text="Close", command=popup.destroy, fg_color="#3a3a3a", width=120).pack(pady=12)
        def fix_scrollable_frame(sf):
            sf.update_idletasks()
            sf._parent_canvas.configure(scrollregion=sf._parent_canvas.bbox("all"))
            sf._parent_canvas.xview_moveto(0)
            sf._parent_canvas.yview_moveto(0)
        safe_modal(popup)
        self.after(50, lambda: fix_scrollable_frame(export_frame))
        self.wait_window(popup)
    def _run_singularity_export(self, file_path, export_func, foreign_fernet=None):
        progress_popup = ctk.CTkToplevel(self)
        progress_popup.title("Exporting")
        progress_popup.configure(fg_color=BG)
        progress_popup.resizable(False, False)
        PasswordManager.set_window_icon(progress_popup)
        ctk.CTkLabel(progress_popup, text="Exporting...",
                     font=("Nunito", 14, "bold"), text_color=TEXT).pack(pady=(12, 6), padx=16)
        progress_bar = ctk.CTkProgressBar(progress_popup, width=300, mode="indeterminate")
        progress_bar.pack(pady=(0, 12), padx=16)
        progress_bar.start()
        progress_popup.update_idletasks()
        old_conn = self.conn
        old_c = self.c
        old_db_path = self.db_path
        old_fernet = self.fernet
        old_in_singularity = getattr(self, 'in_singularity_export', False)
        try:
            self.conn = sqlite3.connect(file_path)
            self.c = self.conn.cursor()
            self.db_path = file_path
            if foreign_fernet is not None:
                self.fernet = foreign_fernet
                self.in_singularity_export = True
            export_func()
        finally:
            try:
                if self.conn:
                    self.conn.close()
            except Exception:
                pass
            self.conn = old_conn
            self.c = old_c
            self.db_path = old_db_path
            self.fernet = old_fernet
            self.in_singularity_export = old_in_singularity
            progress_bar.stop()
            progress_popup.destroy()
    # --- Settings Popup ---
    def show_settings_popup(self):
        if self.webview_mode:
            self._open_web_dialog("Settings")
            return
        popup = ctk.CTkToplevel(self)
        popup.grab_set()
        popup.title("Settings")
        popup.configure(fg_color=BG)
        popup.resizable(False, False)
        PasswordManager.set_window_icon(popup)
        ctk.CTkLabel(popup, text="Settings", font=("Nunito", 16, "bold"), text_color=TEXT, fg_color=BG).pack(pady=(16,6))
        frame = ctk.CTkFrame(popup, fg_color=CARD, corner_radius=8)
        frame.pack(padx=20, pady=8, fill="both", expand=False)
        launch_var = ctk.CTkSwitch(frame, text="Launch with Windows")
        launch_var.pack(pady=10, padx=10)
        if self.settings.get("launch_with_windows", False):
            launch_var.select()
        launch_var.configure(command=lambda: self.toggle_launch(launch_var.get()))
        tray_var = ctk.CTkSwitch(frame, text="Minimize to Tray")
        tray_var.pack(pady=10, padx=10)
        if self.settings.get("minimize_to_tray", False):
            tray_var.select()
        tray_var.configure(command=lambda: self.toggle_tray(tray_var.get()))
        update_check_var = ctk.CTkSwitch(frame, text="Check for Updates on Startup")
        update_check_var.pack(pady=10, padx=10)
        if self.settings.get("check_updates_on_startup", True):
            update_check_var.select()
        update_check_var.configure(command=lambda: self.toggle_update_check(update_check_var.get()))
        ctk.CTkLabel(frame, text="Theme:", text_color=TEXT).pack(anchor="w", padx=10, pady=(10,4))
        theme_pref = self.settings.get("theme", "system")
        theme_var = ctk.StringVar(value=theme_pref)
        theme_options = ["light", "dark", "system"]
        theme_combo = ctk.CTkComboBox(frame, values=theme_options, variable=theme_var, width=200, font=("Nunito", 11), state="readonly")
        theme_combo.pack(padx=10, pady=(0,10))
        theme_combo.configure(command=lambda val: self.toggle_theme(val))
        ctk.CTkButton(frame, text="Show Sync Key", command = self.reshow_sync_key_display_popup, fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=120).pack(pady=10, padx=10)
        ctk.CTkButton(frame, text="Import Icon Bundle", command=self.import_icon_bundle, fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=120).pack(pady=10, padx=10)
        ctk.CTkButton(frame, text="Change Master Password", command=self.change_master_password, fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM).pack(pady=8)
        if self._vault_encryption_version() < 2:
            def upgrade_encryption():
                if not messagebox.askyesno(
                    "Encrypt usernames and notes",
                    "This encrypts usernames and notes in the database. Make a safe backup first. Older Black Hole versions will not read the upgraded vault correctly.",
                    parent=popup,
                ):
                    return
                api = getattr(self, "_webview_api", None)
                result = api.upgradeVaultEncryption() if api is not None else {"ok": False}
                if result.get("ok"):
                    messagebox.showinfo("Encryption upgraded", "Usernames and notes are now encrypted.", parent=popup)
                    popup.destroy()
                else:
                    messagebox.showerror("Encryption failed", result.get("error", "Could not encrypt the vault."), parent=popup)
            ctk.CTkButton(frame, text="Encrypt usernames and notes", command=upgrade_encryption, fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM).pack(pady=8)
        ctk.CTkButton(frame, text="About", command=self.show_about, fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=120).pack(pady=10, padx=10)
        ctk.CTkButton(frame, text="Check for Updates", command=lambda: self.check_for_update(False), fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=120).pack(pady=10, padx=10)
        ctk.CTkButton(frame, text="Reset", command=self.reset_app, fg_color="#ff4d4d", text_color=BG, hover_color="#ff0000", width=120).pack(pady=10, padx=10)
        ctk.CTkButton(popup, text="Close", command=lambda: popup.destroy(), fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=120).pack(pady=12)
        safe_modal(popup)
        self.wait_window(popup)
    def reshow_sync_key_display_popup(self):
        if self.webview_mode:
            self._open_web_dialog("Show Sync Key")
            return
        if not self._verify_master_password():
            return
        if self.salt is None:
            messagebox.showerror("Error", "No sync key available.")
            return
        sync_key = urlsafe_b64encode(self.salt).decode("utf-8")
        self._show_sync_key_display_popup(sync_key)
    def toggle_launch(self, value):
        self.settings["launch_with_windows"] = bool(value)
        self.toggle_startup(value)
        self._save_settings()
    def toggle_tray(self, value):
        self.settings["minimize_to_tray"] = bool(value)
        # Update startup if launch is enabled
        if self.settings.get("launch_with_windows", False):
            self.toggle_startup(True)
        self._save_settings()
    def toggle_update_check(self, value):
        self.settings["check_updates_on_startup"] = bool(value)
        self._save_settings()
        reg_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
        app_name = "BlackHole"
        if value:
            try:
                cmd = f'"{sys.argv[0]}"'
                if self.settings.get("minimize_to_tray", False):
                    cmd += " --minimize"
                key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, reg_path, 0, winreg.KEY_SET_VALUE)
                winreg.SetValueEx(key, app_name, 0, winreg.REG_SZ, cmd)
                winreg.CloseKey(key)
            except Exception as e:
                messagebox.showerror("Error", f"Failed to add to startup: {e}")
        else:
            try:
                key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, reg_path, 0, winreg.KEY_SET_VALUE)
                winreg.DeleteValue(key, app_name)
                winreg.CloseKey(key)
            except FileNotFoundError:
                pass
            except Exception as e:
                messagebox.showerror("Error", f"Failed to remove from startup: {e}")
    def toggle_theme(self, theme_mode):
        """Change theme and save preference"""
        self.settings["theme"] = theme_mode
        self._save_settings()
        self._apply_theme(theme_mode)
        if self.webview_mode:
            if self.webview_window is not None and self.webview_loaded:
                try:
                    self.webview_window.run_js(
                        f"window.applyTheme && window.applyTheme('{current_theme}')"
                    )
                except Exception:
                    pass
            return
        messagebox.showinfo("Theme Changed", f"Theme changed to {theme_mode.capitalize()}. The app will fully apply the new theme on next launch.")
        os._exit(1)
    def toggle_startup(self, value):
        """Enable or disable startup registry entry on Windows."""
        reg_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
        app_name = "BlackHole"
        try:
            if value:
                cmd = f'"{sys.argv[0]}"'
                if self.settings.get("minimize_to_tray", False):
                    cmd += " --minimize"
                key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, reg_path, 0, winreg.KEY_SET_VALUE)
                winreg.SetValueEx(key, app_name, 0, winreg.REG_SZ, cmd)
                winreg.CloseKey(key)
                _bootstrap_log(f"Added startup registry entry: {cmd}")
            else:
                try:
                    key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, reg_path, 0, winreg.KEY_SET_VALUE)
                    winreg.DeleteValue(key, app_name)
                    winreg.CloseKey(key)
                    _bootstrap_log("Removed startup registry entry")
                except FileNotFoundError:
                    _bootstrap_log("Startup registry entry not present")
        except Exception as e:
            _bootstrap_log(f"toggle_startup registry op failed: {e}")
            if self.webview_mode:
                raise RuntimeError(f"Failed to update startup setting: {e}")
            try:
                messagebox.showerror("Error", f"Failed to update startup setting: {e}")
            except Exception:
                pass
    def import_icon_bundle(self):
        import_file = filedialog.askopenfilename(
            title="Select .hawking File to Import",
            filetypes=[("Hawking files", "*.hawking")]
        )
        if not import_file:
            return
        proceed = messagebox.askyesno(
            "Warning",
            "Importing this archive will merge icon folders in local app data and overwrite files with the same name. Do you want to proceed?"
        )
        if not proceed:
            return
        progress_popup = ctk.CTkToplevel(self)
        progress_popup.title("Importing Icons")
        progress_popup.configure(fg_color=BG)
        progress_popup.resizable(False, False)
        PasswordManager.set_window_icon(progress_popup)
        ctk.CTkLabel(progress_popup, text="Importing icon pack...",
                     font=("Nunito", 14, "bold"), text_color=TEXT).pack(pady=(12, 6), padx=16)
        progress_bar = ctk.CTkProgressBar(progress_popup, width=320)
        progress_bar.pack(pady=(0, 12), padx=16)
        progress_bar.set(0)
        safe_modal(progress_popup)
        progress_popup.update_idletasks()
        count = 0
        dest_root = os.path.abspath(stored_icons_path)
        try:
            with zipfile.ZipFile(import_file, "r") as archive:
                infos = archive.infolist()
                if len(infos) > 2000:
                    raise ValueError("The icon archive contains too many files (limit: 2,000).")
                members_to_extract = []
                uncompressed_size = 0
                for member in infos:
                    name = member.filename.replace("\\", "/")
                    parts = [part for part in name.split("/") if part not in ("", ".")]
                    if not parts or name.startswith("/") or (len(parts[0]) > 1 and parts[0][1] == ":"):
                        raise ValueError("The icon archive contains an invalid path.")
                    if ".." in parts:
                        raise ValueError("The icon archive contains a path that leaves the icon folder.")
                    target_path = os.path.abspath(os.path.join(dest_root, *parts))
                    if os.path.commonpath((dest_root, target_path)) != dest_root:
                        raise ValueError("The icon archive contains a path outside the icon folder.")
                    if member.is_dir():
                        continue
                    uncompressed_size += member.file_size
                    if member.file_size < 0 or uncompressed_size > 64 * 1024 * 1024:
                        raise ValueError("The icon archive is too large (limit: 64 MB unpacked).")
                    members_to_extract.append((member, target_path))
                total = len(members_to_extract)
                for i, (member, target_path) in enumerate(members_to_extract, start=1):
                    os.makedirs(os.path.dirname(target_path), exist_ok=True)
                    with archive.open(member, "r") as src, open(target_path, "wb") as dst:
                        shutil.copyfileobj(src, dst, length=1024 * 1024)
                    count += 1
                    if total > 0:
                        progress_bar.set(i / total)
                        progress_popup.update_idletasks()
        except Exception as e:
            progress_popup.destroy()
            messagebox.showerror("Import failed", f"The icon archive could not be imported.\n\n{e}")
            return
        progress_popup.destroy()
        messagebox.showinfo(
            "Imported",
            f"Imported {count} icons from\n{import_file}"
        )
        self.load_cards()
    def _change_sort(self, event=None):
        val = self.sort_var.get()
        if val == "Title A-Z":
            self.order_mode = "a-z"
        elif val == "Title Z-A":
            self.order_mode = "z-a"
        elif val == "Custom":
            self.order_mode = "custom"
        else:
            self.order_mode = "default"
        self._save_order()
        self.load_cards()
        if self.order_mode == "custom":
            if not hasattr(self, "edit_order_btn"):
                sort_frame = self.sort_combo.master
                self.edit_order_btn = ctk.CTkButton(sort_frame, text="Edit Order", command=self.edit_custom_order,
                                                    fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=80, font=("Nunito", 12))
                self.edit_order_btn.pack(side="left", padx=4)
        else:
            if hasattr(self, "edit_order_btn"):
                self.edit_order_btn.destroy()
                del self.edit_order_btn
    # --- Load Cards ---
    def load_cards(self):
        """Only rebuild cards in the cards_frame, not the entire UI"""
        if self.webview_mode:
            self._refresh_webview()
            return
        if self._cards_scroll_after is not None:
            try:
                self.after_cancel(self._cards_scroll_after)
            except Exception:
                pass
            self._cards_scroll_after = None
        self._cards_scroll_pending_units = 0
        if self._back_to_top_scroll_after is not None:
            try:
                self.after_cancel(self._back_to_top_scroll_after)
            except Exception:
                pass
            self._back_to_top_scroll_after = None
        for widget in self.cards_frame.winfo_children():
            widget.destroy()
        self._rebuild_cards()
        # Scroll to top
        self.cards_frame._parent_canvas.yview_moveto(0)
        self.check_back_to_top()
    def _rebuild_cards(self):
        """Internal method that rebuilds the cards grid"""
        search_term = self.search_var.get().strip().lower()
        version = self._vault_encryption_version()
        if self.order_mode == "default":
            self.c.execute("SELECT id, title, username, password, notes FROM passwords ORDER BY id DESC")
        elif self.order_mode == "a-z":
            self.c.execute("SELECT id, title, username, password, notes FROM passwords ORDER BY LOWER(title) ASC")
        elif self.order_mode == "z-a":
            self.c.execute("SELECT id, title, username, password, notes FROM passwords ORDER BY LOWER(title) DESC")
        else: # custom
            self.c.execute("SELECT id, title, username, password, notes FROM passwords")
            rows = self.c.fetchall()
            current_ids = [r[0] for r in rows]
            self.custom_order = [id_ for id_ in self.custom_order if id_ in current_ids]
            new_ids = [id_ for id_ in current_ids if id_ not in self.custom_order]
            new_ids.sort(reverse=True)
            self.custom_order += new_ids
            self._save_order()
            id_to_row = {r[0]: r for r in rows}
            rows = [id_to_row[id_] for id_ in self.custom_order if id_ in id_to_row]
        rows = self.c.fetchall() if self.order_mode != "custom" else rows
        all_rows = rows # Store original rows before filtering
        if search_term:
            rows = [r for r in rows if search_term in str(r[1] or "").lower()]
        viewport_width = self.cards_frame.winfo_width()
        if viewport_width <= 1:
            viewport_width = max(540, self.winfo_width() - 32)
        num_columns, card_width = self._card_layout_for_width(viewport_width)
        self._last_card_columns = num_columns
        self._last_card_width = card_width
        for col in range(6):
            self.cards_frame.grid_columnconfigure(col, weight=1 if col < num_columns else 0, minsize=0)

        # Show appropriate message if empty
        if not rows:
            no_results_frame = ctk.CTkFrame(self.cards_frame, fg_color=BG)
            no_results_frame.grid(row=0, column=0, columnspan=num_columns, sticky="nsew", padx=20, pady=40)

            if not all_rows:
                # Database is completely empty
                ctk.CTkLabel(no_results_frame, text="Your vault is empty", font=("Nunito", 16, "bold"), text_color=ACCENT_DIM).pack(pady=(20, 8))
                ctk.CTkLabel(no_results_frame, text="Choose Add Entry to save your first login.", font=("Nunito", 12), text_color=ACCENT_DIM).pack()
            else:
                # Database has entries but search returned no results
                ctk.CTkLabel(no_results_frame, text="No results found", font=("Nunito", 16, "bold"), text_color=ACCENT_DIM).pack(pady=20)
                ctk.CTkLabel(no_results_frame, text="Try adjusting your search", font=("Nunito", 12), text_color=ACCENT_DIM).pack()
            return

        try:
            icon_filenames = set(os.listdir(stored_icons_path))
        except OSError:
            icon_filenames = set()
        for i, row in enumerate(rows):
            id_, title, user_enc, pwd_enc, notes_enc = row
            user = self._decrypt_vault_field(user_enc, version=version)
            title = title or "(No title)"
            icon_path = next(
                (
                    os.path.join(stored_icons_path, f"{id_}{ext}")
                    for ext in (".png", ".jpg", ".jpeg")
                    if f"{id_}{ext}" in icon_filenames
                ),
                None,
            )
            pil_img = None
            image_size = min(240, card_width - 28) if icon_path else 0
            if icon_path:
                try:
                    with Image.open(icon_path) as source_img:
                        resampling = getattr(Image, "Resampling", Image).LANCZOS
                        source_img.thumbnail((image_size, image_size), resampling)
                        pil_img = source_img.copy()
                except Exception:
                    pil_img = None

            if pil_img is None:
                image_size = 0
            shadow_frame = ctk.CTkFrame(
                self.cards_frame,
                fg_color=CARD_HOVER,
                width=card_width,
                border_width=0,
                corner_radius=10,
            )
            row_num = i // num_columns
            col = i % num_columns
            shadow_frame.grid(row=row_num, column=col, padx=8, pady=8, sticky="nsew")
            card = ctk.CTkFrame(
                shadow_frame,
                fg_color=CARD,
                corner_radius=8,
                width=card_width - 2,
                border_width=0,
            )
            card.grid(padx=1, pady=1, sticky="nsew")
            shadow_frame.grid_columnconfigure(0, weight=1)
            shadow_frame.grid_rowconfigure(0, weight=1)

            if pil_img:
                image_frame = ctk.CTkFrame(card, height=image_size, fg_color="transparent", corner_radius=0)
                image_frame.pack(fill="x", expand=False, padx=6, pady=(6, 0))
                image_frame.pack_propagate(False)
                ctk_img = ctk.CTkImage(light_image=pil_img, dark_image=pil_img, size=(image_size, image_size))
                image_label = ctk.CTkLabel(image_frame, image=ctk_img, text="")
                image_label.pack(expand=True, fill="both")

            bottom_frame = ctk.CTkFrame(card, fg_color=CARD, corner_radius=0)
            bottom_frame.pack(fill="both", expand=True, padx=10, pady=(8, 10))
            title_label = ctk.CTkLabel(
                bottom_frame,
                text=title,
                anchor="w",
                font=("Nunito", 14, "bold"),
                text_color=TEXT,
                fg_color=CARD,
                wraplength=card_width - 44,
            )
            title_label.pack(fill="x", pady=(0, 4))

            def copy_text(text, msg="Copied to clipboard!"):
                if text:
                    if self._copy_to_clipboard(text):
                        messagebox.showinfo("Copied", f"{msg}\nClipboard clears after 30 seconds.")

            user_label = ctk.CTkLabel(
                bottom_frame,
                text=f"Username  {user or ''}",
                anchor="w",
                text_color=ACCENT_DIM,
                font=("Nunito", 11),
                wraplength=card_width - 44,
                cursor="hand2",
            )
            user_label.pack(fill="x", pady=2)
            user_label.bind("<Button-1>", lambda e, u=user: copy_text(u, "Username copied!"))

            password_label = ctk.CTkLabel(
                bottom_frame,
                text="Password  ********",
                anchor="w",
                text_color=TEXT,
                font=("Nunito", 11),
                wraplength=card_width - 44,
                cursor="hand2",
            )
            password_label.pack(fill="x", pady=2)

            def copy_password(enc):
                pwd = self._decrypt_vault_field(enc, always=True, version=version)
                copy_text(pwd, "Password copied!")

            password_label.bind("<Button-1>", lambda e, enc=pwd_enc: copy_password(enc))
            is_shown = [False]

            def toggle_password(enc, label, shown):
                if shown[0]:
                    label.configure(text="Password  ********")
                    shown[0] = False
                    return
                password = self._decrypt_vault_field(enc, always=True, version=version)
                label.configure(text=f"Password  {password or '(empty)'}")
                shown[0] = True

            button_frame = ctk.CTkFrame(bottom_frame, fg_color=CARD)
            button_frame.pack(fill="x", pady=(6, 0))
            button_width = max(48, (card_width - 48) // 4)
            for button_col in range(4):
                button_frame.grid_columnconfigure(button_col, weight=1)
            def show_notes(encrypted_notes=notes_enc):
                notes = self._decrypt_vault_field(encrypted_notes, version=version)
                messagebox.showinfo("Notes", notes or "No notes", parent=self)

            buttons = [
                ("Show", lambda enc=pwd_enc, label=password_label, shown=is_shown: toggle_password(enc, label, shown), ACCENT, BG),
                ("Edit", lambda entry_id=id_: self.edit_card_popup(entry_id), None, None),
                ("Notes", lambda entry_notes=notes_enc: show_notes(entry_notes), None, None),
                ("Delete", lambda entry_id=id_: self.delete_card(entry_id), "#7a2d2d", BG),
            ]
            for button_col, (label, command, fg_color, text_color) in enumerate(buttons):
                options = {"fg_color": fg_color} if fg_color else {}
                if text_color:
                    options["text_color"] = text_color
                ctk.CTkButton(
                    button_frame,
                    text=label,
                    command=command,
                    width=button_width,
                    height=30,
                    font=("Nunito", 10),
                    **options,
                ).grid(row=0, column=button_col, sticky="ew", padx=2)
            self._bind_card_mousewheel(shadow_frame)
    # --- Search Helper Methods ---
    def _update_search_buttons(self):
        """Show/hide search and clear buttons based on search text"""
        has_text = bool(self.search_var.get().strip())
        if has_text and not self.clear_search_btn.winfo_manager():
            self.clear_search_btn.pack(side="left", padx=(6, 12))
        elif not has_text and self.clear_search_btn.winfo_manager():
            self.clear_search_btn.pack_forget()
    def _clear_search(self):
        """Clear the search entry and reload cards"""
        self.search_var.set("")
        self._update_search_buttons()
        self.load_cards()
    def debounced_search(self):
        if self.search_timer:
            self.after_cancel(self.search_timer)
        self.search_timer = self.after(300, self.load_cards)
        self._update_search_buttons()
    # --- Create Card ---
    def create_new_card(self):
        popup = ctk.CTkToplevel(self)
        popup.title("Create New Password")
        popup.configure(fg_color=BG)
        popup.resizable(False, False)
        PasswordManager.set_window_icon(popup)
        ctk.CTkLabel(popup, text="Create New Entry", font=("Nunito", 14, "bold"), text_color=TEXT, fg_color=BG, justify="center").pack(pady=(12,6))
        title_var = StringVar()
        title_entry = ctk.CTkEntry(popup, placeholder_text="Title (required)", textvariable=title_var, width=320)
        title_entry.pack(pady=8)
        def create_card_action():
            title = title_var.get().strip()
            if not title:
                messagebox.showerror("Error", "Title required!", parent=popup)
                return
            self.c.execute("INSERT INTO passwords (title, username, password, notes) VALUES (?, ?, ?, ?)", (title, "", "", ""))
            self.conn.commit()
            if self.order_mode == "custom":
                new_id = self.c.lastrowid
                self.custom_order.append(new_id)
                self._save_order()
            popup.grab_release()
            popup.destroy()
            self.load_cards()
        ctk.CTkButton(popup, text="Create", command=create_card_action,
                       fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=140).pack(pady=(12,10))
        title_entry.focus_set()
        popup.bind("<Return>", lambda e: create_card_action())
        safe_modal(popup)
        self.wait_window(popup)
    # --- Edit Card Popup (Updated with new features) ---
    def edit_card_popup(self, id_):
        row = self.c.execute("SELECT title, username, password, notes FROM passwords WHERE id=?", (id_,)).fetchone()
        if not row:
            messagebox.showerror("Error", "Entry not found.")
            return
        title, user_enc, pwd_enc, notes_enc = row
        version = self._vault_encryption_version()
        user = self._decrypt_vault_field(user_enc, version=version)
        notes = self._decrypt_vault_field(notes_enc, version=version)
        try:
            pwd = self._decrypt_vault_field(pwd_enc, always=True, version=version)
        except Exception:
            pwd = ""
        popup = ctk.CTkToplevel(self)
        popup.title("Edit Entry")
        popup.configure(fg_color=BG)
        popup.resizable(False, False)
        PasswordManager.set_window_icon(popup)
        ctk.CTkLabel(popup, text="Edit Entry", font=("Nunito", 14, "bold"), text_color=TEXT, fg_color=BG).pack(pady=(12,6))
        ctk.CTkLabel(popup, text="Title", text_color=ACCENT_DIM, fg_color=BG).pack(anchor="w", padx=20)
        title_var = StringVar(value=title)
        ctk.CTkEntry(popup, textvariable=title_var, width=420).pack(padx=20, pady=(4,8))
        ctk.CTkLabel(popup, text="Username", text_color=ACCENT_DIM, fg_color=BG).pack(anchor="w", padx=20)
        user_var = StringVar(value=user)
        ctk.CTkEntry(popup, textvariable=user_var, width=420).pack(padx=20, pady=(4,8))
        ctk.CTkLabel(popup, text="Password", text_color=ACCENT_DIM, fg_color=BG).pack(anchor="w", padx=20)
        pwd_var = StringVar(value=pwd)
        pwd_entry = ctk.CTkEntry(popup, textvariable=pwd_var, show="*", width=420)
        pwd_entry.pack(padx=20, pady=(4,8))
        # Password strength evaluator
        strength_label = ctk.CTkLabel(popup, text="Strength: Weak", text_color="#ff0000")
        strength_label.pack(pady=(0,4))
        def update_strength(*args):
            strength = self.evaluate_password_strength(pwd_var.get())
            colors = {"Weak": "#ff0000", "Medium": "#ffa500", "Strong": "#00ff00"}
            strength_label.configure(text=f"Strength: {strength}", text_color=colors[strength])
        pwd_var.trace_add("write", update_strength)
        update_strength() # Initial
        # Password generator button
        def generate_password():
            if not messagebox.askyesno("Generate Password", "This will overwrite the current password. Continue?", parent=popup):
                return
            length = 16 # Default; can add options popup
            chars = string.ascii_letters + string.digits + string.punctuation
            new_pwd = ''.join(secrets.choice(chars) for _ in range(length))
            pwd_var.set(new_pwd)
            pwd_entry.configure(show="*") # Reset show
        ctk.CTkButton(popup, text="Generate Password", command=generate_password, fg_color=ACCENT, text_color=BG).pack(pady=(0,8))
        def toggle_pwd_entry():
            pwd_entry.configure(show="" if pwd_entry.cget("show")=="*" else "*")
        ctk.CTkButton(popup, text="Show/Hide", command=toggle_pwd_entry, fg_color=ACCENT, text_color=BG).pack(pady=(0,8))
        ctk.CTkLabel(popup, text="Notes", text_color=ACCENT_DIM, fg_color=BG).pack(anchor="w", padx=20)
        notes_var = StringVar(value=notes)
        ctk.CTkEntry(popup, textvariable=notes_var, width=420).pack(padx=20, pady=(4,12))
        ctk.CTkLabel(popup, text="Icon", text_color=ACCENT_DIM, fg_color=BG).pack(anchor="w", padx=20)
        def upload_icon():
            image_patterns = " ".join(f"*{extension}" for extension in sorted(Image.registered_extensions()))
            file = filedialog.askopenfilename(
                filetypes=[("Supported image files", image_patterns), ("All files", "*.*")],
                parent=popup,
            )
            if not file:
                return
            try:
                if os.path.getsize(file) > 50 * 1024 * 1024:
                    raise ValueError("Choose an image smaller than 50 MB.")
                with Image.open(file) as source_image:
                    source_image.seek(0)
                    if source_image.width * source_image.height > 40_000_000:
                        raise ValueError("Choose an image with 40 megapixels or fewer.")
                    original_img = ImageOps.exif_transpose(source_image)
                    resampling = getattr(Image, "Resampling", Image).LANCZOS
                    original_img.thumbnail((2048, 2048), resampling)
                    original_img = original_img.convert("RGBA")
            except Exception as e:
                messagebox.showerror("Image could not be opened", str(e), parent=popup)
                return
            editor_popup = ctk.CTkToplevel(popup) # 'popup' is the edit_card_popup window
            editor_popup.title("Crop and Zoom Image")
            editor_popup.configure(fg_color=BG)
            editor_popup.resizable(False, False)
            PasswordManager.set_window_icon(editor_popup)
          
            canvas_size = 350
            center = canvas_size / 2
            fit_zoom = min(1.0, canvas_size / max(original_img.size))
            zoom_level = fit_zoom
            image_x = center
            image_y = center
            photo = None # To keep reference
            start_pan_x = 0
            start_pan_y = 0
            start_image_x = 0
            start_image_y = 0
          
            canvas_frame = ctk.CTkFrame(editor_popup, fg_color=CARD)
            canvas_frame.pack(pady=10, padx=10)
            canvas = ctk.CTkCanvas(canvas_frame, width=canvas_size, height=canvas_size, bg="gray")
            canvas.pack()
          
            def display_image():
                nonlocal photo
                w, h = original_img.size
                new_w = int(w * zoom_level)
                new_h = int(h * zoom_level)
                resized = original_img.resize((new_w, new_h), Image.LANCZOS)
                photo = ImageTk.PhotoImage(resized)
                canvas.delete("all")
                canvas.create_image(image_x, image_y, image=photo, anchor="center")
          
            display_image()
          
            def zoom_at(mx, my, scale):
                nonlocal zoom_level, image_x, image_y
                old_zoom = zoom_level
                zoom_level *= scale
                zoom_level = max(0.01, zoom_level)
                image_x = mx - (mx - image_x) * (zoom_level / old_zoom)
                image_y = my - (my - image_y) * (zoom_level / old_zoom)
                display_image()
          
            def zoom_in_center():
                zoom_at(center, center, 1.2)
          
            def zoom_out_center():
                zoom_at(center, center, 1 / 1.2)
          
            def on_mouse_wheel(event):
                mx = canvas.winfo_pointerx() - canvas.winfo_rootx()
                my = canvas.winfo_pointery() - canvas.winfo_rooty()
                scale = 1.1 if event.delta > 0 else 1 / 1.1
                zoom_at(mx, my, scale)
          
            def start_pan(event):
                nonlocal start_pan_x, start_pan_y, start_image_x, start_image_y
                start_pan_x = event.x
                start_pan_y = event.y
                start_image_x = image_x
                start_image_y = image_y
          
            def pan(event):
                nonlocal image_x, image_y
                dx = event.x - start_pan_x
                dy = event.y - start_pan_y
                image_x = start_image_x + dx
                image_y = start_image_y + dy
                display_image()
          
            def reset_zoom():
                nonlocal zoom_level, image_x, image_y
                zoom_level = fit_zoom
                image_x = center
                image_y = center
                display_image()
          
            canvas.bind("<MouseWheel>", on_mouse_wheel)
            canvas.bind("<Button-4>", lambda e: zoom_at(e.x, e.y, 1.1))
            canvas.bind("<Button-5>", lambda e: zoom_at(e.x, e.y, 1 / 1.1))
            canvas.bind("<Button-1>", start_pan)
            canvas.bind("<B1-Motion>", pan)
          
            btn_frame = ctk.CTkFrame(editor_popup, fg_color=BG)
            btn_frame.pack(pady=10)
            ctk.CTkButton(btn_frame, text="+", command=zoom_in_center, fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=40).pack(side="left", padx=5)
            ctk.CTkButton(btn_frame, text="-", command=zoom_out_center, fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=40).pack(side="left", padx=5)
            ctk.CTkButton(btn_frame, text="Reset", command=reset_zoom, fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=80).pack(side="left", padx=5)
          
            def apply_crop():
                w, h = original_img.size
                orig_left = (w / 2) + (0 - image_x) / zoom_level
                orig_top = (h / 2) + (0 - image_y) / zoom_level
                orig_right = (w / 2) + (canvas_size - image_x) / zoom_level
                orig_bottom = (h / 2) + (canvas_size - image_y) / zoom_level
                crop_box = (max(0, orig_left), max(0, orig_top), min(w, orig_right), min(h, orig_bottom))
                if crop_box[0] >= crop_box[2] or crop_box[1] >= crop_box[3]:
                    messagebox.showerror("Error", "No visible image area!", parent=editor_popup)
                    return
                cropped = original_img.crop(crop_box)
                crop_w = crop_box[2] - crop_box[0]
                crop_h = crop_box[3] - crop_box[1]
                visible_w = crop_w * zoom_level
                visible_h = crop_h * zoom_level
                resized_cropped = cropped.resize((int(visible_w), int(visible_h)), Image.LANCZOS)
                pos_left_in_canvas = image_x + (crop_box[0] - w / 2) * zoom_level
                pos_top_in_canvas = image_y + (crop_box[1] - h / 2) * zoom_level
                final_img = Image.new("RGBA", (canvas_size, canvas_size), (0, 0, 0, 0))
                final_img.paste(resized_cropped, (int(pos_left_in_canvas), int(pos_top_in_canvas)))
                final_img = final_img.resize((350, 350), Image.LANCZOS) # Ensure final size
                dest = os.path.join(stored_icons_path, f"{id_}.png")
                final_img.save(dest, format="PNG")
                # Remove old icons with different extensions
                for other_ext in (".jpg", ".jpeg"):
                    old_path = os.path.join(stored_icons_path, f"{id_}{other_ext}")
                    if os.path.exists(old_path):
                        os.remove(old_path)
                messagebox.showinfo("Success", "Image cropped, resized, and saved!", parent=editor_popup)
                editor_popup.destroy()
          
            ctk.CTkButton(editor_popup, text="Apply & Save", command=apply_crop, fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=200).pack(pady=10)
            safe_modal(editor_popup)
            popup.wait_window(editor_popup) # 'popup' is the edit_card_popup
        ctk.CTkButton(popup, text="Upload Icon", command=upload_icon, fg_color=ACCENT, text_color=BG).pack(pady=(0,8))
        # Auto-query Google Images
        def auto_find_icon():
            search_query = f"{title_var.get()} logo high quality png svg"
            webbrowser.open(f"https://www.google.com/search?q={urllib.parse.quote(search_query)}&tbm=isch")
        ctk.CTkButton(popup, text="Find Icon on Google", command=auto_find_icon, fg_color=ACCENT, text_color=BG).pack(pady=(0,8))
        pinned_var = ctk.CTkSwitch(popup, text="Pinned to Tray")
        pinned_var.pack(pady=8)
        if id_ in self.pinned:
            pinned_var.select()
        def save_card():
            enc_user = self._encrypt_vault_field(user_var.get(), version=version)
            enc_pwd = self._encrypt_vault_field(pwd_var.get(), always=True, version=version)
            enc_notes = self._encrypt_vault_field(notes_var.get(), version=version)
            self.c.execute("UPDATE passwords SET title=?, username=?, password=?, notes=? WHERE id=?",
                           (title_var.get(), enc_user, enc_pwd, enc_notes, id_))
            self.conn.commit()
            if pinned_var.get():
                if id_ not in self.pinned:
                    self.pinned.append(id_)
            else:
                if id_ in self.pinned:
                    self.pinned.remove(id_)
            self._save_pinned()
            popup.grab_release()
            popup.destroy()
            self.load_cards()
        ctk.CTkButton(popup, text="Save", command=save_card, fg_color=ACCENT, text_color=BG, width=120).pack(pady=(6,12))
        popup.bind("<Control-s>", lambda e: save_card())
        popup.bind("<Return>", lambda e: save_card())
        safe_modal(popup)
        self.wait_window(popup)
    # --- New: Simple Password Strength Evaluator ---
    def evaluate_password_strength(self, pwd):
        score = 0
        if len(pwd) >= 12: score += 2
        if any(c.isupper() for c in pwd): score += 1
        if any(c.islower() for c in pwd): score += 1
        if any(c.isdigit() for c in pwd): score += 1
        if any(c in string.punctuation for c in pwd): score += 1
        if score < 3: return "Weak"
        elif score < 5: return "Medium"
        return "Strong"
    # --- Delete ---
    def delete_card(self, id_):
        if messagebox.askyesno("Confirm Delete", "Are you sure you want to delete this entry?"):
            # Remove icon files by ID
            for ext in ['.png', '.jpg', '.jpeg']:
                possible_path = os.path.join(stored_icons_path, f"{id_}{ext}")
                if os.path.exists(possible_path):
                    try:
                        os.remove(possible_path)
                    except:
                        pass
            self.c.execute("DELETE FROM passwords WHERE id=?", (id_,))
            self.conn.commit()
            if self.order_mode == "custom" and id_ in self.custom_order:
                self.custom_order.remove(id_)
                self._save_order()
            if id_ in self.pinned:
                self.pinned.remove(id_)
                self._save_pinned()
            self.load_cards()
    # --- Custom Order Popup ---
    def edit_custom_order(self):
        # Update custom_order with current entries
        self.c.execute("SELECT id FROM passwords")
        current_ids = [r[0] for r in self.c.fetchall()]
        self.custom_order = [id_ for id_ in self.custom_order if id_ in current_ids]
        new_ids = [id_ for id_ in current_ids if id_ not in self.custom_order]
        new_ids.sort(reverse=True)
        self.custom_order += new_ids
        self._save_order()
        # Get titles
        self.c.execute("SELECT id, title FROM passwords")
        id_to_title = {r[0]: r[1] for r in self.c.fetchall()}
        popup = ctk.CTkToplevel(self)
        popup.title("Custom Order")
        popup.configure(fg_color=BG)
        popup.resizable(False, False)
        PasswordManager.set_window_icon(popup)
        ctk.CTkLabel(popup, text="Reorder Entries", font=("Nunito", 16, "bold"), text_color=TEXT, fg_color=BG).pack(pady=(16,6))
        frame = ctk.CTkFrame(popup, fg_color=BG)
        frame.pack(padx=20, pady=10, fill="both", expand=True)
        lb = Listbox(frame, bg=CARD, fg=TEXT, selectbackground=ACCENT, font=("Nunito", 12), height=15, width=40)
        lb.pack(side="left", fill="both", expand=True)
        scroll = ctk.CTkScrollbar(frame, command=lb.yview)
        scroll.pack(side="right", fill="y")
        lb.configure(yscrollcommand=scroll.set)
        reorder_ids = self.custom_order[:]
        for id_ in reorder_ids:
            title = id_to_title.get(id_, f"ID {id_}")
            lb.insert(END, title or "(No title)")
        def move_up(event=None):
            try:
                i = lb.curselection()[0]
                if i == 0:
                    return "break"
                text = lb.get(i)
                lb.delete(i)
                lb.insert(i-1, text)
                lb.selection_set(i-1)
                # Swap ids
                reorder_ids[i], reorder_ids[i-1] = reorder_ids[i-1], reorder_ids[i]
                return "break"
            except:
                pass
            return "break"
        def move_down(event=None):
            try:
                i = lb.curselection()[0]
                if i == lb.size() - 1:
                    return "break"
                text = lb.get(i)
                lb.delete(i)
                lb.insert(i+1, text)
                lb.selection_set(i+1)
                # Swap ids
                reorder_ids[i], reorder_ids[i+1] = reorder_ids[i+1], reorder_ids[i]
                return "break"
            except:
                pass
            return "break"
        lb.bind("<Up>", move_up)
        lb.bind("<Down>", move_down)
        btn_frame = ctk.CTkFrame(popup, fg_color=BG)
        btn_frame.pack(pady=10)
        ctk.CTkButton(btn_frame, text="Up", command=move_up, fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=60).pack(side="left", padx=5)
        ctk.CTkButton(btn_frame, text="Down", command=move_down, fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=60).pack(side="left", padx=5)
        def save_reorder():
            self.custom_order = reorder_ids
            self._save_order()
            self.load_cards()
            popup.grab_release()
            popup.destroy()
        ctk.CTkButton(popup, text="Save", command=save_reorder, fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=120).pack(pady=(0,12))
        popup.bind("<Control-s>", lambda e: save_reorder())
        popup.bind("<Return>", lambda e: save_reorder())
        safe_modal(popup)
        self.wait_window(popup)
    # --- Export ---
    def export_popup(self):
        if self.webview_mode:
            self._open_web_dialog("Export")
            return
        popup = ctk.CTkToplevel(self)
        popup.title("Export Passwords")
        popup.configure(fg_color=BG)
        popup.geometry("1000x500")
        popup.resizable(False, False)
        PasswordManager.set_window_icon(popup)
        ctk.CTkLabel(popup, text="Export Passwords", font=("Nunito", 14, "bold"), text_color=TEXT, fg_color=BG).pack(pady=(12,6))
        ctk.CTkLabel(
            popup,
            text="Exports contain readable passwords. Store the exported file securely and delete it when finished.",
            text_color="#f0b35c",
            wraplength=760,
            font=("Nunito", 11),
        ).pack(pady=(0, 4), padx=18)
        export_frame = ctk.CTkScrollableFrame(popup, fg_color=BG, width=400, height=210)
        export_frame.pack(pady=12, padx=12, fill="both", expand=True)
        def add_section(parent, name):
            section = ctk.CTkFrame(parent, fg_color=CARD, corner_radius=8)
            section.pack(fill="x", pady=10, padx=10)
            ctk.CTkLabel(section, text=name, font=("Nunito", 16, "bold"), text_color=TEXT).pack(pady=5)
            btn_frame = ctk.CTkFrame(section, fg_color=CARD)
            btn_frame.pack(pady=5)
            return btn_frame
        doc_btns = add_section(export_frame, "Documents")
        ctk.CTkButton(doc_btns, text=".docx", command=self.export_docx,
                      fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=120).pack(side="left", padx=5)
        ctk.CTkButton(doc_btns, text=".odt", command=self.export_odt,
                      fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=120).pack(side="left", padx=5)
        ctk.CTkButton(doc_btns, text=".txt", command=self.export_txt,
                      fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=120).pack(side="left", padx=5)
        sheet_btns = add_section(export_frame, "Spreadsheets")
        ctk.CTkButton(sheet_btns, text=".xlsx", command=self.export_xlsx,
                      fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=120).pack(side="left", padx=5)
        ctk.CTkButton(sheet_btns, text=".ods", command=self.export_ods,
                      fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=120).pack(side="left", padx=5)
        ctk.CTkButton(sheet_btns, text=".csv", command=self.export_csv,
                      fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=120).pack(side="left", padx=5)
        slide_btns = add_section(export_frame, "Slides")
        ctk.CTkButton(slide_btns, text=".odp", command=self.export_odp,
                      fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=120).pack(side="left", padx=5)
        ctk.CTkButton(slide_btns, text=".pptx", command=self.export_pptx,
                      fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=120).pack(side="left", padx=5)
        icon_export = add_section(export_frame, "Icons")
        ctk.CTkButton(icon_export, text="Export Icon Bundle", command=self.export_icons,
                      fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=180).pack(pady=5)
        db_export = add_section(export_frame, "Database")
        vault_extension = ".singularity2" if self._vault_encryption_version() >= 2 else ".singularity"
        ctk.CTkButton(db_export, text=f"Vault export ({vault_extension})", command=self.export_singularity,
                      fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=180).pack(pady=5)
        ctk.CTkButton(popup, text="Cancel", command=popup.destroy, fg_color="#3a3a3a", width=120).pack(pady=12)
        def fix_scrollable_frame(sf):
            sf.update_idletasks()
            sf._parent_canvas.configure(scrollregion=sf._parent_canvas.bbox("all"))
            sf._parent_canvas.xview_moveto(0)
            sf._parent_canvas.yview_moveto(0)
        safe_modal(popup)
        self.after(50, lambda: fix_scrollable_frame(export_frame))
        self.wait_window(popup)
    def export_docx(self):
        if not self._verify_master_password():
            return
        doc = Document()
        for row in self.c.execute("SELECT title, username, password, notes FROM passwords"):
            title, user, pwd, notes = self._decode_vault_entry_fields(*row)
            doc.add_paragraph(f"Title: {title}")
            doc.add_paragraph(f"Username: {user}")
            doc.add_paragraph(f"Password: {pwd}")
            doc.add_paragraph(f"Notes: {notes}")
            doc.add_paragraph("-"*30)
        path = filedialog.asksaveasfilename(defaultextension=".docx", filetypes=[("Word","*.docx")])
        if path:
            doc.save(path)
            messagebox.showinfo("Exported", f"Exported to {path}")
    def export_odt(self):
        if not self._verify_master_password():
            return
        odt = OpenDocumentText()
        for row in self.c.execute("SELECT title, username, password, notes FROM passwords"):
            title, user, pwd, notes = self._decode_vault_entry_fields(*row)
            for text in [f"Title: {title}", f"Username: {user}", f"Password: {pwd}", f"Notes: {notes}", "-"*30]:
                p = P(text=text)
                odt.text.addElement(p)
        path = filedialog.asksaveasfilename(defaultextension=".odt", filetypes=[("OpenDocument","*.odt")])
        if path:
            odt.save(path)
            messagebox.showinfo("Exported", f"Exported to {path}")
    def export_txt(self):
        if not self._verify_master_password():
            return
        path = filedialog.asksaveasfilename(defaultextension=".txt", filetypes=[("Text","*.txt")])
        if path:
            with open(path, "w", encoding="utf-8") as f:
                for row in self.c.execute("SELECT title, username, password, notes FROM passwords"):
                    title, user, pwd, notes = self._decode_vault_entry_fields(*row)
                    f.write(f"Title: {title}\n")
                    f.write(f"Username: {user}\n")
                    f.write(f"Password: {pwd}\n")
                    f.write(f"Notes: {notes}\n")
                    f.write("-"*30 + "\n")
            messagebox.showinfo("Exported", f"Exported to {path}")
    def export_xlsx(self):
        if not self._verify_master_password():
            return
        wb = openpyxl.Workbook()
        ws = wb.active
        ws.append(["Title", "Username", "Password", "Notes"])
        for row in self.c.execute("SELECT title, username, password, notes FROM passwords"):
            title, user, pwd, notes = self._decode_vault_entry_fields(*row)
            ws.append([title, user, pwd, notes])
        path = filedialog.asksaveasfilename(defaultextension=".xlsx", filetypes=[("Excel","*.xlsx")])
        if path:
            wb.save(path)
            messagebox.showinfo("Exported", f"Exported to {path}")
    def export_ods(self):
        if not self._verify_master_password():
            return
        doc = OpenDocumentSpreadsheet()
        table = Table(name="Passwords")
        doc.spreadsheet.addElement(table)
        header_row = TableRow()
        for header in ["Title", "Username", "Password", "Notes"]:
            cell = TableCell()
            p = P(text=header)
            cell.addElement(p)
            header_row.addElement(cell)
        table.addElement(header_row)
        for row in self.c.execute("SELECT title, username, password, notes FROM passwords"):
            title, user, pwd, notes = self._decode_vault_entry_fields(*row)
            data_row = TableRow()
            for value in [title, user, pwd, notes]:
                cell = TableCell()
                p = P(text=value)
                cell.addElement(p)
                data_row.addElement(cell)
            table.addElement(data_row)
        path = filedialog.asksaveasfilename(defaultextension=".ods", filetypes=[("OpenDocument Spreadsheet","*.ods")])
        if path:
            doc.save(path)
            messagebox.showinfo("Exported", f"Exported to {path}")
    def export_csv(self):
        if not self._verify_master_password():
            return
        data = []
        for row in self.c.execute("SELECT title, username, password, notes FROM passwords"):
            title, user, pwd, notes = self._decode_vault_entry_fields(*row)
            data.append({"Title": title, "Username": user, "Password": pwd, "Notes": notes})
        df = pd.DataFrame(data)
        path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV","*.csv")])
        if path:
            df.to_csv(path, index=False)
            messagebox.showinfo("Exported", f"Exported to {path}")
    def export_odp(self):
        if not self._verify_master_password():
            return
        doc = OpenDocumentPresentation()
        master = MasterPage(name="Default", pagelayoutname="Default")
        doc.masterstyles.addElement(master)
        rows = self.c.execute("SELECT id, title, username, password, notes FROM passwords").fetchall()
        for row in rows:
            id_, title, user, pwd_enc, notes = row
            title, user, pwd, notes = self._decode_vault_entry_fields(title, user, pwd_enc, notes)
            page = Page(masterpagename="Default")
            doc.presentation.addElement(page)
            # Search for icon by file name
            icon_path = None
            for ext in ['.png', '.jpg', '.jpeg']:
                possible_path = os.path.join(stored_icons_path, f"{id_}{ext}")
                if os.path.exists(possible_path):
                    icon_path = possible_path
                    break
            if icon_path:
                href = doc.addPicture(icon_path)
                image_frame = Frame(width="10cm", height="10cm", x="2cm", y="4cm", anchortype="page")
                image = Image(href=href, type="simple", show="embed", actuate="onLoad")
                image_frame.addElement(image)
                page.addElement(image_frame)
            text_frame = Frame(width="15cm", height="10cm", x="14cm", y="4cm", anchortype="page")
            textbox = TextBox()
            text_frame.addElement(textbox)
            textbox.addElement(P(text=f"Title: {title}"))
            textbox.addElement(P(text=f"Username: {user}"))
            textbox.addElement(P(text=f"Password: {pwd}"))
            textbox.addElement(P(text=f"Notes: {notes}"))
            page.addElement(text_frame)
        path = filedialog.asksaveasfilename(defaultextension=".odp", filetypes=[("OpenDocument Presentation","*.odp")])
        if path:
            doc.save(path)
            messagebox.showinfo("Exported", f"Exported to {path}")
    def export_pptx(self):
        if not self._verify_master_password():
            return
        prs = Presentation()
        rows = self.c.execute("SELECT id, title, username, password, notes FROM passwords").fetchall()
        for row in rows:
            id_, title, user, pwd_enc, notes = row
            title, user, pwd, notes = self._decode_vault_entry_fields(title, user, pwd_enc, notes)
            slide_layout = prs.slide_layouts[6] # blank slide
            slide = prs.slides.add_slide(slide_layout)
            # Search for icon by file name
            icon_path = None
            for ext in ['.png', '.jpg', '.jpeg']:
                possible_path = os.path.join(stored_icons_path, f"{id_}{ext}")
                if os.path.exists(possible_path):
                    icon_path = possible_path
                    break
            if icon_path:
                slide.shapes.add_picture(icon_path, Inches(1), Inches(1), Inches(5), Inches(5))
            txBox = slide.shapes.add_textbox(Inches(7), Inches(1), Inches(5), Inches(5))
            tf = txBox.text_frame
            tf.add_paragraph().text = f"Title: {title}"
            tf.add_paragraph().text = f"Username: {user}"
            tf.add_paragraph().text = f"Password: {pwd}"
            tf.add_paragraph().text = f"Notes: {notes}"
        path = filedialog.asksaveasfilename(defaultextension=".pptx", filetypes=[("PowerPoint","*.pptx")])
        if path:
            prs.save(path)
            messagebox.showinfo("Exported", f"Exported to {path}")
    def export_singularity(self):
        if not self._verify_master_password():
            return
        if not self.db_path or not os.path.exists(self.db_path):
            messagebox.showerror("Error", "Database file not found.")
            return
        extension = ".singularity2" if self._vault_encryption_version() >= 2 else ".singularity"
        label = "Black Hole v2 Vault" if extension == ".singularity2" else "Black Hole Legacy Vault"
        path = filedialog.asksaveasfilename(defaultextension=extension,
                                             filetypes=[(label, f"*{extension}")])
        if not path:
            return
        try:
            if self.conn:
                dest = sqlite3.connect(path)
                self.conn.backup(dest)
                dest.close()
            else:
                shutil.copy2(self.db_path, path)
            messagebox.showinfo("Exported", f"Exported to {path}")
        except Exception as e:
            messagebox.showerror("Error", f"Export failed: {e}")
    def export_icons(self):
        export_dir = filedialog.askdirectory(title="Select Export Directory for Icons")
        if not export_dir:
            return
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M")
        archive_name = f"{timestamp}.hawking"
        archive_path = os.path.join(export_dir, archive_name)
        count = 0
        with zipfile.ZipFile(archive_path, "w", zipfile.ZIP_DEFLATED) as archive:
            for file in os.listdir(stored_icons_path):
                src = os.path.join(stored_icons_path, file)
                if os.path.isfile(src):
                    archive.write(src, arcname=file)
                    count += 1
        messagebox.showinfo(
            "Exported",
            f"Exported {count} icons to\n{archive_path}"
        )
    def show_help(self):
        help_url = "https://github.com/DirectedHunt42/BlackHole/wiki"
        webbrowser.open_new(help_url)
    #--- About Popup ---
    def show_about(self):
        if self.webview_mode:
            self._open_web_dialog("About")
            return
        popup = ctk.CTkToplevel(self)
        popup.title("About Black Hole")
        popup.configure(fg_color=BG)
        popup.geometry("520x430")
        popup.minsize(420, 360)
        PasswordManager.set_window_icon(popup)
        pil_image_bh = Image.open(BLACK_HOLE_WIDE_LOGO)
        bh_width, bh_height = pil_image_bh.size
        new_width_bh = 168
        new_height_bh = int((new_width_bh / bh_width) * bh_height)
        bh_ctk_image = ctk.CTkImage(
            light_image=pil_image_bh,
            dark_image=pil_image_bh,
            size=(new_width_bh, new_height_bh)
        )
        bh_label = ctk.CTkLabel(popup, image=bh_ctk_image, text="")
        bh_label.pack(pady=(16, 6))
        ctk.CTkLabel(popup, text="Black Hole Password Manager", font=("Nunito", 16, "bold"),
                    text_color=TEXT, fg_color=BG).pack(pady=(12, 6))
        ctk.CTkLabel(popup, text=f"Version {VERSION}",
                    text_color=ACCENT_DIM, fg_color=BG).pack(pady=(0, 12))
        try:
            with open(LICENSE_TEXT, 'r', encoding='utf-8') as f:
                license_content = f.read()
        except Exception as e:
            print(f"Error loading license file: {e}")
            license_content = "Could not load license information."
        license_box = ctk.CTkTextbox(popup,
                                    width=460,
                                    height=190,
                                    text_color=TEXT,
                                    fg_color=BG,
                                    wrap="word")
        license_box.insert("1.0", license_content)
        license_box.configure(state="disabled")
        license_box.pack(padx=20, pady=(0, 10), fill="both", expand=True)
        ctk.CTkButton(popup, text="OK", command=lambda: (popup.grab_release(), popup.destroy()),
                    fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=120).pack(pady=(0, 12))
        safe_modal(popup)
        self.wait_window(popup)
    def reset_app(self):
        if self.webview_mode:
            if self.webview_window is not None and self.webview_loaded:
                self.webview_window.run_js("window.openResetDialog && window.openResetDialog()")
            return
        if not messagebox.askyesno("Confirm Reset", "Are you sure you want to reset the app? This will delete settings and stored icons, but not the database."):
            return
        if not self._verify_master_password():
            return
        self.conn.close()
        shutil.rmtree(app_data_dir)
        messagebox.showinfo("Reset Complete", "App reset. Restart the application.")
        self.exit_app()
    def check_for_update(self, auto_check):
        q = queue.Queue()
        def check_task():
            try:
                url = "https://api.github.com/repos/DirectedHunt42/BlackHole/releases/latest"
                req = urllib.request.Request(url, headers={'User-Agent': 'EchoHub', 'Accept': 'application/vnd.github.v3+json'})
                with urllib.request.urlopen(req, timeout=15) as response:
                    data = json.loads(response.read().decode('utf-8'))
                q.put(data)
            except Exception:
                q.put(None)
        threading.Thread(target=check_task, daemon=True).start()
        def process_queue():
            try:
                data = q.get_nowait()
            except queue.Empty:
                self.after(250, process_queue)
                return
            if data:
                self.do_update_confirm(data, auto_check)
    def do_update_confirm(self, data, auto_check):
        try:
            title = data.get('name', '').strip()
            if title.lower().startswith("release "):
                new_ver = title[len("Release "):].strip()
            elif title.lower().startswith("v"):
                new_ver = title[1:].strip()
            else:
                new_ver = title
            current_ver = VERSION
            def version_to_tuple(v):
                return tuple(map(int, v.strip("v").split(".")))
            if version_to_tuple(new_ver) > version_to_tuple(current_ver):
                message = f"A new version ({new_ver}) is available. Do you want to download and install it?"
                if messagebox.askyesno("Update Available", message):
                    self.download_and_install(data)
            else:
                if (auto_check == False):
                    messagebox.showinfo("No Update", "You are using the latest version.")
        except Exception as e:
            print(f"Update check failed: {e}")
    def change_master_password(self):
        if self.webview_mode:
            if self.webview_window is not None and self.webview_loaded:
                self.webview_window.run_js("window.openChangePassword && window.openChangePassword()")
            return
        if not self._verify_master_password():
            return
        popup = ctk.CTkToplevel(self)
        popup.title("Change Master Password")
        popup.configure(fg_color=BG)
        popup.resizable(False, False)
        PasswordManager.set_window_icon(popup)
        ctk.CTkLabel(popup, text="Change Master Password", font=("Nunito", 16, "bold"), text_color=TEXT).pack(pady=(16,6))
        frame = ctk.CTkFrame(popup, fg_color=CARD, corner_radius=8)
        frame.pack(padx=20, pady=8, fill="both", expand=False)
        new_pwd_var = StringVar()
        new_pwd_lable = ctk.CTkLabel(frame, text="Enter New Master Password:", text_color=TEXT, fg_color=CARD)
        new_pwd_lable.pack(padx=12, pady=(12,0))
        new_pwd_entry = ctk.CTkEntry(frame, placeholder_text="New Master Password", show="*", textvariable=new_pwd_var, width=360)
        new_pwd_entry.pack(padx=12, pady=(12,6))
        confirm_var = StringVar()
        confirm_lable = ctk.CTkLabel(frame, text="Confirm New Master Password:", text_color=TEXT, fg_color=CARD)
        confirm_lable.pack(padx=12, pady=(6,0))
        confirm_entry = ctk.CTkEntry(frame, placeholder_text="Confirm New Password", show="*", textvariable=confirm_var, width=360)
        confirm_entry.pack(padx=12, pady=(6,6))
        def toggle_show():
            show = "" if new_pwd_entry.cget("show") == "*" else "*"
            new_pwd_entry.configure(show=show)
            confirm_entry.configure(show=show)
        ctk.CTkButton(frame, text="Show/Hide", command=toggle_show, fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=120).pack(pady=(0,10))
        def change():
            new_pwd = new_pwd_var.get()
            confirm = confirm_var.get()
            if len(new_pwd) < 12 or new_pwd != confirm:
                messagebox.showerror("Error", "Use at least 12 characters and make sure both passwords match.", parent=popup)
                return
            popup.destroy()
            self._reencrypt_with_new_password(new_pwd)
        ctk.CTkButton(popup, text="Change", command=change, fg_color=ACCENT, text_color=BG, hover_color=ACCENT_DIM, width=200).pack(pady=12)
        safe_modal(popup)
        self.wait_window(popup)
    def _reencrypt_with_new_password(self, new_pwd):
        old_fernet = self.fernet
        new_key = derive_key(new_pwd, self.salt)
        new_fernet = Fernet(new_key)
        progress_popup = ctk.CTkToplevel(self)
        progress_popup.title("Re-encrypting")
        progress_popup.configure(fg_color=BG)
        progress_popup.resizable(False, False)
        ctk.CTkLabel(progress_popup, text="Re-encrypting vault fields...", text_color=TEXT).pack(pady=10)
        progress_bar = ctk.CTkProgressBar(progress_popup, mode="determinate", width=300)
        progress_bar.pack(pady=10)
        progress_bar.set(0)
        safe_modal(progress_popup)
        count = self.c.execute("SELECT COUNT(*) FROM passwords").fetchone()[0]
        version = self._vault_encryption_version()
        current = 0
        last_id = 0
        try:
            self.c.execute("BEGIN IMMEDIATE")
            while True:
                rows = self.c.execute(
                    "SELECT id, username, password, notes FROM passwords "
                    "WHERE id>? ORDER BY id LIMIT 100", (last_id,)
                ).fetchall()
                if not rows:
                    break
                updates = []
                for id_, username, pwd_enc, notes in rows:
                    last_id = id_
                    if version >= 2:
                        username = old_fernet.decrypt(username.encode()).decode() if username else ""
                        notes = old_fernet.decrypt(notes.encode()).decode() if notes else ""
                        username = new_fernet.encrypt(username.encode()).decode() if username else ""
                        notes = new_fernet.encrypt(notes.encode()).decode() if notes else ""
                    password = old_fernet.decrypt(pwd_enc.encode()).decode() if pwd_enc else ""
                    password = new_fernet.encrypt(password.encode()).decode() if password else ""
                    updates.append((username, password, notes, id_))
                    current += 1
                self.conn.executemany(
                    "UPDATE passwords SET username=?, password=?, notes=? WHERE id=?", updates
                )
                progress_bar.set(min(1, current / count))
                progress_popup.update_idletasks()
            self.conn.commit()
        except Exception:
            self.conn.rollback()
            progress_popup.destroy()
            messagebox.showerror("Error", "The vault could not be re-encrypted. The original vault is still available.")
            return
        new_verif = new_fernet.encrypt(b"VERIFICATION").decode()
        self.settings["verification"] = new_verif
        self._save_settings()
        self.fernet = new_fernet
        progress_popup.destroy()
        messagebox.showinfo("Success", "Master password changed and entries re-encrypted.")
        self.load_cards() # Reload UI to refresh encrypted values in lambdas
    def download_and_install(self, data):
        progress_popup = ctk.CTkToplevel(self)
        progress_popup.title("Downloading Update")
        progress_popup.configure(fg_color=BG)
        progress_popup.resizable(False, False)
        progress_popup.after(250, lambda: PasswordManager.set_window_icon(progress_popup))
        label = ctk.CTkLabel(progress_popup, text="Downloading update...", text_color=TEXT)
        label.pack(pady=10)
        progress_bar = ctk.CTkProgressBar(progress_popup, mode="determinate", width=300)
        progress_bar.pack(pady=10)
        progress_bar.set(0)
        safe_modal(progress_popup)
        q = queue.Queue()
        def download_task():
            temp_path = None
            try:
                asset = next((item for item in data.get("assets", [])
                              if item.get("name") == "Black_hole_setup.exe"), None)
                if not asset:
                    raise ValueError("No installer was attached to this release.")
                download_url = asset.get("browser_download_url", "")
                parsed_url = urlsplit(download_url)
                if parsed_url.scheme != "https" or parsed_url.hostname != "github.com":
                    raise ValueError("The release installer URL is not a trusted HTTPS GitHub URL.")
                digest_field = asset.get("digest") or ""
                if not digest_field.lower().startswith("sha256:"):
                    raise ValueError("This release does not publish a SHA-256 installer digest, so it cannot be verified.")
                expected_digest = digest_field.split(":", 1)[1].lower()
                if len(expected_digest) != 64 or any(c not in "0123456789abcdef" for c in expected_digest):
                    raise ValueError("The release installer digest is malformed.")
                expected_size = int(asset.get("size") or 0)
                max_size = 500 * 1024 * 1024
                if expected_size <= 0 or expected_size > max_size:
                    raise ValueError("The release installer size is missing or exceeds the 500 MB limit.")
                fd, temp_path = tempfile.mkstemp(prefix="BlackHoleUpdate-", suffix=".exe")
                os.close(fd)
                req = urllib.request.Request(download_url, headers={"User-Agent": "BlackHole"})
                hasher = hashlib.sha256()
                downloaded = 0
                last_progress_time = 0.0
                with urllib.request.urlopen(req, timeout=30) as response, open(temp_path, "wb") as out_file:
                    response_size = int(response.headers.get("Content-Length", 0) or 0)
                    if response_size and response_size != expected_size:
                        raise ValueError("The installer size does not match the release metadata.")
                    downloaded = 0
                    chunk_size = 1024 * 1024 # 1MB
                    while True:
                        chunk = response.read(chunk_size)
                        if not chunk:
                            break
                        downloaded += len(chunk)
                        if downloaded > max_size:
                            raise ValueError("The downloaded installer exceeds the 500 MB limit.")
                        hasher.update(chunk)
                        out_file.write(chunk)
                        now = time.monotonic()
                        if now - last_progress_time >= 0.25:
                            q.put(("progress", downloaded, expected_size))
                            last_progress_time = now
                if downloaded != expected_size:
                    raise ValueError("The downloaded installer size does not match the release metadata.")
                if hasher.hexdigest().lower() != expected_digest:
                    raise ValueError("The installer SHA-256 digest does not match the release metadata.")
                q.put(("success", temp_path))
            except Exception as e:
                if temp_path and os.path.exists(temp_path):
                    try:
                        os.remove(temp_path)
                    except OSError:
                        pass
                q.put(("error", str(e)))
        threading.Thread(target=download_task, daemon=True).start()
        def process_queue():
            try:
                result = q.get_nowait()
                if result[0] == "progress":
                    downloaded, total = result[1], result[2]
                    if total > 0:
                        progress_bar.set(downloaded / total)
                        mb_down = downloaded / (1024 * 1024)
                        mb_total = total / (1024 * 1024)
                        label.configure(text=f"Downloading: {mb_down:.2f} / {mb_total:.2f} MB")
                    self.after(100, process_queue)
                elif result[0] == "success":
                    try:
                        os.startfile(result[1])
                    except Exception as e:
                        try:
                            os.remove(result[1])
                        except OSError:
                            pass
                        progress_popup.destroy()
                        messagebox.showerror("Error", f"The verified installer could not be opened: {e}")
                        return
                    progress_popup.destroy()
                    self.exit_app()
                elif result[0] == "error":
                    progress_popup.destroy()
                    messagebox.showerror("Error", f"Failed to download update: {result[1]}")
            except queue.Empty:
                self.after(100, process_queue)
        self.after(100, process_queue)
        self.wait_window(progress_popup)
class WebViewApi:
    """Small, local-only bridge between the WebView UI and the vault."""

    def __init__(self, app):
        # pywebview introspects public attributes; exposing the app also exposes its native window.
        self._app = app
        self._is_maximized = False

    def _call_on_tk(self, callback):
        if threading.get_ident() == self._app._tk_thread_id:
            return callback()
        result = Future()

        def run():
            if result.cancelled():
                return
            try:
                result.set_result(callback())
            except BaseException as error:
                result.set_exception(error)

        try:
            self._app.after(0, run)
        except Exception as error:
            raise RuntimeError("The vault window is no longer available.") from error
        return result.result(timeout=120)

    def _icon_data(self, entry_id):
        for extension in (".png", ".jpg", ".jpeg"):
            path = os.path.join(stored_icons_path, f"{entry_id}{extension}")
            if not os.path.isfile(path):
                continue
            try:
                if os.path.getsize(path) > 8 * 1024 * 1024:
                    return ""
                mime = mimetypes.guess_type(path)[0] or "image/png"
                with open(path, "rb") as icon_file:
                    encoded = base64.b64encode(icon_file.read()).decode("ascii")
                return f"data:{mime};base64,{encoded}"
            except OSError:
                return ""
        return ""

    def getStatus(self):
        def get_status():
            return {
                "locked": not self._app.authenticated,
                "needsSetup": self._app.needs_setup,
                "theme": self._app.settings.get("theme", "dark"),
                "orderMode": self._app.order_mode,
                "version": VERSION,
                "encryptionVersion": self._app._vault_encryption_version(),
                "encryptionCleanupPending": self._app._vault_encryption_cleanup_pending(),
            }
        return self._call_on_tk(get_status)

    def createVault(self, password, confirmation, directory=""):
        def create_vault():
            if not self._app.needs_setup:
                return {"ok": False, "error": "A vault is already configured."}
            if not isinstance(password, str) or len(password) < 12:
                return {"ok": False, "error": "Use a master password with at least 12 characters."}
            if password != confirmation:
                return {"ok": False, "error": "The passwords do not match."}
            if directory:
                if not isinstance(directory, str) or len(directory) > 32768:
                    return {"ok": False, "error": "Choose a valid folder."}
                db_path = os.path.join(os.path.abspath(directory), "BlackHolePasswords.db")
            else:
                db_path = self._app.db_path or os.path.join(app_data_dir, "BlackHolePasswords.db")
            os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
            if os.path.exists(db_path):
                try:
                    existing = sqlite3.connect(db_path)
                    row = existing.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='passwords'"
                    ).fetchone()
                    has_rows = bool(row and existing.execute("SELECT 1 FROM passwords LIMIT 1").fetchone())
                    existing.close()
                except sqlite3.Error:
                    return {"ok": False, "error": "The existing database cannot be opened. Choose an existing vault to import."}
                if has_rows:
                    return {"ok": False, "error": "A database already exists here. Import that vault or move the file first."}
            try:
                self._app.db_path = db_path
                if self._app.conn is not None:
                    self._app.conn.close()
                self._app._init_db()
                self._app._set_vault_encryption_version(2)
                self._app.salt = os.urandom(16)
                self._app.fernet = Fernet(derive_key(password, self._app.salt))
                self._app.settings.update({
                    "salt": urlsafe_b64encode(self._app.salt).decode("ascii"),
                    "verification": self._app.fernet.encrypt(b"VERIFICATION").decode("ascii"),
                    "db_path": self._app.db_path,
                    "master_password_set": True,
                })
                self._app._save_settings()
                self._app.authenticated = True
                self._app.needs_setup = False
                self._app.ui_built = True
                return {"ok": True}
            except Exception as error:
                return {"ok": False, "error": f"Could not create the vault: {error}"}
        return self._call_on_tk(create_vault)

    def chooseVaultFile(self):
        def choose_file():
            return filedialog.askopenfilename(
                title="Choose an existing Black Hole vault",
                filetypes=[("Vault databases", "*.db *.singularity *.singularity2"), ("All files", "*.*")],
                parent=self._app,
            )
        return self._call_on_tk(choose_file)

    def chooseVaultFolder(self):
        def choose_folder():
            return filedialog.askdirectory(
                title="Choose where to save the vault database",
                parent=self._app,
            )
        return self._call_on_tk(choose_folder)

    def importVault(self, path, sync_key, password):
        def import_vault():
            if not isinstance(path, str) or not path or len(path) > 32768:
                return {"ok": False, "error": "Choose a valid vault file."}
            try:
                salt = urlsafe_b64decode(str(sync_key).encode("ascii"))
                if len(salt) != 16:
                    raise ValueError("The sync key must contain a 16-byte salt.")
                fernet = Fernet(derive_key(str(password), salt))
                imported = sqlite3.connect(path)
                table = imported.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='passwords'"
                ).fetchone()
                if not table:
                    raise ValueError("This file does not contain a Black Hole vault.")
                metadata_table = imported.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='vault_metadata'"
                ).fetchone()
                version_row = imported.execute(
                    "SELECT value FROM vault_metadata WHERE key='encryption_version'"
                ).fetchone() if metadata_table else None
                imported_version = int(version_row[0]) if version_row else 1
                if imported_version >= 2:
                    row = imported.execute(
                        "SELECT username, password, notes FROM passwords WHERE "
                        "COALESCE(username, '') != '' OR COALESCE(password, '') != '' OR COALESCE(notes, '') != '' LIMIT 1"
                    ).fetchone()
                    if row:
                        encrypted_sample = next((value for value in row if value), None)
                        if encrypted_sample:
                            fernet.decrypt(encrypted_sample.encode())
                else:
                    row = imported.execute(
                        "SELECT password FROM passwords WHERE password IS NOT NULL AND password != '' LIMIT 1"
                    ).fetchone()
                    if row:
                        fernet.decrypt(row[0].encode())
                imported.close()
                if self._app.conn is not None:
                    self._app.conn.close()
                self._app.db_path = os.path.abspath(path)
                self._app.salt = salt
                self._app.fernet = fernet
                self._app.settings.update({
                    "salt": urlsafe_b64encode(salt).decode("ascii"),
                    "verification": fernet.encrypt(b"VERIFICATION").decode("ascii"),
                    "db_path": self._app.db_path,
                    "master_password_set": True,
                })
                self._app._init_db()
                self._app._save_settings()
                self._app.authenticated = True
                self._app.needs_setup = False
                self._app.ui_built = True
                return {"ok": True}
            except Exception as error:
                try:
                    imported.close()
                except Exception:
                    pass
                return {"ok": False, "error": str(error) if isinstance(error, ValueError) else "The sync key or master password is incorrect."}
        return self._call_on_tk(import_vault)

    def verifyMasterPassword(self, password):
        def verify_password():
            if not self._app.authenticated or not isinstance(password, str) or self._app.salt is None:
                return {"ok": False, "error": "Unlock the vault first."}
            try:
                candidate = Fernet(derive_key(password, self._app.salt))
                if not self._app._fernet_valid_for_vault(candidate):
                    raise ValueError("Verification failed")
                return {"ok": True}
            except Exception:
                return {"ok": False, "error": "Incorrect master password."}
        return self._call_on_tk(verify_password)

    def getSyncKey(self, password):
        def get_sync_key():
            if not self._app.authenticated or self._app.salt is None:
                return {"ok": False, "error": "Unlock the vault first."}
            try:
                candidate = Fernet(derive_key(str(password), self._app.salt))
                if not self._app._fernet_valid_for_vault(candidate):
                    raise ValueError("Verification failed")
                return {"ok": True, "key": urlsafe_b64encode(self._app.salt).decode("ascii")}
            except Exception:
                return {"ok": False, "error": "Incorrect master password."}
        return self._call_on_tk(get_sync_key)

    def copyText(self, value):
        if not isinstance(value, str) or len(value) > 4096:
            return {"ok": False, "error": "Invalid clipboard text."}
        def copy_text():
            if not self._app.authenticated:
                return {"ok": False, "error": "Unlock the vault first."}
            return {"ok": self._app._copy_to_clipboard(value)}
        return self._call_on_tk(copy_text)

    def changeMasterPassword(self, current_password, new_password, confirmation):
        def change_password():
            if not self._app.authenticated or self._app.fernet is None:
                return {"ok": False, "error": "Unlock the vault first."}
            if not isinstance(new_password, str) or len(new_password) < 12 or len(new_password) > 4096:
                return {"ok": False, "error": "Use a master password with at least 12 characters."}
            if new_password != confirmation:
                return {"ok": False, "error": "The new passwords do not match."}
            if not isinstance(current_password, str) or len(current_password) > 4096:
                return {"ok": False, "error": "Incorrect current master password."}
            try:
                app = self._app
                old_fernet = Fernet(derive_key(current_password, app.salt))
                if not app._fernet_valid_for_vault(old_fernet):
                    raise ValueError("Verification failed")
                new_fernet = Fernet(derive_key(new_password, app.salt))
                version = app._vault_encryption_version()
                app.c.execute("BEGIN IMMEDIATE")
                last_id = 0
                while True:
                    rows = app.c.execute(
                        "SELECT id, username, password, notes FROM passwords "
                        "WHERE id>? ORDER BY id LIMIT 100", (last_id,)
                    ).fetchall()
                    if not rows:
                        break
                    updates = []
                    for entry_id, username, encrypted, notes in rows:
                        last_id = entry_id
                        if version >= 2:
                            username = old_fernet.decrypt(username.encode()).decode() if username else ""
                            notes = old_fernet.decrypt(notes.encode()).decode() if notes else ""
                            username = new_fernet.encrypt(username.encode()).decode() if username else ""
                            notes = new_fernet.encrypt(notes.encode()).decode() if notes else ""
                        clear_password = old_fernet.decrypt(encrypted.encode()).decode() if encrypted else ""
                        encrypted_password = new_fernet.encrypt(clear_password.encode()).decode() if clear_password else ""
                        updates.append((username, encrypted_password, notes, entry_id))
                    app.conn.executemany(
                        "UPDATE passwords SET username=?, password=?, notes=? WHERE id=?",
                        updates,
                    )
                app.conn.commit()
                self._app.settings["verification"] = new_fernet.encrypt(b"VERIFICATION").decode("ascii")
                self._app._save_settings()
                self._app.fernet = new_fernet
                return {"ok": True}
            except Exception:
                self._app.conn.rollback()
                return {"ok": False, "error": "The current master password is incorrect, or the vault could not be updated."}
        return self._call_on_tk(change_password)

    def resetApp(self, password):
        def reset_app():
            if not self._app.authenticated or self._app.salt is None:
                return {"ok": False, "error": "Unlock the vault first."}
            try:
                candidate = Fernet(derive_key(str(password), self._app.salt))
                if not self._app._fernet_valid_for_vault(candidate):
                    raise ValueError("Verification failed")
            except Exception:
                return {"ok": False, "error": "Incorrect master password."}
            if self._app.conn is not None:
                self._app.conn.close()
                self._app.conn = None
                self._app.c = None
            for target in (settings_path, order_path, pinned_path):
                try:
                    os.remove(target)
                except FileNotFoundError:
                    pass
            shutil.rmtree(stored_icons_path, ignore_errors=True)
            self._app.after(0, self._app.exit_app)
            return {"ok": True}
        return self._call_on_tk(reset_app)

    def getSettings(self):
        def get_settings():
            return {
                "launchWithWindows": bool(self._app.settings.get("launch_with_windows", False)),
                "minimizeToTray": bool(self._app.settings.get("minimize_to_tray", False)),
                "checkUpdates": bool(self._app.settings.get("check_updates_on_startup", True)),
                "theme": self._app.settings.get("theme", "system"),
                "encryptionVersion": self._app._vault_encryption_version(),
                "encryptionCleanupPending": self._app._vault_encryption_cleanup_pending(),
            }
        return self._call_on_tk(get_settings)

    def upgradeVaultEncryption(self):
        def upgrade_vault():
            app = self._app
            if not app.authenticated or app.fernet is None or app.conn is None:
                return {"ok": False, "error": "Unlock the vault first."}
            if app._vault_encryption_version() >= 2:
                return {"ok": True, "alreadyUpgraded": True}
            try:
                app.c.execute("PRAGMA secure_delete=ON")
                app.c.execute("BEGIN IMMEDIATE")
                app.c.execute(
                    "INSERT OR REPLACE INTO vault_metadata (key, value) VALUES ('encryption_version', '2')"
                )
                app.c.execute(
                    "INSERT OR REPLACE INTO vault_metadata (key, value) VALUES ('encryption_cleanup_pending', '1')"
                )
                last_id = 0
                while True:
                    rows = app.c.execute(
                        "SELECT id, username, notes FROM passwords "
                        "WHERE id>? ORDER BY id LIMIT 100", (last_id,)
                    ).fetchall()
                    if not rows:
                        break
                    updates = []
                    for entry_id, username, notes in rows:
                        last_id = entry_id
                        encrypted_username = app._encrypt_vault_field(username, version=2)
                        encrypted_notes = app._encrypt_vault_field(notes, version=2)
                        updates.append((encrypted_username, encrypted_notes, entry_id))
                    app.c.executemany(
                        "UPDATE passwords SET username=?, notes=? WHERE id=?",
                        updates,
                    )
                app.conn.commit()
                cleaned = app._finish_vault_encryption_cleanup()
                return {"ok": True, "encryptionVersion": 2, "cleanupPending": not cleaned}
            except Exception as error:
                try:
                    app.conn.rollback()
                except Exception:
                    pass
                _bootstrap_log(f"Vault field encryption upgrade failed: {error}")
                return {
                    "ok": False,
                    "error": "Could not safely finish encrypting the vault. Your original vault remains available; try again after closing other apps using it.",
                }
        return self._call_on_tk(upgrade_vault)

    def exportLegacyVaultBackup(self):
        def export_backup():
            app = self._app
            if not app.authenticated or app.conn is None or app.db_path is None:
                return {"ok": False, "error": "Unlock the vault first."}
            if app._vault_encryption_version() >= 2:
                return {"ok": False, "error": "This vault is already using the newer format."}
            path = filedialog.asksaveasfilename(
                title="Export a legacy backup before conversion",
                initialfile=f"{os.path.splitext(os.path.basename(app.db_path))[0]}-legacy.singularity",
                defaultextension=".singularity",
                filetypes=[("Black Hole legacy vault", "*.singularity")],
                parent=app,
            )
            if not path:
                return {"ok": False, "cancelled": True}
            if os.path.splitext(path)[1].lower() != ".singularity":
                return {"ok": False, "error": "Choose a .singularity file for the legacy backup."}
            if os.path.normcase(os.path.abspath(path)) == os.path.normcase(os.path.abspath(app.db_path)):
                return {"ok": False, "error": "The backup must not overwrite the open vault."}

            temporary_path = None
            destination = None
            try:
                backup_directory = os.path.dirname(os.path.abspath(path))
                descriptor, temporary_path = tempfile.mkstemp(
                    prefix=".BlackHole-legacy-backup-",
                    suffix=".tmp",
                    dir=backup_directory,
                )
                os.close(descriptor)
                destination = sqlite3.connect(temporary_path)
                app.conn.backup(destination)
                destination.close()
                destination = None
                os.replace(temporary_path, path)
                temporary_path = None
                return {"ok": True}
            except Exception as error:
                _bootstrap_log(f"Legacy vault backup failed: {error}")
                return {"ok": False, "error": "Could not create the legacy backup. The vault was not converted."}
            finally:
                if destination is not None:
                    destination.close()
                if temporary_path and os.path.exists(temporary_path):
                    try:
                        os.remove(temporary_path)
                    except OSError as error:
                        _bootstrap_log(f"Could not remove temporary legacy backup: {error}")
        return self._call_on_tk(export_backup)

    def updateSetting(self, name, value):
        def update_setting():
            if name == "launchWithWindows":
                self._app.settings["launch_with_windows"] = bool(value)
                self._app.toggle_startup(bool(value))
            elif name == "minimizeToTray":
                self._app.settings["minimize_to_tray"] = bool(value)
                if self._app.settings.get("launch_with_windows", False):
                    self._app.toggle_startup(True)
            elif name == "checkUpdates":
                self._app.settings["check_updates_on_startup"] = bool(value)
            elif name == "theme" and value in ("system", "dark", "light"):
                self._app.settings["theme"] = value
                self._app._apply_theme(value)
            else:
                return {"ok": False, "error": "Unknown setting."}
            self._app._save_settings()
            return {"ok": True}
        return self._call_on_tk(update_setting)

    def selectSpreadsheet(self):
        def select_spreadsheet():
            if not self._app.authenticated:
                return {"ok": False, "error": "Unlock the vault first."}
            path = filedialog.askopenfilename(
                title="Choose a password spreadsheet",
                filetypes=[("CSV or Excel", "*.csv *.xlsx"), ("All files", "*.*")],
                parent=self._app,
            )
            if not path:
                return {"ok": False, "cancelled": True}
            try:
                if os.path.getsize(path) > 50 * 1024 * 1024:
                    raise ValueError("Choose a spreadsheet smaller than 50 MB.")
                extension = os.path.splitext(path)[1].lower()
                frame = pd.read_excel(path) if extension == ".xlsx" else pd.read_csv(path)
                if len(frame.columns) > 200 or len(frame.index) > 100000:
                    raise ValueError("The spreadsheet is too large to import (limit: 100,000 rows and 200 columns).")
                columns = [str(column) for column in frame.columns]
                if not columns:
                    raise ValueError("The spreadsheet does not contain any columns.")
                self._pending_spreadsheet = frame
                return {"ok": True, "columns": columns}
            except Exception as error:
                return {"ok": False, "error": f"Could not read spreadsheet: {error}"}
        return self._call_on_tk(select_spreadsheet)

    def importSpreadsheet(self, mapping):
        def import_spreadsheet():
            if not self._app.authenticated or self._app.fernet is None:
                return {"ok": False, "error": "Unlock the vault first."}
            frame = getattr(self, "_pending_spreadsheet", None)
            if frame is None or not isinstance(mapping, dict):
                return {"ok": False, "error": "Choose a spreadsheet first."}
            columns = {str(column) for column in frame.columns}
            title_column = mapping.get("title")
            if title_column not in columns:
                return {"ok": False, "error": "Choose the column that contains entry names."}
            selected = {key: value if value in columns else None for key, value in mapping.items()}
            count = 0
            new_ids = []
            try:
                for _, row in frame.iterrows():
                    title = row[selected["title"]]
                    if pd.isna(title) or not str(title).strip():
                        continue
                    def cell(field):
                        column = selected.get(field)
                        value = row[column] if column else ""
                        return "" if pd.isna(value) else str(value)
                    username = cell("username")
                    password = cell("password")
                    notes = cell("notes")
                    version = self._app._vault_encryption_version()
                    encrypted_username = self._app._encrypt_vault_field(username[:4096], version=version)
                    encrypted = self._app._encrypt_vault_field(password[:16384], always=True, version=version)
                    encrypted_notes = self._app._encrypt_vault_field(notes[:64000], version=version)
                    self._app.c.execute(
                        "INSERT INTO passwords (title, username, password, notes) VALUES (?, ?, ?, ?)",
                        (str(title).strip()[:500], encrypted_username, encrypted, encrypted_notes),
                    )
                    count += 1
                    if self._app.order_mode == "custom":
                        new_ids.append(self._app.c.lastrowid)
                self._app.conn.commit()
                if new_ids:
                    self._app.custom_order.extend(new_ids)
                    self._app._save_order()
                self._pending_spreadsheet = None
                return {"ok": True, "count": count}
            except Exception as error:
                self._app.conn.rollback()
                return {"ok": False, "error": f"Could not import spreadsheet: {error}"}
        return self._call_on_tk(import_spreadsheet)

    def importIconBundle(self):
        def import_icon_bundle():
            if not self._app.authenticated:
                return {"ok": False, "error": "Unlock the vault first."}
            path = filedialog.askopenfilename(
                title="Choose an icon pack",
                filetypes=[("Black Hole icon pack", "*.hawking"), ("Zip archive", "*.zip")],
                parent=self._app,
            )
            if not path:
                return {"ok": False, "cancelled": True}
            destination = os.path.abspath(stored_icons_path)
            count = 0
            try:
                os.makedirs(destination, exist_ok=True)
                with zipfile.ZipFile(path, "r") as archive:
                    members = [item for item in archive.infolist() if not item.is_dir()]
                    if len(members) > 2000:
                        raise ValueError("The icon pack contains too many files (limit: 2,000).")
                    total_size = sum(item.file_size for item in members)
                    if total_size > 64 * 1024 * 1024:
                        raise ValueError("The icon pack is too large (limit: 64 MB unpacked).")
                    for member in members:
                        normalized = member.filename.replace("\\", "/")
                        if "/" in normalized or normalized in ("", ".", ".."):
                            raise ValueError("The icon pack contains an invalid file name.")
                        stem, extension = os.path.splitext(normalized)
                        if extension.lower() not in (".png", ".jpg", ".jpeg") or not stem.isdigit():
                            continue
                        target = os.path.abspath(os.path.join(destination, normalized))
                        if os.path.commonpath((destination, target)) != destination:
                            raise ValueError("The icon pack contains an invalid file path.")
                        with archive.open(member, "r") as source, open(target, "wb") as output:
                            shutil.copyfileobj(source, output, length=1024 * 1024)
                        count += 1
                self._app._cleanup_orphaned_icons()
                return {"ok": True, "count": count}
            except Exception as error:
                return {"ok": False, "error": f"Could not import icon pack: {error}"}
        return self._call_on_tk(import_icon_bundle)

    def chooseSingularityFile(self):
        def choose_file():
            return filedialog.askopenfilename(
                title="Choose a Black Hole vault file",
                filetypes=[("Black Hole vaults", "*.singularity *.singularity2"), ("All files", "*.*")],
                parent=self._app,
            )
        return self._call_on_tk(choose_file)

    def exportForeignVault(self, path, sync_key, password, export_format):
        def export_foreign_vault():
            if not self._app.authenticated or not isinstance(path, str) or not path:
                return {"ok": False, "error": "Choose a valid Black Hole vault file."}
            try:
                salt = urlsafe_b64decode(str(sync_key).encode("ascii"))
                if len(salt) != 16:
                    raise ValueError("The sync key is invalid.")
                fernet = Fernet(derive_key(str(password), salt))
                foreign_conn = sqlite3.connect(path)
                foreign_cursor = foreign_conn.cursor()
                table = foreign_cursor.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='passwords'"
                ).fetchone()
                if not table:
                    foreign_conn.close()
                    return {"ok": False, "error": "This file does not contain a Black Hole vault."}
                metadata = foreign_cursor.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='vault_metadata'"
                ).fetchone()
                version_row = foreign_cursor.execute(
                    "SELECT value FROM vault_metadata WHERE key='encryption_version'"
                ).fetchone() if metadata else None
                foreign_version = int(version_row[0]) if version_row else 1
                if foreign_version >= 2:
                    row = foreign_cursor.execute(
                        "SELECT username, password, notes FROM passwords WHERE "
                        "COALESCE(username, '') != '' OR COALESCE(password, '') != '' OR COALESCE(notes, '') != '' LIMIT 1"
                    ).fetchone()
                    if row:
                        token = next((value for value in row if value), None)
                        if token:
                            fernet.decrypt(token.encode())
                else:
                    row = foreign_cursor.execute(
                        "SELECT password FROM passwords WHERE password IS NOT NULL AND password != '' LIMIT 1"
                    ).fetchone()
                    if row:
                        fernet.decrypt(row[0].encode())
            except Exception:
                try:
                    foreign_conn.close()
                except Exception:
                    pass
                return {"ok": False, "error": "The sync key or master password is incorrect, or the file is invalid."}

            old_conn, old_cursor, old_db_path = self._app.conn, self._app.c, self._app.db_path
            old_fernet, old_salt = self._app.fernet, self._app.salt
            had_verification = "verification" in self._app.settings
            old_verification = self._app.settings.get("verification")
            try:
                self._app.conn = foreign_conn
                self._app.c = foreign_cursor
                self._app.db_path = path
                self._app.fernet = fernet
                self._app.salt = salt
                self._app.settings["verification"] = fernet.encrypt(b"VERIFICATION").decode("ascii")
                return self.exportVault(export_format, password)
            finally:
                try:
                    foreign_conn.close()
                except Exception:
                    pass
                self._app.conn, self._app.c, self._app.db_path = old_conn, old_cursor, old_db_path
                self._app.fernet, self._app.salt = old_fernet, old_salt
                if had_verification:
                    self._app.settings["verification"] = old_verification
                else:
                    self._app.settings.pop("verification", None)
        return self._call_on_tk(export_foreign_vault)

    def exportVault(self, export_format, password):
        def export_vault():
            if not self._app.authenticated or self._app.fernet is None:
                return {"ok": False, "error": "Unlock the vault first."}
            try:
                candidate = Fernet(derive_key(str(password), self._app.salt))
                if not self._app._fernet_valid_for_vault(candidate):
                    raise ValueError("Verification failed")
            except Exception:
                return {"ok": False, "error": "Incorrect master password."}
            if export_format not in ("csv", "xlsx", "ods", "txt", "docx", "odt", "odp", "pptx", "singularity", "hawking"):
                return {"ok": False, "error": "Unsupported export format."}
            try:
                vault_extension = ".singularity2" if self._app._vault_encryption_version() >= 2 else ".singularity"
                extensions = {"csv": ".csv", "xlsx": ".xlsx", "ods": ".ods", "txt": ".txt", "docx": ".docx",
                              "odt": ".odt", "odp": ".odp", "pptx": ".pptx",
                              "singularity": vault_extension, "hawking": ".hawking"}
                if export_format == "singularity":
                    with tempfile.NamedTemporaryFile(suffix=vault_extension, delete=False) as temporary:
                        temp_path = temporary.name
                    try:
                        destination = sqlite3.connect(temp_path)
                        self._app.conn.backup(destination)
                        destination.close()
                        with open(temp_path, "rb") as exported:
                            payload = exported.read()
                    finally:
                        try:
                            os.remove(temp_path)
                        except OSError:
                            pass
                elif export_format == "hawking":
                    buffer = io.BytesIO()
                    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
                        for filename in os.listdir(stored_icons_path):
                            full_path = os.path.join(stored_icons_path, filename)
                            if os.path.isfile(full_path) and os.path.splitext(filename)[1].lower() in (".png", ".jpg", ".jpeg"):
                                archive.write(full_path, arcname=filename)
                    payload = buffer.getvalue()
                elif export_format in ("ods", "odt", "odp", "pptx"):
                    method_name = {"ods": "export_ods", "odt": "export_odt",
                                   "odp": "export_odp", "pptx": "export_pptx"}[export_format]
                    file_descriptor, temp_path = tempfile.mkstemp(suffix=extensions[export_format])
                    os.close(file_descriptor)
                    os.remove(temp_path)
                    original_save_dialog = filedialog.asksaveasfilename
                    original_showinfo = messagebox.showinfo
                    original_showerror = messagebox.showerror
                    try:
                        filedialog.asksaveasfilename = lambda **kwargs: temp_path
                        messagebox.showinfo = lambda *args, **kwargs: None
                        messagebox.showerror = lambda *args, **kwargs: None
                        getattr(self._app, method_name)()
                        if not os.path.isfile(temp_path):
                            return {"ok": False, "error": "The export file was not created."}
                        with open(temp_path, "rb") as exported:
                            payload = exported.read()
                    finally:
                        filedialog.asksaveasfilename = original_save_dialog
                        messagebox.showinfo = original_showinfo
                        messagebox.showerror = original_showerror
                        try:
                            os.remove(temp_path)
                        except OSError:
                            pass
                else:
                    rows = self._app.c.execute(
                        "SELECT title, username, password, notes FROM passwords ORDER BY id"
                    ).fetchall()
                    values = []
                    version = self._app._vault_encryption_version()
                    for title, username, encrypted, notes in rows:
                        clear_title = "" if title is None else str(title)
                        clear_username = self._app._decrypt_vault_field(username, version=version)
                        clear_password = self._app._decrypt_vault_field(encrypted, always=True, version=version)
                        clear_notes = self._app._decrypt_vault_field(notes, version=version)
                        values.append((clear_title, clear_username, clear_password, clear_notes))
                    if export_format == "csv":
                        text_buffer = io.StringIO(newline="")
                        writer = csv.writer(text_buffer)
                        writer.writerow(("Title", "Username", "Password", "Notes"))
                        writer.writerows(values)
                        payload = text_buffer.getvalue().encode("utf-8-sig")
                    elif export_format == "txt":
                        payload = "\n\n".join(
                            f"Title: {title}\nUsername: {username}\nPassword: {clear}\nNotes: {notes}"
                            for title, username, clear, notes in values
                        ).encode("utf-8")
                    elif export_format == "xlsx":
                        workbook = openpyxl.Workbook()
                        sheet = workbook.active
                        sheet.append(["Title", "Username", "Password", "Notes"])
                        for row in values:
                            sheet.append(row)
                        buffer = io.BytesIO()
                        workbook.save(buffer)
                        payload = buffer.getvalue()
                    else:
                        document = Document()
                        for title, username, clear, notes in values:
                            document.add_paragraph(f"Title: {title}")
                            document.add_paragraph(f"Username: {username}")
                            document.add_paragraph(f"Password: {clear}")
                            document.add_paragraph(f"Notes: {notes}")
                            document.add_paragraph("-" * 30)
                        buffer = io.BytesIO()
                        document.save(buffer)
                        payload = buffer.getvalue()
                if len(payload) > 64 * 1024 * 1024:
                    return {"ok": False, "error": "This export is too large to download from the app (64 MB limit)."}
                filename = "BlackHolePasswords" + extensions[export_format]
                mime = mimetypes.guess_type(filename)[0] or "application/octet-stream"
                return {"ok": True, "filename": filename, "mime": mime,
                        "data": base64.b64encode(payload).decode("ascii")}
            except Exception as error:
                return {"ok": False, "error": f"Could not export the vault: {error}"}
        return self._call_on_tk(export_vault)

    def getAbout(self):
        try:
            with open(LICENSE_TEXT, "r", encoding="utf-8") as license_file:
                license_text = license_file.read()
        except OSError:
            license_text = "License information is unavailable."
        return {"version": VERSION, "license": license_text[:200000]}

    def checkForUpdates(self):
        try:
            request = urllib.request.Request(
                "https://api.github.com/repos/DirectedHunt42/BlackHole/releases/latest",
                headers={"User-Agent": "BlackHole-Password-Manager", "Accept": "application/vnd.github.v3+json"},
            )
            with urllib.request.urlopen(request, timeout=15) as response:
                release = json.loads(response.read().decode("utf-8"))
            title = str(release.get("name", "")).strip()
            if title.lower().startswith("release "):
                latest = title[len("Release "):].strip()
            elif title.lower().startswith("v"):
                latest = title[1:].strip()
            else:
                latest = title
            def version_tuple(value):
                return tuple(int(part) for part in value.strip("v").split("."))
            available = bool(latest) and version_tuple(latest) > version_tuple(VERSION)
            return {"ok": True, "current": VERSION, "latest": latest or VERSION,
                    "available": available, "url": "https://github.com/DirectedHunt42/BlackHole/releases/latest"}
        except Exception as error:
            return {"ok": False, "error": f"Could not check for updates: {error}"}

    def openReleasePage(self):
        webbrowser.open_new("https://github.com/DirectedHunt42/BlackHole/releases/latest")
        return {"ok": True}

    def minimizeWindow(self):
        if self._app.webview_window is not None:
            self._app.webview_window.minimize()
        return True

    def toggleMaximizeWindow(self):
        window = self._app.webview_window
        if window is None:
            return False
        self._is_maximized = _set_webview_window_maximized(
            window,
            not _is_webview_window_maximized(window),
        )
        return self._is_maximized

    def maximizeWindow(self):
        window = self._app.webview_window
        if window is None:
            return False
        self._is_maximized = _set_webview_window_maximized(window, True)
        return self._is_maximized

    def beginWindowResize(self, edge):
        window = self._app.webview_window
        hit_tests = {
            "left": 10,
            "right": 11,
            "top": 12,
            "top-left": 13,
            "top-right": 14,
            "bottom": 15,
            "bottom-left": 16,
            "bottom-right": 17,
        }
        hit_test = hit_tests.get(edge)
        native = getattr(window, "native", None) if window is not None else None
        if native is None or hit_test is None or self._is_maximized:
            return False

        def start_native_resize():
            user32.ReleaseCapture()
            user32.SendMessageW(native.Handle.ToInt32(), 0x00A1, hit_test, 0)

        try:
            if native.InvokeRequired:
                from System import Func, Type

                native.Invoke(Func[Type](start_native_resize))
            else:
                start_native_resize()
            return True
        except Exception as error:
            _bootstrap_log(f"Could not resize the window from {edge}: {error}")
            return False

    def closeWindow(self):
        window = self._app.webview_window
        if window is not None:
            window.destroy()
        return True

    def unlock(self, password):
        def unlock_on_tk():
            if self._app.authenticated:
                return {"ok": True}
            if not isinstance(password, str) or len(password) > 4096 or self._app.salt is None:
                return {"ok": False, "error": "Incorrect master password."}
            try:
                fernet = Fernet(derive_key(password, self._app.salt))
                if not self._app._fernet_valid_for_vault(fernet):
                    raise ValueError("Verification failed")
                self._app.fernet = fernet
                self._app.authenticated = True
                self._app.ui_built = True
                return {"ok": True}
            except Exception:
                return {"ok": False, "error": "Incorrect master password."}
        return self._call_on_tk(unlock_on_tk)

    def copyPinnedPasswordFromTray(self, entry_id, master_password):
        """Verify, copy one pinned password, and hide the locked tray window."""
        try:
            entry_id = int(entry_id)
        except (TypeError, ValueError):
            return {"ok": False, "error": "That pinned entry is not available."}
        if entry_id <= 0 or not isinstance(master_password, str) or len(master_password) > 4096:
            return {"ok": False, "error": "Incorrect master password."}

        def copy_from_tray():
            if self._app.salt is None or self._app.c is None:
                return {"ok": False, "error": "The vault is not available."}
            try:
                fernet = Fernet(derive_key(master_password, self._app.salt))
                if not self._app._fernet_valid_for_vault(fernet):
                    raise ValueError("Verification failed")
                row = self._app.c.execute(
                    "SELECT password FROM passwords WHERE id=?", (entry_id,)
                ).fetchone()
                if not row:
                    return {"ok": False, "error": "That pinned entry is not available."}
                encrypted_password = row[0]
                password = fernet.decrypt(encrypted_password.encode()).decode() if encrypted_password else ""
            except Exception:
                return {"ok": False, "error": "Incorrect master password."}

            if not self._app._copy_to_clipboard(password):
                return {"ok": False, "error": "Could not copy the password to the clipboard."}

            self._app.authenticated = False
            self._app.fernet = None
            self._pending_spreadsheet = None
            if self._app.webview_window is not None:
                self._app.webview_window.hide()
            return {"ok": True}

        return self._call_on_tk(copy_from_tray)

    def getSections(self):
        def get_sections():
            if not self._app.authenticated or self._app.c is None:
                return {"ok": False, "error": "Unlock the vault first."}
            rows = self._app.c.execute(
                "SELECT s.id, s.name, s.icon, COUNT(se.entry_id) "
                "FROM vault_sections s LEFT JOIN section_entries se ON se.section_id=s.id "
                "GROUP BY s.id ORDER BY s.position, s.id"
            ).fetchall()
            all_count = self._app.c.execute("SELECT COUNT(*) FROM passwords").fetchone()[0]
            return {"ok": True, "count": all_count, "sections": [
                {"id": row[0], "name": row[1], "icon": row[2], "count": row[3]}
                for row in rows
            ]}
        return self._call_on_tk(get_sections)

    def saveSection(self, section):
        allowed_icons = {
            "folder", "briefcase", "heart", "globe", "code", "gamepad",
            "home", "star", "mail", "shopping", "bank", "grid",
        }
        if not isinstance(section, dict):
            return {"ok": False, "error": "Invalid section."}
        name = str(section.get("name", "")).strip()
        icon = str(section.get("icon", "folder"))
        try:
            section_id = int(section["id"]) if section.get("id") is not None else None
        except (TypeError, ValueError):
            return {"ok": False, "error": "Invalid section."}
        if not name or len(name) > 40 or icon not in allowed_icons:
            return {"ok": False, "error": "Choose a name up to 40 characters and a supported icon."}

        def save_section():
            app = self._app
            if not app.authenticated or app.conn is None:
                return {"ok": False, "error": "Unlock the vault first."}
            try:
                if section_id is None:
                    position = app.c.execute(
                        "SELECT COALESCE(MAX(position), -1) + 1 FROM vault_sections"
                    ).fetchone()[0]
                    app.c.execute(
                        "INSERT INTO vault_sections (name, icon, position) VALUES (?, ?, ?)",
                        (name, icon, position),
                    )
                    saved_id = app.c.lastrowid
                else:
                    updated = app.c.execute(
                        "UPDATE vault_sections SET name=?, icon=? WHERE id=?",
                        (name, icon, section_id),
                    )
                    if updated.rowcount == 0:
                        return {"ok": False, "error": "Section not found."}
                    saved_id = section_id
                app.conn.commit()
                return {"ok": True, "section": {"id": saved_id, "name": name, "icon": icon}}
            except sqlite3.IntegrityError:
                app.conn.rollback()
                return {"ok": False, "error": "A section with that name already exists."}
            except sqlite3.Error:
                app.conn.rollback()
                _bootstrap_log("Could not save vault section.")
                return {"ok": False, "error": "Could not save this section."}
        return self._call_on_tk(save_section)

    def deleteSection(self, section_id):
        try:
            section_id = int(section_id)
        except (TypeError, ValueError):
            return {"ok": False, "error": "Invalid section."}

        def delete_section():
            app = self._app
            if not app.authenticated or app.conn is None:
                return {"ok": False, "error": "Unlock the vault first."}
            try:
                if not app.c.execute(
                    "SELECT 1 FROM vault_sections WHERE id=?", (section_id,)
                ).fetchone():
                    return {"ok": False, "error": "Section not found."}
                app.c.execute("DELETE FROM section_entries WHERE section_id=?", (section_id,))
                app.c.execute("DELETE FROM vault_sections WHERE id=?", (section_id,))
                app.conn.commit()
                return {"ok": True}
            except sqlite3.Error:
                app.conn.rollback()
                _bootstrap_log("Could not delete vault section.")
                return {"ok": False, "error": "Could not delete this section."}
        return self._call_on_tk(delete_section)

    def getPinnedOrder(self):
        def get_pinned_order():
            app = self._app
            if not app.authenticated or app.c is None:
                return {"ok": False, "error": "Unlock the vault first."}
            titles = {
                row[0]: row[1] or "(No title)"
                for row in app.c.execute("SELECT id, title FROM passwords").fetchall()
            }
            ordered_ids = list(dict.fromkeys(entry_id for entry_id in app.pinned if entry_id in titles))
            return {"ok": True, "entries": [
                {"id": entry_id, "title": titles[entry_id]} for entry_id in ordered_ids
            ]}
        return self._call_on_tk(get_pinned_order)

    def savePinnedOrder(self, entry_ids):
        if not isinstance(entry_ids, list) or len(entry_ids) > 100000:
            return {"ok": False, "error": "Invalid tray order."}
        try:
            requested_ids = [int(entry_id) for entry_id in entry_ids]
        except (TypeError, ValueError):
            return {"ok": False, "error": "Invalid tray order."}
        if len(set(requested_ids)) != len(requested_ids):
            return {"ok": False, "error": "Invalid tray order."}

        def save_pinned_order():
            app = self._app
            if not app.authenticated or app.c is None:
                return {"ok": False, "error": "Unlock the vault first."}
            valid_ids = {
                row[0] for row in app.c.execute("SELECT id FROM passwords").fetchall()
                if row[0] in app.pinned
            }
            if set(requested_ids) != valid_ids:
                return {"ok": False, "error": "The pinned entries changed. Reopen tray order and try again."}
            app.pinned = requested_ids
            app._save_pinned()
            return {"ok": True}
        return self._call_on_tk(save_pinned_order)

    def setEntryPinned(self, entry_id, pinned):
        try:
            entry_id = int(entry_id)
        except (TypeError, ValueError):
            return {"ok": False, "error": "Invalid entry."}
        if not isinstance(pinned, bool):
            return {"ok": False, "error": "Invalid pin state."}

        def set_entry_pinned():
            app = self._app
            if not app.authenticated or app.c is None:
                return {"ok": False, "error": "Unlock the vault first."}
            if not app.c.execute("SELECT 1 FROM passwords WHERE id=?", (entry_id,)).fetchone():
                return {"ok": False, "error": "Entry not found."}
            if bool(pinned):
                if entry_id not in app.pinned:
                    app.pinned.append(entry_id)
            else:
                app.pinned = [item for item in app.pinned if item != entry_id]
            app._save_pinned()
            return {"ok": True, "pinned": bool(pinned)}
        return self._call_on_tk(set_entry_pinned)

    def getEntries(self, search="", sort="default", offset=0, section_id=None):
        search = str(search or "")[:200].strip().lower()
        sort = sort if sort in ("default", "a-z", "z-a", "custom") else "default"
        try:
            offset = max(0, int(offset))
        except (TypeError, ValueError):
            offset = 0
        try:
            section_id = int(section_id) if section_id is not None else None
        except (TypeError, ValueError):
            return {"locked": False, "entries": [], "total": 0, "nextOffset": 0, "hasMore": False,
                    "error": "Invalid section."}

        def get_entries():
            app = self._app
            if not app.authenticated or app.c is None or app.fernet is None:
                return {"locked": True, "entries": [], "total": 0, "nextOffset": 0, "hasMore": False}
            version = app._vault_encryption_version()
            if section_id is not None and not app.c.execute(
                "SELECT 1 FROM vault_sections WHERE id=?", (section_id,)
            ).fetchone():
                return {"locked": False, "entries": [], "total": 0, "nextOffset": 0,
                        "hasMore": False, "error": "Section not found."}
            if section_id is None:
                raw_rows = app.c.execute(
                    "SELECT id, title, username, notes FROM passwords"
                ).fetchall()
            else:
                raw_rows = app.c.execute(
                    "SELECT p.id, p.title, p.username, p.notes FROM passwords p "
                    "JOIN section_entries se ON se.entry_id=p.id WHERE se.section_id=?",
                    (section_id,),
                ).fetchall()
            decoded_rows = []
            for entry_id, stored_title, stored_username, stored_notes in raw_rows:
                title = "" if stored_title is None else str(stored_title)
                username = (
                    (app._decrypt_vault_field(stored_username, version=version) or "")
                    if search else stored_username or ""
                )
                if search and search not in title.lower() and search not in username.lower():
                    continue
                decoded_rows.append((entry_id, title, username, stored_notes))
            if sort == "a-z":
                decoded_rows.sort(key=lambda row: (row[1].lower(), row[0]))
            elif sort == "z-a":
                decoded_rows.sort(key=lambda row: (row[1].lower(), row[0]), reverse=True)
            elif sort == "custom":
                if section_id is None:
                    order = [entry_id for entry_id in app.custom_order]
                else:
                    order = [row[0] for row in app.c.execute(
                        "SELECT entry_id FROM section_entries WHERE section_id=? "
                        "ORDER BY position, entry_id", (section_id,)
                    ).fetchall()]
                rank = {entry_id: index for index, entry_id in enumerate(order)}
                decoded_rows.sort(key=lambda row: (rank.get(row[0], len(rank)), -row[0]))
            else:
                decoded_rows.sort(key=lambda row: row[0], reverse=True)
            total = len(decoded_rows)
            rows = decoded_rows[offset:offset + 100]
            try:
                icon_names = set(os.listdir(stored_icons_path))
            except OSError:
                icon_names = set()
            entries = []
            for row in rows:
                entry_id, title, stored_username, stored_notes = row
                username = app._decrypt_vault_field(stored_username, version=version) if not search else stored_username
                entries.append({
                    "id": entry_id,
                    "title": title or "(No title)",
                    "username": username,
                    "hasNotes": bool(stored_notes),
                    "hasIcon": any(f"{entry_id}{ext}" in icon_names for ext in (".png", ".jpg", ".jpeg")),
                    "pinned": entry_id in app.pinned,
                })
            next_offset = offset + len(entries)
            return {"locked": False, "entries": entries, "total": total,
                    "nextOffset": next_offset, "hasMore": next_offset < total,
                    "encryptionVersion": version,
                    "encryptionCleanupPending": app._vault_encryption_cleanup_pending()}
        return self._call_on_tk(get_entries)

    def getEntry(self, entry_id):
        def get_entry():
            if not self._app.authenticated:
                raise RuntimeError("Unlock the vault first.")
            try:
                entry_id_int = int(entry_id)
            except (TypeError, ValueError):
                raise ValueError("Invalid entry.")
            row = self._app.c.execute(
                "SELECT title, username, password, notes FROM passwords WHERE id=?", (entry_id_int,)
            ).fetchone()
            if not row:
                raise ValueError("Entry not found.")
            sections = self._app.c.execute(
                "SELECT section_id FROM section_entries WHERE entry_id=? ORDER BY section_id",
                (entry_id_int,),
            ).fetchall()
            version = self._app._vault_encryption_version()
            title, username, password, notes = self._app._decode_vault_entry_fields(*row, version=version)
            return {"id": entry_id_int, "title": title or "", "username": username or "",
                    "password": password, "notes": notes or "", "pinned": entry_id_int in self._app.pinned,
                    "sectionIds": [item[0] for item in sections]}
        return self._call_on_tk(get_entry)

    def getCustomOrder(self, section_id=None):
        try:
            section_id = int(section_id) if section_id is not None else None
        except (TypeError, ValueError):
            return {"ok": False, "error": "Invalid section."}

        def get_custom_order():
            app = self._app
            if not app.authenticated or app.c is None:
                raise RuntimeError("Unlock the vault first.")
            if section_id is None:
                rows = app.c.execute("SELECT id, title FROM passwords").fetchall()
                existing_ids = {row[0] for row in rows}
                order = [entry_id for entry_id in app.custom_order if entry_id in existing_ids]
                seen = set(order)
                order.extend(sorted(existing_ids - seen, reverse=True))
            else:
                if not app.c.execute("SELECT 1 FROM vault_sections WHERE id=?", (section_id,)).fetchone():
                    return {"ok": False, "error": "Section not found."}
                rows = app.c.execute(
                    "SELECT p.id, p.title FROM passwords p "
                    "JOIN section_entries se ON se.entry_id=p.id "
                    "WHERE se.section_id=? ORDER BY se.position, p.id",
                    (section_id,),
                ).fetchall()
                order = [row[0] for row in rows]
            title_by_id = {row[0]: row[1] or "(No title)" for row in rows}
            return {"ok": True, "entries": [
                {"id": entry_id, "title": title_by_id[entry_id]} for entry_id in order
            ]}
        return self._call_on_tk(get_custom_order)

    def saveCustomOrder(self, entry_ids, section_id=None):
        if not isinstance(entry_ids, list) or len(entry_ids) > 100000:
            return {"ok": False, "error": "Invalid entry order."}
        try:
            requested_ids = [int(entry_id) for entry_id in entry_ids]
        except (TypeError, ValueError):
            return {"ok": False, "error": "Invalid entry order."}
        try:
            section_id = int(section_id) if section_id is not None else None
        except (TypeError, ValueError):
            return {"ok": False, "error": "Invalid section."}
        if len(set(requested_ids)) != len(requested_ids):
            return {"ok": False, "error": "Invalid entry order."}

        def save_custom_order():
            app = self._app
            if not app.authenticated or app.c is None:
                return {"ok": False, "error": "Unlock the vault first."}
            if section_id is None:
                app.c.execute("SELECT id FROM passwords")
                existing_ids = {row[0] for row in app.c.fetchall()}
            else:
                if not app.c.execute("SELECT 1 FROM vault_sections WHERE id=?", (section_id,)).fetchone():
                    return {"ok": False, "error": "Section not found."}
                app.c.execute("SELECT entry_id FROM section_entries WHERE section_id=?", (section_id,))
                existing_ids = {row[0] for row in app.c.fetchall()}
            if len(requested_ids) != len(existing_ids) or set(requested_ids) != existing_ids:
                return {"ok": False, "error": "The entry list changed. Reopen the order editor and try again."}
            if section_id is None:
                app.custom_order = requested_ids
                app.order_mode = "custom"
                app._save_order()
            else:
                try:
                    app.conn.execute("BEGIN IMMEDIATE")
                    app.conn.executemany(
                        "UPDATE section_entries SET position=? WHERE section_id=? AND entry_id=?",
                        [(position, section_id, entry_id)
                         for position, entry_id in enumerate(requested_ids)],
                    )
                    app.conn.commit()
                except sqlite3.Error:
                    app.conn.rollback()
                    _bootstrap_log("Could not save section entry order.")
                    return {"ok": False, "error": "Could not save this section order."}
                app.order_mode = "custom"
                app._save_order()
            return {"ok": True}
        return self._call_on_tk(save_custom_order)

    def getPassword(self, entry_id):
        def get_password():
            if not self._app.authenticated:
                raise RuntimeError("Unlock the vault first.")
            try:
                entry_id_int = int(entry_id)
            except (TypeError, ValueError):
                raise ValueError("Invalid entry.")
            row = self._app.c.execute("SELECT password FROM passwords WHERE id=?", (entry_id_int,)).fetchone()
            if not row:
                raise ValueError("Entry not found.")
            password = self._app._decrypt_vault_field(
                row[0], always=True, version=self._app._vault_encryption_version()
            )
            return {"password": password}
        return self._call_on_tk(get_password)

    def getNotes(self, entry_id):
        def get_notes():
            if not self._app.authenticated:
                raise RuntimeError("Unlock the vault first.")
            row = self._app.c.execute("SELECT notes FROM passwords WHERE id=?", (int(entry_id),)).fetchone()
            if not row:
                raise ValueError("Entry not found.")
            return {"notes": self._app._decrypt_vault_field(
                row[0], version=self._app._vault_encryption_version()
            )}
        return self._call_on_tk(get_notes)

    def getIcon(self, entry_id):
        try:
            entry_id_int = int(entry_id)
        except (TypeError, ValueError):
            return ""
        return self._call_on_tk(lambda: self._icon_data(entry_id_int) if self._app.authenticated else "")

    def getPinnedIcon(self, entry_id):
        try:
            entry_id_int = int(entry_id)
        except (TypeError, ValueError):
            return ""
        return self._call_on_tk(
            lambda: self._icon_data(entry_id_int) if entry_id_int in self._app.pinned else ""
        )

    def saveEntry(self, entry):
        if not isinstance(entry, dict):
            return {"ok": False, "error": "Invalid entry data."}
        title = str(entry.get("title", "")).strip()
        username = str(entry.get("username", ""))
        password = str(entry.get("password", ""))
        notes = str(entry.get("notes", ""))
        if not title:
            return {"ok": False, "error": "An entry name is required."}
        if len(title) > 500 or len(username) > 4096 or len(password) > 16384 or len(notes) > 64000:
            return {"ok": False, "error": "One of the fields is too long."}
        try:
            entry_id = int(entry["id"]) if entry.get("id") is not None else None
        except (TypeError, ValueError):
            return {"ok": False, "error": "Invalid entry id."}
        section_ids = entry.get("sectionIds", [])
        if not isinstance(section_ids, list) or len(section_ids) > 50:
            return {"ok": False, "error": "Choose no more than 50 sections."}
        try:
            section_ids = list(dict.fromkeys(int(section_id) for section_id in section_ids))
        except (TypeError, ValueError):
            return {"ok": False, "error": "Invalid section selection."}

        def save_entry():
            app = self._app
            if not app.authenticated or app.fernet is None:
                return {"ok": False, "error": "Unlock the vault first."}
            version = app._vault_encryption_version()
            encrypted_username = app._encrypt_vault_field(username, version=version)
            encrypted_password = app._encrypt_vault_field(password, always=True, version=version)
            encrypted_notes = app._encrypt_vault_field(notes, version=version)
            existing_sections = {
                row[0] for row in app.c.execute(
                    "SELECT id FROM vault_sections"
                ).fetchall()
            }
            if not set(section_ids).issubset(existing_sections):
                return {"ok": False, "error": "A selected section no longer exists."}
            try:
                app.conn.execute("BEGIN IMMEDIATE")
                if entry_id is None:
                    app.c.execute(
                        "INSERT INTO passwords (title, username, password, notes) VALUES (?, ?, ?, ?)",
                        (title, encrypted_username, encrypted_password, encrypted_notes),
                    )
                    saved_id = app.c.lastrowid
                else:
                    exists = app.c.execute("SELECT 1 FROM passwords WHERE id=?", (entry_id,)).fetchone()
                    if not exists:
                        app.conn.rollback()
                        return {"ok": False, "error": "Entry not found."}
                    app.c.execute(
                        "UPDATE passwords SET title=?, username=?, password=?, notes=? WHERE id=?",
                        (title, encrypted_username, encrypted_password, encrypted_notes, entry_id),
                    )
                    saved_id = entry_id
                previous_sections = {
                    row[0] for row in app.c.execute(
                        "SELECT section_id FROM section_entries WHERE entry_id=?", (saved_id,)
                    ).fetchall()
                }
                removed_sections = previous_sections - set(section_ids)
                if removed_sections:
                    app.c.executemany(
                        "DELETE FROM section_entries WHERE section_id=? AND entry_id=?",
                        [(section, saved_id) for section in removed_sections],
                    )
                for section in set(section_ids) - previous_sections:
                    position = app.c.execute(
                        "SELECT COALESCE(MAX(position), -1) + 1 FROM section_entries WHERE section_id=?",
                        (section,),
                    ).fetchone()[0]
                    app.c.execute(
                        "INSERT INTO section_entries (section_id, entry_id, position) VALUES (?, ?, ?)",
                        (section, saved_id, position),
                    )
                app.conn.commit()
            except sqlite3.Error:
                app.conn.rollback()
                _bootstrap_log("Could not save vault entry or its section assignments.")
                return {"ok": False, "error": "Could not save this entry."}
            if entry_id is None and app.order_mode == "custom":
                app.custom_order.append(saved_id)
            app._save_order()
            return {"ok": True, "id": saved_id}
        return self._call_on_tk(save_entry)

    def deleteEntry(self, entry_id):
        def delete_entry():
            if not self._app.authenticated:
                raise RuntimeError("Unlock the vault first.")
            entry_id_int = int(entry_id)
            self._app.c.execute("DELETE FROM passwords WHERE id=?", (entry_id_int,))
            self._app.conn.commit()
            self._app.pinned = [item for item in self._app.pinned if item != entry_id_int]
            self._app.custom_order = [item for item in self._app.custom_order if item != entry_id_int]
            self._app._save_pinned()
            self._app._save_order()
            for extension in (".png", ".jpg", ".jpeg"):
                path = os.path.join(stored_icons_path, f"{entry_id_int}{extension}")
                if os.path.exists(path):
                    try:
                        os.remove(path)
                    except OSError:
                        pass
            return {"ok": True}
        return self._call_on_tk(delete_entry)

    def copyUsername(self, entry_id):
        def copy_username():
            if not self._app.authenticated:
                raise RuntimeError("Unlock the vault first.")
            row = self._app.c.execute("SELECT username FROM passwords WHERE id=?", (int(entry_id),)).fetchone()
            if not row or not row[0]:
                return {"ok": False}
            username = self._app._decrypt_vault_field(
                row[0], version=self._app._vault_encryption_version()
            )
            return {"ok": self._app._copy_to_clipboard(username)}
        return self._call_on_tk(copy_username)

    def copyPassword(self, entry_id):
        def copy_password():
            if not self._app.authenticated or self._app.fernet is None:
                raise RuntimeError("Unlock the vault first.")
            row = self._app.c.execute("SELECT password FROM passwords WHERE id=?", (int(entry_id),)).fetchone()
            if not row:
                raise ValueError("Entry not found.")
            encrypted_password = row[0]
            password = self._app.fernet.decrypt(encrypted_password.encode()).decode() if encrypted_password else ""
            return {"ok": self._app._copy_to_clipboard(password)}
        return self._call_on_tk(copy_password)

    def saveIcon(self, entry_id, filename, image_data):
        if not isinstance(image_data, str) or len(image_data) > 70 * 1024 * 1024:
            return {"ok": False, "error": "Choose an image smaller than 50 MB."}
        try:
            entry_id_int = int(entry_id)
        except (TypeError, ValueError):
            return {"ok": False, "error": "Invalid entry."}
        def save_icon():
            if not self._app.authenticated:
                return {"ok": False, "error": "Unlock the vault first."}
            exists = self._app.c.execute("SELECT 1 FROM passwords WHERE id=?", (entry_id_int,)).fetchone()
            if not exists:
                return {"ok": False, "error": "Save the entry before adding an icon."}
            try:
                raw_image = base64.b64decode(image_data, validate=True)
                if len(raw_image) > 50 * 1024 * 1024:
                    raise ValueError("Choose an image smaller than 50 MB.")
                with Image.open(io.BytesIO(raw_image)) as source_image:
                    source_image.seek(0)
                    if source_image.width * source_image.height > 40_000_000:
                        raise ValueError("Choose an image with 40 megapixels or fewer.")
                    image = ImageOps.exif_transpose(source_image)
                    image.thumbnail((350, 350), getattr(Image, "Resampling", Image).LANCZOS)
                    image = image.convert("RGBA")
                os.makedirs(stored_icons_path, exist_ok=True)
                target = os.path.join(stored_icons_path, f"{entry_id_int}.png")
                image.save(target, format="PNG", optimize=True)
                for extension in (".jpg", ".jpeg"):
                    old_path = os.path.join(stored_icons_path, f"{entry_id_int}{extension}")
                    if os.path.exists(old_path):
                        os.remove(old_path)
                return {"ok": True, "filename": str(filename or "")[:255]}
            except Exception as error:
                return {"ok": False, "error": str(error) or "Could not open this image."}
        return self._call_on_tk(save_icon)

    def generatePassword(self):
        alphabet = string.ascii_letters + string.digits + string.punctuation
        return "".join(secrets.choice(alphabet) for _ in range(20))

    def setTheme(self, theme):
        theme = "light" if theme == "light" else "dark"
        def set_theme():
            self._app.settings["theme"] = theme
            self._app._save_settings()
            self._app._apply_theme(theme)
            return {"ok": True}
        return self._call_on_tk(set_theme)

    def openAction(self, action):
        action_name = str(action)
        if action_name not in ("Import", "Export", "About", "Settings", "Show Sync Key"):
            return {"ok": False, "error": "Unknown action."}

        def open_action():
            if not self._app.authenticated:
                return {"ok": False, "error": "Unlock the vault first."}
            return {"ok": True, "action": action_name}
        return self._call_on_tk(open_action)


def _run_tk_backend(ready, state):
    try:
        app = PasswordManager()
        state["app"] = app
        ready.set()
        app.mainloop()
    except BaseException as error:
        state["error"] = error
        ready.set()


def _load_webview_html():
    with open(os.path.join(WEB_UI_DIR, "index.html"), "r", encoding="utf-8") as html_file:
        html = html_file.read()
    with open(os.path.join(WEB_UI_DIR, "styles.css"), "r", encoding="utf-8") as css_file:
        css = css_file.read()
    with open(os.path.join(WEB_UI_DIR, "app.js"), "r", encoding="utf-8") as js_file:
        javascript = js_file.read()
    html = html.replace('<link rel="stylesheet" href="styles.css">', f"<style>{css}</style>")
    html = html.replace('<script defer src="app.js"></script>', "")
    html = html.replace("</body>", f"<script>{javascript}</script></body>")
    brand_images = {
        "data-dark=\"brand-dark\"": os.path.join(RESOURCE_DIR, "Icons", "BlackHole_Transparent_Wide.png"),
        "data-light=\"brand-light\"": os.path.join(RESOURCE_DIR, "Icons", "BlackHole_Transparent_Wide_Dark.png"),
    }
    for marker, image_path in brand_images.items():
        with open(image_path, "rb") as image_file:
            encoded = base64.b64encode(image_file.read()).decode("ascii")
        html = html.replace(marker, f'{marker.split("=")[0]}="data:image/png;base64,{encoded}"')
    compact_icon_path = os.path.join(RESOURCE_DIR, "Icons", "BlackHole_Icon.ico")
    with open(compact_icon_path, "rb") as icon_file:
        compact_icon = base64.b64encode(icon_file.read()).decode("ascii")
    html = html.replace('data-mark="compact-mark"', f'data-mark="data:image/x-icon;base64,{compact_icon}"')
    if 'href="styles.css"' in html or 'src="app.js"' in html:
        raise RuntimeError("The local WebView UI assets could not be embedded.")
    return html


def _is_webview_window_maximized(window):
    native = getattr(window, "native", None)
    if native is None:
        return False

    def read_state():
        from System.Windows.Forms import FormWindowState

        return native.WindowState == FormWindowState.Maximized

    try:
        if native.InvokeRequired:
            from System import Boolean, Func, Type

            return bool(native.Invoke(Func[Boolean](read_state)))
        return bool(read_state())
    except Exception:
        return bool(getattr(window, "maximized", False))


def _set_webview_window_maximized(window, maximized):
    """Synchronously set the native WebView form state and report its actual state."""
    native = getattr(window, "native", None)
    if native is None:
        try:
            (window.maximize if maximized else window.restore)()
        except Exception:
            pass
        return _is_webview_window_maximized(window)

    def apply_state():
        from System.Windows.Forms import FormWindowState, Screen

        if maximized:
            native.MaximizedBounds = Screen.FromHandle(native.Handle).WorkingArea
            native.WindowState = FormWindowState.Maximized
        else:
            native.WindowState = FormWindowState.Normal
        return native.WindowState == FormWindowState.Maximized

    try:
        from System import Boolean, Func

        if native.InvokeRequired:
            actual_state = bool(native.Invoke(Func[Boolean](apply_state)))
        else:
            actual_state = bool(apply_state())
        try:
            window.maximized = actual_state
        except Exception:
            pass
        return actual_state
    except Exception as error:
        _bootstrap_log(f"Could not set WebView window maximize state: {error}")
        try:
            (window.maximize if maximized else window.restore)()
        except Exception:
            pass
        return _is_webview_window_maximized(window)


def _set_webview_maximized_bounds(window):
    """Keep the frameless WebView inside the active monitor's work area."""
    native = getattr(window, "native", None)
    if native is None:
        return

    def apply_work_area():
        from System.Windows.Forms import Screen

        native.MaximizedBounds = Screen.FromHandle(native.Handle).WorkingArea

    try:
        if native.InvokeRequired:
            from System import Func, Type

            native.Invoke(Func[Type](apply_work_area))
        else:
            apply_work_area()
    except Exception as error:
        _bootstrap_log(f"Could not set maximized window work area: {error}")


def _center_webview_lock_window(window):
    """Place the compact locked window in the center of its current monitor."""
    native = getattr(window, "native", None)
    if native is None:
        return

    def apply_lock_bounds():
        from System.Drawing import Point, Size
        from System.Windows.Forms import FormWindowState, Screen

        native.WindowState = FormWindowState.Normal
        area = Screen.FromHandle(native.Handle).WorkingArea
        try:
            scale = ctypes.windll.user32.GetDpiForWindow(native.Handle.ToInt32()) / 96.0
        except Exception:
            scale = 1.0
        width = round(500 * scale)
        height = round(560 * scale)
        native.Size = Size(width, height)
        native.Location = Point(
            area.Left + max(0, (area.Width - width) // 2),
            area.Top + max(0, (area.Height - height) // 2),
        )
        try:
            window.maximized = False
        except Exception:
            pass

        _install_webview_window_rounding(native)
        try:
            set_corner = ctypes.windll.dwmapi.DwmSetWindowAttribute
            set_corner.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_void_p, ctypes.c_uint]
            set_corner.restype = ctypes.c_long
            preference = ctypes.c_int(2)  # DWMWCP_ROUND on Windows 11
            set_corner(
                ctypes.c_void_p(native.Handle.ToInt64()),
                33,  # DWMWA_WINDOW_CORNER_PREFERENCE
                ctypes.byref(preference),
                ctypes.sizeof(preference),
            )
        except Exception:
            pass

    try:
        if native.InvokeRequired:
            from System import Func, Type

            native.Invoke(Func[Type](apply_lock_bounds))
        else:
            apply_lock_bounds()
    except Exception as error:
        _bootstrap_log(f"Could not center the locked window: {error}")


_rounded_webview_handles = set()


def _install_webview_window_rounding(native):
    """Clip normal frameless windows to rounded corners and refresh on resize."""
    from System.Windows.Forms import FormWindowState

    hwnd = ctypes.c_void_p(native.Handle.ToInt64())
    create_region = ctypes.windll.gdi32.CreateRoundRectRgn
    create_region.argtypes = [ctypes.c_int] * 6
    create_region.restype = ctypes.c_void_p
    set_region = ctypes.windll.user32.SetWindowRgn
    set_region.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int]
    set_region.restype = ctypes.c_int
    delete_object = ctypes.windll.gdi32.DeleteObject
    delete_object.argtypes = [ctypes.c_void_p]
    delete_object.restype = ctypes.c_int

    def update_region(*_):
        if native.WindowState == FormWindowState.Maximized:
            set_region(hwnd, None, True)
            return
        try:
            scale = max(1.0, ctypes.windll.user32.GetDpiForWindow(native.Handle.ToInt32()) / 96.0)
        except Exception:
            scale = 1.0
        radius = round(14 * scale)
        region = create_region(0, 0, native.Width + 1, native.Height + 1, radius * 2, radius * 2)
        if region and not set_region(hwnd, region, True):
            delete_object(region)

    handle_value = native.Handle.ToInt64()
    if handle_value not in _rounded_webview_handles:
        native.Resize += update_region
        _rounded_webview_handles.add(handle_value)
    update_region()


if __name__ == "__main__":
    backend_ready = threading.Event()
    backend_state = {}
    backend_thread = threading.Thread(
        target=_run_tk_backend,
        args=(backend_ready, backend_state),
        name="BlackHole-Tk-Backend",
        daemon=True,
    )
    backend_thread.start()
    backend_ready.wait()
    app = backend_state.get("app")
    if app is None:
        error = backend_state.get("error")
        if not isinstance(error, SystemExit):
            _bootstrap_log(f"Application startup failed: {error}")
        sys.exit(1)

    try:
        use_legacy_fallback = False
        start_hidden = "--minimize" in sys.argv and app.settings.get("minimize_to_tray", False)
        webview.settings["ALLOW_DOWNLOADS"] = True
        webview_api = WebViewApi(app)
        app._webview_api = webview_api
        app.webview_window = webview.create_window(
            "Black Hole Password Manager",
            html=_load_webview_html(),
            js_api=webview_api,
            width=500,
            height=560,
            min_size=(420, 440),
            resizable=True,
            frameless=True,
            easy_drag=False,
            maximized=False,
            hidden=start_hidden,
            background_color="#0b1020",
        )
        def prepare_initial_window():
            _set_webview_maximized_bounds(app.webview_window)
            _center_webview_lock_window(app.webview_window)

        app.webview_window.events.before_show += prepare_initial_window
        app.webview_window.events.closing += app._handle_webview_closing
        app.webview_window.events.loaded += lambda: app.after(0, app._mark_webview_loaded)
        def sync_maximized_state(_event_value):
            value = _is_webview_window_maximized(app.webview_window)
            webview_api._is_maximized = value
            if app.webview_loaded:
                try:
                    app.webview_window.run_js(f"window.setWindowMaximized && window.setWindowMaximized({str(value).lower()})")
                except Exception:
                    pass
        app.webview_window.events.maximized += lambda: sync_maximized_state(True)
        app.webview_window.events.restored += lambda: sync_maximized_state(False)
        app.ui_built = True
        print("Black Hole Password Manager started.")
        webview.start(gui="edgechromium")
    except Exception as error:
        use_legacy_fallback = True
        _bootstrap_log(f"WebView2 startup failed; opening the native fallback UI: {error}")
        if app.webview_window is not None:
            try:
                app.webview_window.destroy()
            except Exception:
                pass
        try:
            app.after(0, app._activate_legacy_ui)
        except Exception:
            pass
    finally:
        if not use_legacy_fallback and backend_thread.is_alive():
            try:
                app.after(0, app.exit_app)
            except Exception:
                pass
        backend_thread.join()
