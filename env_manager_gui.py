import tkinter as tk
from tkinter import messagebox, simpledialog
import customtkinter as ctk
import winreg
import ctypes
import sys
import os
import subprocess

# ── appearance ──────────────────────────────────────────────────────────────
ctk.set_appearance_mode("light")
ctk.set_default_color_theme("blue")

SYSTEM_ENV_SUBKEY = r"System\CurrentControlSet\Control\Session Manager\Environment"
PROFILE_LIST_KEY  = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"

# ── helpers ─────────────────────────────────────────────────────────────────
def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        return False

def elevate_and_restart():
    ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, " ".join(sys.argv), None, 1)
    sys.exit()

def notify_env_change():
    HWND_BROADCAST = 0xFFFF
    WM_SETTINGCHANGE = 0x001A
    SMTO_ABORTIFHUNG = 0x0002
    result = ctypes.c_long()
    ctypes.windll.user32.SendMessageTimeoutW(
        HWND_BROADCAST, WM_SETTINGCHANGE, 0, "Environment",
        SMTO_ABORTIFHUNG, 5000, ctypes.byref(result)
    )

def get_sid_for_name(name):
    import win32security
    try:
        sid, _, _ = win32security.LookupAccountName(None, name)
        return win32security.ConvertSidToStringSid(sid)
    except Exception:
        return None

def _get_friendly_name(sam_name: str, domain: str) -> str:
    """Try to get the user's full/display name (lock screen name)."""
    try:
        import win32net
        # For local accounts domain equals the machine name; pass None to mean local
        server = None if domain.upper() == os.environ.get("COMPUTERNAME", "").upper() else f"\\\\{domain}"
        info = win32net.NetUserGetInfo(server, sam_name, 10)
        full = info.get("full_name", "").strip()
        if full:
            return full
    except Exception:
        pass
    return sam_name  # fallback to SAM name


def list_profile_users():
    """
    Returns list of (friendly_display, sid, sam_name, domain) tuples.
    friendly_display = full/display name as shown on Windows lock screen.
    """
    users = []
    try:
        hkey = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, PROFILE_LIST_KEY)
        i = 0
        while True:
            try:
                sid_str = winreg.EnumKey(hkey, i)
                i += 1
                if len(sid_str) <= 15:  # skip system SIDs
                    continue
                try:
                    import win32security
                    sid_obj = win32security.ConvertStringSidToSid(sid_str)
                    sam_name, domain, acct_type = win32security.LookupAccountSid(None, sid_obj)
                    friendly = _get_friendly_name(sam_name, domain)
                    users.append((friendly, sid_str, sam_name, domain))
                except Exception:
                    users.append((sid_str, sid_str, sid_str, ""))
            except OSError:
                break
        winreg.CloseKey(hkey)
    except Exception as e:
        messagebox.showerror("Error", f"Could not read ProfileList:\n{e}")
    return users

def get_env_vars(hive, subkey):
    """Read all environment variables from a given registry hive + subkey."""
    variables = {}
    try:
        key = winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ)
        i = 0
        while True:
            try:
                name, value, _ = winreg.EnumValue(key, i)
                variables[name] = value
                i += 1
            except OSError:
                break
        winreg.CloseKey(key)
    except Exception as e:
        raise RuntimeError(f"Could not open registry key:\n{e}")
    return variables

def set_env_var(hive, subkey, name, value):
    try:
        key = winreg.OpenKey(hive, subkey, 0, winreg.KEY_ALL_ACCESS)
        winreg.SetValueEx(key, name, 0, winreg.REG_SZ, value)
        winreg.CloseKey(key)
        notify_env_change()
    except PermissionError:
        if not is_admin():
            if messagebox.askyesno("Admin Required", "This operation requires Administrator privileges.\nRestart as admin?"):
                elevate_and_restart()
        else:
            raise

def delete_env_var(hive, subkey, name):
    try:
        key = winreg.OpenKey(hive, subkey, 0, winreg.KEY_ALL_ACCESS)
        winreg.DeleteValue(key, name)
        winreg.CloseKey(key)
        notify_env_change()
    except PermissionError:
        if not is_admin():
            if messagebox.askyesno("Admin Required", "This operation requires Administrator privileges.\nRestart as admin?"):
                elevate_and_restart()
        else:
            raise


# ── Dialog: Add / Edit variable ──────────────────────────────────────────────
def _is_multivalue(value: str) -> bool:
    """Returns True if the value looks like a PATH (semicolons and no spaces around them)."""
    return ";" in value and len(value) > 30

class VarDialog(ctk.CTkToplevel):
    def __init__(self, parent, title="Variable", name="", value=""):
        super().__init__(parent)
        self.title(title)
        self.resizable(True, True)
        self.grab_set()
        self.lift()
        self.focus_force()
        self.result = None
        self._is_path = _is_multivalue(value)

        self.configure(fg_color="#F8FAFF")

        # ── Title bar ──
        ctk.CTkLabel(self, text=title,
                     font=ctk.CTkFont(size=16, weight="bold"),
                     text_color="#1A1A2E").pack(pady=(18, 6), padx=24, anchor="w")

        sep = ctk.CTkFrame(self, fg_color="#E0E5FF", height=1)
        sep.pack(fill="x", padx=20)

        # ── Name field ──
        name_frame = ctk.CTkFrame(self, fg_color="transparent")
        name_frame.pack(fill="x", padx=24, pady=(12, 0))
        ctk.CTkLabel(name_frame, text="Variable Name",
                     text_color="#555", font=ctk.CTkFont(size=12, weight="bold")).pack(anchor="w")
        self.name_var = ctk.StringVar(value=name)
        self.name_entry = ctk.CTkEntry(name_frame, textvariable=self.name_var,
                                       height=36, font=ctk.CTkFont(size=12))
        self.name_entry.pack(fill="x", pady=(4, 0))

        # ── Value field ──
        val_frame = ctk.CTkFrame(self, fg_color="transparent")
        val_frame.pack(fill="both", expand=True, padx=24, pady=(10, 0))

        val_header = ctk.CTkFrame(val_frame, fg_color="transparent")
        val_header.pack(fill="x")
        ctk.CTkLabel(val_header, text="Value",
                     text_color="#555", font=ctk.CTkFont(size=12, weight="bold")).pack(side="left", anchor="w")

        if self._is_path:
            ctk.CTkLabel(val_header, text="(PATH mode – one entry per line)",
                         text_color="#4361EE", font=ctk.CTkFont(size=10)).pack(side="left", padx=8)

            # Toolbar for PATH entries
            path_toolbar = ctk.CTkFrame(val_frame, fg_color="transparent")
            path_toolbar.pack(fill="x", pady=(4, 2))
            ctk.CTkButton(path_toolbar, text="＋ Add Entry", width=100, height=26,
                          font=ctk.CTkFont(size=11),
                          command=self._add_path_row).pack(side="left", padx=(0, 6))
            ctk.CTkButton(path_toolbar, text="✕ Remove Selected", width=130, height=26,
                          font=ctk.CTkFont(size=11),
                          fg_color="#E05252", hover_color="#C0392B",
                          command=self._remove_path_row).pack(side="left")

            # Scrollable list of path entries
            self.path_scroll = ctk.CTkScrollableFrame(val_frame, fg_color="#FFFFFF",
                                                       corner_radius=8, height=260)
            self.path_scroll.pack(fill="both", expand=True, pady=(4, 0))
            self._path_rows = []  # list of (frame, entry, var)
            entries = [e for e in value.split(";") if e.strip()]
            for entry in entries:
                self._add_path_row(entry)

            self.geometry("560x560")
        else:
            # Single-line or short value → plain entry
            self.val_var = ctk.StringVar(value=value)
            self.val_entry = ctk.CTkEntry(val_frame, textvariable=self.val_var,
                                          height=40, font=ctk.CTkFont(size=12))
            self.val_entry.pack(fill="x", pady=(4, 0))
            self.geometry("540x260")

        # ── Buttons (always at bottom) ──
        sep2 = ctk.CTkFrame(self, fg_color="#E0E5FF", height=1)
        sep2.pack(fill="x", padx=20, pady=(12, 0))

        btns = ctk.CTkFrame(self, fg_color="transparent")
        btns.pack(pady=12)
        ctk.CTkButton(btns, text="Cancel",
                      fg_color="#E8ECF5", text_color="#444", hover_color="#D0D8EE",
                      width=110, height=36, font=ctk.CTkFont(size=13),
                      command=self.destroy).pack(side="left", padx=10)
        ctk.CTkButton(btns, text="✓  Save",
                      width=110, height=36, font=ctk.CTkFont(size=13, weight="bold"),
                      command=self._save).pack(side="left", padx=10)

        self.update_idletasks()
        # centre on parent
        px = parent.winfo_x() + parent.winfo_width()  // 2
        py = parent.winfo_y() + parent.winfo_height() // 2
        w  = self.winfo_width()
        h  = self.winfo_height()
        self.geometry(f"+{px - w//2}+{py - h//2}")

    # ── PATH row helpers ─────────────────────────────────────────────────────
    def _add_path_row(self, text=""):
        row_frame = ctk.CTkFrame(self.path_scroll, fg_color="#F0F4FF", corner_radius=6, height=36)
        row_frame.pack(fill="x", pady=2, padx=2)
        row_frame.pack_propagate(False)

        idx_lbl = ctk.CTkLabel(row_frame, text=f"{len(self._path_rows)+1}",
                               font=ctk.CTkFont(size=10), text_color="#AAA", width=24)
        idx_lbl.pack(side="left", padx=(6, 0))

        var = ctk.StringVar(value=text)
        entry = ctk.CTkEntry(row_frame, textvariable=var,
                             fg_color="#FFFFFF", border_color="#C5CEEE",
                             font=ctk.CTkFont(size=11), height=28)
        entry.pack(side="left", fill="x", expand=True, padx=6, pady=4)

        row_frame.bind("<Button-1>", lambda e, f=row_frame: self._select_path_row(f))
        entry.bind("<FocusIn>", lambda e, f=row_frame: self._select_path_row(f))

        self._path_rows.append((row_frame, entry, var))
        self._reindex()
        entry.focus_set()

    def _select_path_row(self, frame):
        for f, _, _ in self._path_rows:
            f.configure(fg_color="#F0F4FF")
        frame.configure(fg_color="#D6E4FF")
        self._selected_path_frame = frame

    def _remove_path_row(self):
        sel = getattr(self, "_selected_path_frame", None)
        if sel is None:
            messagebox.showinfo("No Selection", "Click a path entry to select it first.", parent=self)
            return
        for i, (f, e, v) in enumerate(self._path_rows):
            if f is sel:
                f.destroy()
                self._path_rows.pop(i)
                self._selected_path_frame = None
                self._reindex()
                return

    def _reindex(self):
        for i, (f, e, v) in enumerate(self._path_rows):
            # update the index label
            for child in f.winfo_children():
                if isinstance(child, ctk.CTkLabel):
                    child.configure(text=str(i + 1))
                    break

    # ── Save ─────────────────────────────────────────────────────────────────
    def _save(self):
        n = self.name_var.get().strip()
        if not n:
            messagebox.showwarning("Validation", "Variable name cannot be empty.", parent=self)
            return

        if self._is_path:
            parts = [v.get().strip() for _, _, v in self._path_rows if v.get().strip()]
            value = ";".join(parts)
        else:
            value = self.val_var.get().strip()

        self.result = (n, value)
        self.destroy()


# ── Main Application ─────────────────────────────────────────────────────────
class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Environment Variable Manager")
        self.geometry("1100x680")
        self.minsize(900, 560)
        self.configure(fg_color="#F0F4FF")

        self._selected_user   = None   # (display_name, sid)
        self._selected_scope  = None   # "user" | "system"
        self._env_vars        = {}
        self._hive            = None
        self._subkey          = None
        self._filter_text     = tk.StringVar()
        self._filter_text.trace_add("write", lambda *_: self._apply_filter())

        self._build_ui()
        self._load_users()

    # ── UI Construction ──────────────────────────────────────────────────────
    def _build_ui(self):
        # ── Header ──
        header = ctk.CTkFrame(self, fg_color="#4361EE", corner_radius=0, height=60)
        header.pack(fill="x")
        header.pack_propagate(False)
        ctk.CTkLabel(header, text="⚙  Environment Variable Manager",
                     font=ctk.CTkFont(size=18, weight="bold"), text_color="white").pack(side="left", padx=20)
        admin_text = "🔒 Running as Admin" if is_admin() else "⚠ Not Admin (System edits need elevation)"
        admin_color = "#A8F0C6" if is_admin() else "#FFD580"
        ctk.CTkLabel(header, text=admin_text, font=ctk.CTkFont(size=11), text_color=admin_color).pack(side="right", padx=20)

        # ── Main content ──
        body = ctk.CTkFrame(self, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=16, pady=12)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)

        # ── Left sidebar ──
        sidebar = ctk.CTkFrame(body, fg_color="white", corner_radius=12, width=240)
        sidebar.grid(row=0, column=0, sticky="ns", padx=(0, 12))
        sidebar.pack_propagate(False)
        sidebar.grid_propagate(False)

        ctk.CTkLabel(sidebar, text="👥 Users", font=ctk.CTkFont(size=13, weight="bold"), text_color="#1A1A2E").pack(anchor="w", padx=16, pady=(16, 6))

        # System Variables shortcut
        sys_btn = ctk.CTkButton(sidebar, text="🌐  System Variables",
                                fg_color="#EEF1FF", text_color="#3A3A6E", hover_color="#DDE2F8",
                                anchor="w", height=38, corner_radius=8,
                                command=self._select_system)
        sys_btn.pack(fill="x", padx=10, pady=(0, 8))

        ctk.CTkLabel(sidebar, text="Profile Users", font=ctk.CTkFont(size=11), text_color="#888").pack(anchor="w", padx=16, pady=(4, 4))

        self.user_list_frame = ctk.CTkScrollableFrame(sidebar, fg_color="transparent")
        self.user_list_frame.pack(fill="both", expand=True, padx=8, pady=(0, 12))

        # ── Right panel ──
        right = ctk.CTkFrame(body, fg_color="white", corner_radius=12)
        right.grid(row=0, column=1, sticky="nsew")
        right.columnconfigure(0, weight=1)
        right.rowconfigure(1, weight=1)

        # Toolbar
        toolbar = ctk.CTkFrame(right, fg_color="#F8FAFF", corner_radius=0, height=52)
        toolbar.grid(row=0, column=0, sticky="ew")
        toolbar.pack_propagate(False)
        toolbar.columnconfigure(1, weight=1)

        self.scope_label = ctk.CTkLabel(toolbar, text="Select a user or scope →",
                                        font=ctk.CTkFont(size=13, weight="bold"), text_color="#4361EE")
        self.scope_label.grid(row=0, column=0, padx=16, pady=12, sticky="w")

        search = ctk.CTkEntry(toolbar, placeholder_text="🔍  Filter variables...",
                              textvariable=self._filter_text, width=220, height=32)
        search.grid(row=0, column=1, padx=10, sticky="e")

        btn_frame = ctk.CTkFrame(toolbar, fg_color="transparent")
        btn_frame.grid(row=0, column=2, padx=10)

        ctk.CTkButton(btn_frame, text="＋ Add", width=80, height=32,
                      command=self._add_var).pack(side="left", padx=3)
        ctk.CTkButton(btn_frame, text="✎ Edit", width=80, height=32,
                      fg_color="#6C757D", hover_color="#5A6268",
                      command=self._edit_var).pack(side="left", padx=3)
        ctk.CTkButton(btn_frame, text="🗑 Delete", width=90, height=32,
                      fg_color="#E05252", hover_color="#C0392B",
                      command=self._delete_var).pack(side="left", padx=3)
        ctk.CTkButton(btn_frame, text="↺ Refresh", width=90, height=32,
                      fg_color="#27AE60", hover_color="#1E8449",
                      command=self._refresh).pack(side="left", padx=3)

        # Table header
        col_header = ctk.CTkFrame(right, fg_color="#EEF1FF", height=30, corner_radius=0)
        col_header.grid(row=1, column=0, sticky="ew")
        col_header.columnconfigure(0, weight=2)
        col_header.columnconfigure(1, weight=3)
        ctk.CTkLabel(col_header, text="Variable Name", font=ctk.CTkFont(size=11, weight="bold"),
                     text_color="#555").grid(row=0, column=0, sticky="w", padx=16, pady=5)
        ctk.CTkLabel(col_header, text="Value", font=ctk.CTkFont(size=11, weight="bold"),
                     text_color="#555").grid(row=0, column=1, sticky="w", padx=8, pady=5)

        # Scrollable variable list
        self.var_frame = ctk.CTkScrollableFrame(right, fg_color="#FAFBFF", corner_radius=0)
        self.var_frame.grid(row=2, column=0, sticky="nsew")
        right.rowconfigure(2, weight=1)

        # Status bar
        self.status_var = tk.StringVar(value="Ready.")
        status = ctk.CTkLabel(right, textvariable=self.status_var,
                              font=ctk.CTkFont(size=11), text_color="#888",
                              anchor="w")
        status.grid(row=3, column=0, sticky="ew", padx=12, pady=6)

        self._selected_row_widget = None

    # ── Load users into sidebar ──────────────────────────────────────────────
    def _load_users(self):
        for w in self.user_list_frame.winfo_children():
            w.destroy()
        users = list_profile_users()
        self._users = users
        current_sam = os.environ.get("USERNAME", "").lower()
        for friendly, sid, sam_name, domain in users:
            is_current = sam_name.lower() == current_sam
            icon = "👤"
            label_text = friendly
            if is_current:
                label_text = f"{friendly}  ✓"
            btn = ctk.CTkButton(
                self.user_list_frame,
                text=f"{icon}  {label_text}",
                fg_color="#EEF1FF" if is_current else "transparent",
                text_color="#4361EE" if is_current else "#333",
                hover_color="#DDE3FA", anchor="w", height=38, corner_radius=8,
                font=ctk.CTkFont(size=12, weight="bold" if is_current else "normal"),
                command=lambda f=friendly, s=sid, sn=sam_name, d=domain: self._select_user(f, s, sn, d)
            )
            btn.pack(fill="x", pady=2)

    # ── Select system scope ──────────────────────────────────────────────────
    def _select_system(self):
        self._selected_user  = None
        self._selected_scope = "system"
        self._hive    = winreg.HKEY_LOCAL_MACHINE
        self._subkey  = SYSTEM_ENV_SUBKEY
        self.scope_label.configure(text="🌐  System Environment Variables")
        self._load_vars()

    # ── Select a profile user ────────────────────────────────────────────────
    def _select_user(self, friendly, sid, sam_name, domain):
        self._selected_user  = (friendly, sid)
        self._selected_scope = "user"

        current = os.environ.get("USERNAME", "")

        if sam_name.lower() == current.lower():
            self._hive   = winreg.HKEY_CURRENT_USER
            self._subkey = "Environment"
        else:
            # Try HKEY_USERS\<SID>\Environment
            self._hive   = winreg.HKEY_USERS
            self._subkey = f"{sid}\\Environment"

        subtitle = f"{domain}\\{sam_name}" if domain else sam_name
        self.scope_label.configure(text=f"👤  {friendly}  ({subtitle})")
        self._load_vars()

    # ── Load & display variables ─────────────────────────────────────────────
    def _load_vars(self):
        for w in self.var_frame.winfo_children():
            w.destroy()
        self._selected_row_widget = None
        self._selected_row_name   = None

        try:
            self._env_vars = get_env_vars(self._hive, self._subkey)
            self.status_var.set(f"{len(self._env_vars)} variables loaded.")
        except RuntimeError as e:
            self._env_vars = {}
            self.status_var.set("⚠ Could not read variables (user may not be logged in).")
            messagebox.showwarning("Access Error",
                                   f"Could not read environment variables for this user.\n\n"
                                   f"If this is an inactive/domain user, please ensure:\n"
                                   f"• You are running as Administrator\n"
                                   f"• The user's profile is loaded (they have logged in before)\n\n{e}")
        self._render_rows(self._env_vars)

    def _render_rows(self, variables):
        for w in self.var_frame.winfo_children():
            w.destroy()
        self._selected_row_widget = None
        self._selected_row_name   = None

        for idx, (name, value) in enumerate(sorted(variables.items())):
            bg = "#FFFFFF" if idx % 2 == 0 else "#F5F7FF"
            row = ctk.CTkFrame(self.var_frame, fg_color=bg, corner_radius=0, height=36)
            row.pack(fill="x")
            row.columnconfigure(0, weight=2)
            row.columnconfigure(1, weight=3)

            lbl_name = ctk.CTkLabel(row, text=name, font=ctk.CTkFont(size=12, weight="bold"),
                                    text_color="#222", anchor="w")
            lbl_name.grid(row=0, column=0, sticky="ew", padx=16, pady=6)

            lbl_val  = ctk.CTkLabel(row, text=value, font=ctk.CTkFont(size=11),
                                    text_color="#555", anchor="w", wraplength=500)
            lbl_val.grid(row=0, column=1, sticky="ew", padx=8, pady=6)

            for widget in [row, lbl_name, lbl_val]:
                widget.bind("<Button-1>", lambda e, r=row, n=name: self._select_row(r, n))

    def _apply_filter(self):
        text = self._filter_text.get().lower()
        filtered = {k: v for k, v in self._env_vars.items()
                    if text in k.lower() or text in v.lower()}
        self._render_rows(filtered)

    def _select_row(self, row_widget, name):
        if self._selected_row_widget:
            try:
                self._selected_row_widget.configure(fg_color=(
                    "#FFFFFF" if list(self._env_vars.keys()).index(self._selected_row_name) % 2 == 0
                    else "#F5F7FF"
                ))
            except Exception:
                pass
        self._selected_row_widget = row_widget
        self._selected_row_name   = name
        row_widget.configure(fg_color="#D6E4FF")
        self.status_var.set(f"Selected: {name}")

    # ── CRUD operations ──────────────────────────────────────────────────────
    def _check_scope(self):
        if self._hive is None:
            messagebox.showinfo("No Scope", "Please select a user or System Variables first.")
            return False
        return True

    def _add_var(self):
        if not self._check_scope(): return
        dlg = VarDialog(self, title="Add Variable")
        self.wait_window(dlg)
        if dlg.result:
            name, value = dlg.result
            try:
                set_env_var(self._hive, self._subkey, name, value)
                self._env_vars[name] = value
                self._render_rows(self._env_vars)
                self.status_var.set(f"✅ Created: {name}")
            except Exception as e:
                messagebox.showerror("Error", str(e))

    def _edit_var(self):
        if not self._check_scope(): return
        if not self._selected_row_name:
            messagebox.showinfo("No Selection", "Please click a variable row first.")
            return
        name  = self._selected_row_name
        value = self._env_vars.get(name, "")
        dlg = VarDialog(self, title="Edit Variable", name=name, value=value)
        self.wait_window(dlg)
        if dlg.result:
            new_name, new_value = dlg.result
            try:
                if new_name != name:
                    delete_env_var(self._hive, self._subkey, name)
                set_env_var(self._hive, self._subkey, new_name, new_value)
                if name in self._env_vars: del self._env_vars[name]
                self._env_vars[new_name] = new_value
                self._render_rows(self._env_vars)
                self.status_var.set(f"✅ Updated: {new_name}")
            except Exception as e:
                messagebox.showerror("Error", str(e))

    def _delete_var(self):
        if not self._check_scope(): return
        if not self._selected_row_name:
            messagebox.showinfo("No Selection", "Please click a variable row first.")
            return
        name = self._selected_row_name
        if not messagebox.askyesno("Confirm Delete", f"Delete variable:\n\n{name}\n\nThis cannot be undone."):
            return
        try:
            delete_env_var(self._hive, self._subkey, name)
            del self._env_vars[name]
            self._selected_row_name   = None
            self._selected_row_widget = None
            self._render_rows(self._env_vars)
            self.status_var.set(f"🗑 Deleted: {name}")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def _refresh(self):
        if not self._check_scope(): return
        self._load_vars()
        self.status_var.set("↺ Refreshed.")


# ── Entry point ───────────────────────────────────────────────────────────────
if __name__ == "__main__":
    try:
        import win32security
    except ImportError:
        # pywin32 missing – warn but continue (only profile listing affected)
        pass
    app = App()
    app.mainloop()
