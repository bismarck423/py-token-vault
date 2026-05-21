import customtkinter as ctk
import json
import os
from tkinter import messagebox
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# 配置
DB_FILE = "secure_vault.dat"
TMP_FILE = "secure_vault.tmp"
ITERATIONS = 100000  # PBKDF2 迭代次数
SALT_SIZE = 16

ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("dark-blue")


# ==========================================
# 安全核心逻辑 (Crypto Layer)
# ==========================================
class CryptoManager:
    def __init__(self):
        self.master_key = None
        self._current_password = None  # 缓存密码用于动态重算 Salt

    def derive_key(self, password: str, salt: bytes) -> bytes:
        """使用 PBKDF2 派生密钥"""
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=ITERATIONS,
            backend=default_backend()
        )
        return kdf.derive(password.encode('utf-8'))

    def initialize_vault(self, password: str):
        """创建新的保险箱：生成随机 Salt 并用密码初始化"""
        salt = os.urandom(SALT_SIZE)
        self.master_key = self.derive_key(password, salt)
        self._current_password = password

        empty_data = "{}"
        encrypted_blob = self.encrypt_data(empty_data)

        # 原子写入初始化
        with open(TMP_FILE, 'wb') as f:
            f.write(salt + encrypted_blob)
        os.replace(TMP_FILE, DB_FILE)

    def unlock_vault(self, password: str) -> bool:
        """尝试使用密码解锁保险箱"""
        if not os.path.exists(DB_FILE):
            return False

        try:
            with open(DB_FILE, 'rb') as f:
                file_content = f.read()

            salt = file_content[:SALT_SIZE]
            encrypted_blob = file_content[SALT_SIZE:]

            potential_key = self.derive_key(password, salt)

            # 验证解密
            aesgcm = AESGCM(potential_key)
            nonce = encrypted_blob[:12]
            ciphertext = encrypted_blob[12:]
            aesgcm.decrypt(nonce, ciphertext, None)

            self.master_key = potential_key
            self._current_password = password
            return True
        except Exception:
            self.master_key = None
            self._current_password = None
            return False

    def encrypt_data(self, plaintext: str) -> bytes:
        """使用 AES-256-GCM 加密字符串"""
        if not self.master_key: return b""
        aesgcm = AESGCM(self.master_key)
        nonce = os.urandom(12)  # GCM 推荐 12 字节 nonce
        ciphertext = aesgcm.encrypt(nonce, plaintext.encode('utf-8'), None)
        return nonce + ciphertext

    def decrypt_data(self, encrypted_blob: bytes) -> str:
        """解密 AES-256-GCM 密文"""
        if not self.master_key: return ""
        aesgcm = AESGCM(self.master_key)
        nonce = encrypted_blob[:12]
        ciphertext = encrypted_blob[12:]
        decrypted_data = aesgcm.decrypt(nonce, ciphertext, None)
        return decrypted_data.decode('utf-8')

    def load_tokens(self) -> dict:
        """加载全量 Tokens"""
        if not os.path.exists(DB_FILE) or not self.master_key: return {}
        try:
            with open(DB_FILE, 'rb') as f:
                file_content = f.read()
            encrypted_blob = file_content[SALT_SIZE:]
            json_str = self.decrypt_data(encrypted_blob)
            return json.loads(json_str)
        except Exception:
            return {}

    def save_tokens(self, tokens_dict: dict):
        """保存全量 Tokens (动态更新 Salt 并重新加密，采用原子写入)"""
        if not self.master_key or not self._current_password: return

        # 每次保存都生成全新的 Salt，提高抗碰撞强度
        new_salt = os.urandom(SALT_SIZE)
        self.master_key = self.derive_key(self._current_password, new_salt)

        json_str = json.dumps(tokens_dict)
        new_encrypted_blob = self.encrypt_data(json_str)

        # 安全写入：先写临时文件，再原子替换，防止断电文件损坏
        with open(TMP_FILE, 'wb') as f:
            f.write(new_salt + new_encrypted_blob)
        os.replace(TMP_FILE, DB_FILE)


# ==========================================
# UI 界面层 (Modern GUI)
# ==========================================
class ModernVaultApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.crypto = CryptoManager()
        self.tokens = {}
        self.selected_token_name = None  # 记录当前选中的别名
        self.clipboard_timer = None  # 剪贴板清空定时器句柄

        self.title("网安 Token 保险箱 V2.1")
        self.geometry("800x550")

        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        if not os.path.exists(DB_FILE):
            self.show_setup_screen()
        else:
            self.show_unlock_screen()

    def clear_screen(self):
        for widget in self.winfo_children():
            widget.destroy()

    def show_setup_screen(self):
        self.clear_screen()
        frame = ctk.CTkFrame(self, corner_radius=15)
        frame.place(relx=0.5, rely=0.5, anchor=ctk.CENTER)

        ctk.CTkLabel(frame, text="🔒 首次使用，请设置主密码", font=("Microsoft YaHei UI", 20, "bold")).pack(pady=20,
                                                                                                          padx=30)
        ctk.CTkLabel(frame, text="此密码用于派生加密密钥，切勿丢失！", text_color="gray").pack(pady=(0, 10))

        self.pw_entry = ctk.CTkEntry(frame, width=300, placeholder_text="输入强主密码", show="*")
        self.pw_entry.pack(pady=10)

        self.pw_confirm_entry = ctk.CTkEntry(frame, width=300, placeholder_text="确认主密码", show="*")
        self.pw_confirm_entry.pack(pady=10)

        ctk.CTkButton(frame, text="初始化保险箱", command=self.do_setup, font=("Microsoft YaHei UI", 14, "bold")).pack(
            pady=20)

    def do_setup(self):
        p1 = self.pw_entry.get()
        p2 = self.pw_confirm_entry.get()
        if not p1 or p1 != p2:
            messagebox.showerror("错误", "密码不一致或为空！")
            return
        self.crypto.initialize_vault(p1)
        messagebox.showinfo("成功", "保险箱初始化成功！")
        self.show_unlock_screen()

    def show_unlock_screen(self):
        self.clear_screen()
        frame = ctk.CTkFrame(self, corner_radius=15)
        frame.place(relx=0.5, rely=0.5, anchor=ctk.CENTER)

        ctk.CTkLabel(frame, text="🔑 输入主密码解锁", font=("Microsoft YaHei UI", 20, "bold")).pack(pady=20, padx=30)

        self.unlock_pw_entry = ctk.CTkEntry(frame, width=300, placeholder_text="Master Password", show="*")
        self.unlock_pw_entry.pack(pady=10)
        self.unlock_pw_entry.bind('<Return>', lambda e: self.do_unlock())

        ctk.CTkButton(frame, text="解锁", command=self.do_unlock, font=("Microsoft YaHei UI", 14, "bold")).pack(pady=20)

    def do_unlock(self):
        pw = self.unlock_pw_entry.get()
        if self.crypto.unlock_vault(pw):
            self.tokens = self.crypto.load_tokens()
            self.show_main_screen()
        else:
            messagebox.showerror("错误", "密码错误，解密失败！")
            self.unlock_pw_entry.delete(0, 'end')

    def show_main_screen(self):
        self.clear_screen()

        # 左侧栏
        self.sidebar_frame = ctk.CTkFrame(self, width=140, corner_radius=0)
        self.sidebar_frame.grid(row=0, column=0, rowspan=4, sticky="nsew")
        ctk.CTkLabel(self.sidebar_frame, text="vault v2.1", font=("Consolas", 18, "bold")).pack(pady=20)

        self.appearance_mode_optionemenu = ctk.CTkOptionMenu(self.sidebar_frame, values=["Dark", "Light", "System"],
                                                             command=self.change_appearance_mode)
        self.appearance_mode_optionemenu.pack(side="bottom", pady=20, padx=10)
        self.appearance_mode_optionemenu.set("Dark")

        # 右侧输入区
        input_frame = ctk.CTkFrame(self, corner_radius=10)
        input_frame.grid(row=0, column=1, padx=20, pady=20, sticky="nsew")

        ctk.CTkLabel(input_frame, text="Token 别名:", font=("Microsoft YaHei UI", 13)).grid(row=0, column=0, padx=10,
                                                                                            pady=10)
        self.name_entry = ctk.CTkEntry(input_frame, width=200, placeholder_text="OpenAI_Key")
        self.name_entry.grid(row=0, column=1, padx=10, pady=10)

        ctk.CTkLabel(input_frame, text="Token 值:", font=("Microsoft YaHei UI", 13)).grid(row=0, column=2, padx=10,
                                                                                          pady=10)
        self.val_entry = ctk.CTkEntry(input_frame, width=250, placeholder_text="留空则不修改原值 / 输入新Token",
                                      show="*")
        self.val_entry.grid(row=0, column=3, padx=10, pady=10)

        # 按钮区
        btn_frame = ctk.CTkFrame(self, fg_color="transparent")
        btn_frame.grid(row=1, column=1, padx=20, pady=(0, 10), sticky="ew")

        self.add_btn = ctk.CTkButton(btn_frame, text="➕ 保存/更新", command=self.add_token, fg_color="#2ecc71",
                                     hover_color="#27ae60")
        self.add_btn.pack(side="left", padx=10)

        self.copy_btn = ctk.CTkButton(btn_frame, text="📋 解密并复制", command=self.copy_token, fg_color="#3498db",
                                      hover_color="#2980b9")
        self.copy_btn.pack(side="left", padx=10)

        self.del_btn = ctk.CTkButton(btn_frame, text="🗑️ 删除", command=self.delete_token, fg_color="#e74c3c",
                                     hover_color="#c0392b")
        self.del_btn.pack(side="left", padx=10)

        ctk.CTkLabel(self, text="已加密的 Token 列表", font=("Microsoft YaHei UI", 15, "bold")).grid(row=2, column=1,
                                                                                                     padx=20,
                                                                                                     sticky="w")

        self.list_frame = ctk.CTkScrollableFrame(self, width=600, height=300)
        self.list_frame.grid(row=3, column=1, padx=20, pady=10, sticky="nsew")
        self.grid_rowconfigure(3, weight=1)

        self.refresh_list()

    def refresh_list(self):
        for widget in self.list_frame.winfo_children():
            widget.destroy()

        for name in self.tokens.keys():
            item_frame = ctk.CTkFrame(self.list_frame, fg_color="transparent")
            item_frame.pack(fill="x", pady=2)

            rb = ctk.CTkRadioButton(item_frame, text=name, font=("Consolas", 13),
                                    variable=ctk.StringVar(value=name), value=name,
                                    command=lambda n=name: self.on_select(n))
            rb.pack(side="left", padx=10, pady=5)
            rb.deselect()

    def on_select(self, name):
        self.selected_token_name = name
        self.name_entry.delete(0, 'end')
        self.name_entry.insert(0, name)

        # 安全修复：不把 ***** 填入输入框，提示用户这里是修改位置
        self.val_entry.delete(0, 'end')
        self.val_entry.configure(placeholder_text="[已加密隐蔽] 输入新值以覆盖更新")

    def add_token(self):
        name = self.name_entry.get().strip()
        val = self.val_entry.get().strip()

        if not name:
            messagebox.showwarning("提示", "别名不能为空")
            return

        # 逻辑判定：
        # 1. 别名存在，且输入框留空 -> 用户可能只是想改名，或者误触
        # 2. 别名新创建，且输入框留空 -> 非法
        if not val:
            if self.selected_token_name and self.selected_token_name in self.tokens:
                # 如果改了别名，要把旧的值顺移过去
                if name != self.selected_token_name:
                    self.tokens[name] = self.tokens.pop(self.selected_token_name)
            else:
                messagebox.showwarning("提示", "请输入有效 Token 值")
                return
        else:
            # 如果有新输入的值，直接写入或覆盖旧值
            if self.selected_token_name and name != self.selected_token_name:
                # 顺便清理掉改名留下的旧 key
                self.tokens.pop(self.selected_token_name, None)
            self.tokens[name] = val

        self.crypto.save_tokens(self.tokens)
        self.selected_token_name = None
        self.refresh_list()

        # 重置输入框
        self.name_entry.delete(0, 'end')
        self.val_entry.delete(0, 'end')
        self.val_entry.configure(placeholder_text="sk-...")
        messagebox.showinfo("成功", f"{name} 已安全同步到库")

    def copy_token(self):
        name = self.name_entry.get().strip()
        if name in self.tokens:
            real_val = self.tokens[name]
            self.clipboard_clear()
            self.clipboard_append(real_val)

            # 定时销毁剪贴板（15秒后自动清空，防止凭据泄露）
            if self.clipboard_timer:
                self.after_cancel(self.clipboard_timer)
            self.clipboard_timer = self.after(15000, self.clear_clipboard_security)

            messagebox.showinfo("成功", "Token 已解密并复制（15秒后剪贴板将自动清空）")
        else:
            messagebox.showwarning("错误", "未找到该 Token")

    def clear_clipboard_security(self):
        try:
            self.clipboard_clear()
            self.clipboard_append("🔑 Clipboard cleared by Modern Vault.")
        except Exception:
            pass

    def delete_token(self):
        name = self.name_entry.get().strip()
        if name in self.tokens and messagebox.askyesno("确认", f"确定删除 {name} 吗？"):
            del self.tokens[name]
            self.crypto.save_tokens(self.tokens)
            self.selected_token_name = None
            self.refresh_list()
            self.name_entry.delete(0, 'end')
            self.val_entry.delete(0, 'end')

    def change_appearance_mode(self, new_appearance_mode: str):
        ctk.set_appearance_mode(new_appearance_mode)


if __name__ == "__main__":
    app = ModernVaultApp()
    app.mainloop()