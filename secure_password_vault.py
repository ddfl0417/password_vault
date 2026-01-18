import secrets
import string
import tkinter as tk
from tkinter import messagebox, ttk
import sqlite3
import hashlib
import base64
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

class PasswordVault:
    def __init__(self, root):
        self.root = root
        self.root.title("SecurePass Vault")
        
        self.db_setup()
        self.master_key = None
        self.login_screen()

        self.timeout_duration = 300000 # 5 minutes
        self.timeout_id = None # To track the scheduled task

    def db_setup(self):
        self.conn = sqlite3.connect("vault.db")
        self.cursor = self.conn.cursor()
        self.cursor.execute('CREATE TABLE IF NOT EXISTS master (password TEXT)')
        self.cursor.execute('''CREATE TABLE IF NOT EXISTS credentials 
                               (id INTEGER PRIMARY KEY, username TEXT, password TEXT, info TEXT)''')
        self.conn.commit()

    def derive_key(self, password):
        password_bytes = password.encode()
        salt = b'\x14\xeb\x9d\x02\x15\x87\x01\x11' 
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=100000)
        key = base64.urlsafe_b64encode(kdf.derive(password_bytes))
        return Fernet(key)

    def generate_secure_password(self, length=16):
        alphabet = string.ascii_letters + string.digits + string.punctuation
        return ''.join(secrets.choice(alphabet) for _ in range(length))

    # --- Login Screen with Toggle ---
    def login_screen(self):
        self.root.geometry("400x200")
        self.clear_screen()
        self.cursor.execute("SELECT * FROM master")
        existing_user = self.cursor.fetchone()
        
        tk.Label(self.root, text="Secure Vault Login", font=("Arial", 16, "bold")).pack(pady=20)
        
        entry_frame = tk.Frame(self.root)
        entry_frame.pack(pady=10)

        self.master_entry = tk.Entry(entry_frame, show="*", width=25, font=("Arial", 12))
        self.master_entry.pack(side="left", padx=5)
        self.master_entry.focus_set()
        self.master_entry.bind("<Return>", self.handle_auth)

        self.visibility_btn = tk.Button(entry_frame, text="Show", width=6, command=self.toggle_master_visibility)
        self.visibility_btn.pack(side="left")
        
        btn_text = "Setup Vault" if not existing_user else "Unlock Vault"
        tk.Button(self.root, text=btn_text, command=self.handle_auth, bg="#4CAF50", fg="white", width=20).pack(pady=20)

    def toggle_master_visibility(self):
        if self.master_entry.cget("show") == "*":
            self.master_entry.config(show="")
            self.visibility_btn.config(text="Hide")
        else:
            self.master_entry.config(show="*")
            self.visibility_btn.config(text="Show")

    def handle_auth(self, event=None):
        entered_pass = self.master_entry.get()
        if not entered_pass: return
        
        hashed_pass = hashlib.sha256(entered_pass.encode()).hexdigest()
        self.cursor.execute("SELECT * FROM master")
        row = self.cursor.fetchone()

        if not row:
            self.cursor.execute("INSERT INTO master (password) VALUES (?)", (hashed_pass,))
            self.conn.commit()
            self.auth_success(entered_pass)
        elif row[0] == hashed_pass:
            self.auth_success(entered_pass)
        else:
            self.master_entry.delete(0, tk.END)
            messagebox.showerror("Error", "Incorrect master password!")

    def auth_success(self, password):
        self.master_key = self.derive_key(password)
        self.main_vault_screen()

    # --- Main Vault View ---
    def main_vault_screen(self):
        self.clear_screen()
        self.root.geometry("700x550")
        tk.Label(self.root, text="Saved Credentials", font=("Arial", 14, "bold")).pack(pady=10)

        # Search Frame
        search_frame = tk.Frame(self.root)
        search_frame.pack(fill="x", padx=20, pady=10)
        
        tk.Label(search_frame, text="Search:", font=("Arial", 10, "bold")).pack(side="left", padx=5)
        self.search_var = tk.StringVar()
        # Trigger refresh_list every time the text changes
        self.search_var.trace_add("write", lambda *args: self.refresh_list(self.search_var.get()))
        
        self.search_entry = tk.Entry(search_frame, textvariable=self.search_var, font=("Arial", 10))
        self.search_entry.pack(side="left", fill="x", expand=True, padx=5)
        
        # Add a clear button for convenience
        tk.Button(search_frame, text="Clear", command=lambda: self.search_var.set(""), width=6).pack(side="left")

        # Create a container frame for the table and scrollbar
        table_frame = tk.Frame(self.root)
        table_frame.pack(fill="both", expand=True, padx=20)

        # Create the Scrollbar
        scrollbar = ttk.Scrollbar(table_frame, orient="vertical")
        scrollbar.pack(side="right", fill="y")

        # Treeview setup
        self.tree = ttk.Treeview(table_frame, columns=("ID", "Username", "Website/Notes"), 
                                 show='headings', yscrollcommand=scrollbar.set)
        
        # Finalize the Scrollbar link
        scrollbar.config(command=self.tree.yview)
        self.tree.pack(side="left", fill="both", expand=True)

        # Store the base names in a dictionary for easy resetting
        self.columns = {"ID": "ID", "Username": "Username", "Website/Notes": "Website / Notes"}
        for col, text in self.columns.items():
            self.tree.heading(col, text=text, command=lambda c=col: self.sort_column(c, False))

        self.tree.heading("ID", text="ID", command=lambda: self.sort_column("ID", False))
        self.tree.heading("Username", text="Username", command=lambda: self.sort_column("Username", False))
        self.tree.heading("Website/Notes", text="Website / Notes", command=lambda: self.sort_column("Website/Notes", False))
        self.tree.column("ID", width=40, anchor="center")
        self.tree.column("Website/Notes", width=300)
        # self.tree.pack(fill="both", expand=True, padx=20)
        self.tree.bind("<Double-1>", self.edit_entry_window)
        self.tree.bind("<Button-1>", self.handle_click) # Deselect when clicking empty space
        self.root.bind("<Escape>", self.deselect_item)  # Deselect when pressing Escape

        btn_frame = tk.Frame(self.root)
        btn_frame.pack(pady=20)
        
        tk.Button(btn_frame, text="Add New", command=self.add_entry_window, width=12).grid(row=0, column=0, padx=5)
        # tk.Button(btn_frame, text="View Details", command=self.view_details, width=12).grid(row=0, column=1, padx=5)
        tk.Button(btn_frame, text="Edit Entry", command=self.edit_entry_window, width=12).grid(row=0, column=1, padx=5)
        tk.Button(btn_frame, text="Delete", command=self.delete_entry, width=12).grid(row=0, column=2, padx=5)
        tk.Button(btn_frame, text="Cleanup IDs", command=self.reindex_ids, width=12).grid(row=0, column=3, padx=5)
        tk.Button(btn_frame, text="Lock", command=self.lock_vault, width=12).grid(row=0, column=4, padx=5)

        self.refresh_list()

        # Global bindings to detect activity anywhere in the app
        self.root.bind_all("<Any-KeyPress>", self.reset_timeout)
        self.root.bind_all("<Any-ButtonPress>", self.reset_timeout)
        self.root.bind_all("<Motion>", self.reset_timeout)
        
        # Start the initial timer
        self.start_timeout()
    
    def sort_column(self, col, reverse):
        """Sorts treeview content when a column header is clicked."""

        # Reset all headers to remove existing arrows
        for c, text in self.columns.items():
            self.tree.heading(c, text=text)

        # Add the arrow to the active column
        arrow = " ▼" if reverse else " ▲"
        self.tree.heading(col, text=self.columns[col] + arrow)

        # Get all items in the column
        data = [(self.tree.set(child, col), child) for child in self.tree.get_children('')]
        
        # Sort the data (handles numbers for ID and strings for text)
        try:
            # Try sorting as integers if it's the ID column
            data.sort(key=lambda x: int(x[0]), reverse=reverse)
        except ValueError:
            # Sort as strings for Website and Username
            data.sort(reverse=reverse)

        # Rearrange items in sorted positions
        for index, (val, child) in enumerate(data):
            self.tree.move(child, '', index)

        # Toggle sort order for the next click
        self.tree.heading(col, command=lambda: self.sort_column(col, not reverse))
    
    def handle_click(self, event):
        """Deselects items if the user clicks on the empty area of the treeview."""
        if self.tree.identify_region(event.x, event.y) == "nothing":
            self.deselect_item()

    def deselect_item(self, event=None):
        """Clears any current selection in the treeview."""
        for item in self.tree.selection():
            self.tree.selection_remove(item)

    def add_entry_window(self):
        add_win = tk.Toplevel(self.root)
        add_win.title("Add New Credential")
        add_win.geometry("400x500")

        # Fields
        tk.Label(add_win, text="Username:", font=("Arial", 10, "bold")).pack(pady=(10,0))
        ent_user = tk.Entry(add_win, width=40)
        ent_user.pack(pady=5)

        tk.Label(add_win, text="Password (Required):", font=("Arial", 10, "bold")).pack(pady=(10,0))
        ent_pass = tk.Entry(add_win, width=40)
        ent_pass.pack(pady=5)
        
        tk.Button(add_win, text="Generate Strong Password", command=lambda: [ent_pass.delete(0, tk.END), ent_pass.insert(0, self.generate_secure_password())], bg="#2196F3", fg="white").pack(pady=5)

        # Optional Long Text Field
        tk.Label(add_win, text="Website / Notes (Optional):").pack(pady=(10,0))
        txt_info = tk.Text(add_win, width=40, height=8)
        txt_info.pack(pady=5)

        def save():
            uname, pswd = ent_user.get().strip(), ent_pass.get().strip()
            info = txt_info.get("1.0", tk.END).strip() # Get all text from multi-line box

            if pswd:
                enc_p = self.master_key.encrypt(pswd.encode()).decode()
                enc_u = self.master_key.encrypt(uname.encode()).decode()
                self.cursor.execute("INSERT INTO credentials (username, password, info) VALUES (?, ?, ?)", (enc_u, enc_p, info))
                self.conn.commit()
                self.refresh_list()
                add_win.destroy()
            else:
                messagebox.showwarning("Validation Error", "Password is required!")

        tk.Button(add_win, text="Save to Vault", command=save, bg="#4CAF50", fg="white", font=("Arial", 10, "bold"), width=20).pack(pady=20)

    def refresh_list(self, query=""):
        for i in self.tree.get_children(): self.tree.delete(i)

        if query:
            # SQL search using LIKE (case-insensitive in SQLite by default for ASCII)
            sql = "SELECT id, username, info FROM credentials WHERE username LIKE ? OR info LIKE ?"
            params = (f'%{query}%', f'%{query}%')
            self.cursor.execute(sql, params)
        else:
            self.cursor.execute("SELECT id, username, info FROM credentials")
        
        for row in self.cursor.fetchall():
            # Truncate website display in the list if it's multi-line
            display_info = row[2].split('\n')[0][:50] + "..." if '\n' in row[2] or len(row[2]) > 50 else row[2]
            dec_uname = self.master_key.decrypt(row[1].encode()).decode()
            self.tree.insert("", "end", values=(row[0], dec_uname, display_info))

    # def view_details(self, event=None):
    #     # If triggered by a double-click, check if it was on a row
    #     if event:
    #         region = self.tree.identify_region(event.x, event.y)
    #         if region != "cell":
    #             return # Ignore clicks on headings or empty space

    #     sel = self.tree.selection()
    #     if not sel: return
    #     item_id = self.tree.item(sel)['values'][0]
    #     self.cursor.execute("SELECT username, password, info FROM credentials WHERE id=?", (item_id,))
    #     user, enc_p, web = self.cursor.fetchone()
    #     dec_p = self.master_key.decrypt(enc_p.encode()).decode()
        
    #     detail_win = tk.Toplevel(self.root)
    #     detail_win.title("Credential Details")
    #     detail_win.geometry("400x350")

    #     tk.Label(detail_win, text=f"Username:").pack(pady=5)
    #     u_ent = tk.Entry(detail_win, width=40, justify='center')
    #     u_ent.insert(0, user)
    #     u_ent.config(state='readonly', readonlybackground="white")
    #     u_ent.pack(pady=5)
        
    #     tk.Label(detail_win, text="Password:").pack(pady=2)
    #     p_ent = tk.Entry(detail_win, width=40, justify='center')
    #     p_ent.insert(0, dec_p)
    #     p_ent.config(state='readonly', readonlybackground="white")
    #     p_ent.pack(pady=5)
        
    #     tk.Label(detail_win, text="(You can copy the username and password from above)", font=("Arial", 8, "italic")).pack()

    #     tk.Label(detail_win, text="Website / Notes:", font=("Arial", 10, "bold")).pack(pady=5)
    #     t = tk.Text(detail_win, height=5, width=40)
    #     t.insert("1.0", web)
    #     t.config(state="disabled")
    #     t.pack(pady=5)

    def edit_entry_window(self, event=None):
        # If triggered by a double-click, check if it was on a row
        if event:
            region = self.tree.identify_region(event.x, event.y)
            if region != "cell":
                return # Ignore clicks on headings or empty space

        sel = self.tree.selection()
        if not sel:
            messagebox.showwarning("Selection Required", "Please select an entry to edit.")
            return
            
        item_id = self.tree.item(sel)['values'][0]
        
        # Fetch current data
        self.cursor.execute("SELECT username, password, info FROM credentials WHERE id=?", (item_id,))
        enc_user, enc_p, current_info  = self.cursor.fetchone()
        dec_p = self.master_key.decrypt(enc_p.encode()).decode()
        dec_u = self.master_key.decrypt(enc_user.encode()).decode()

        edit_win = tk.Toplevel(self.root)
        edit_win.title(f"Edit Entry #{item_id}")
        edit_win.geometry("400x500")

        tk.Label(edit_win, text="Username:", font=("Arial", 10, "bold")).pack(pady=(10,0))
        ent_user = tk.Entry(edit_win, width=40)
        ent_user.insert(0, dec_u) # Pre-fill
        ent_user.pack(pady=5)

        tk.Label(edit_win, text="Password (Required):", font=("Arial", 10, "bold")).pack(pady=(10,0))
        ent_pass = tk.Entry(edit_win, width=40)
        ent_pass.insert(0, dec_p) # Pre-fill
        ent_pass.pack(pady=5)
        
        tk.Button(edit_win, text="Generate New Password", 
                  command=lambda: [ent_pass.delete(0, tk.END), ent_pass.insert(0, self.generate_secure_password())], 
                  bg="#2196F3", fg="white").pack(pady=5)

        tk.Label(edit_win, text="Website / Notes (Optional):").pack(pady=(10,0))
        txt_info = tk.Text(edit_win, width=40, height=8)
        txt_info.insert("1.0", current_info) # Pre-fill
        txt_info.pack(pady=5)

        def update_save():
            uname, pswd = ent_user.get().strip(), ent_pass.get().strip()
            info = txt_info.get("1.0", tk.END).strip()

            if pswd:
                enc_p_new = self.master_key.encrypt(pswd.encode()).decode()
                enc_u_new = self.master_key.encrypt(uname.encode()).decode()
                self.cursor.execute("""UPDATE credentials 
                                       SET username = ?, password = ?, info = ? 
                                       WHERE id = ?""", (enc_u_new, enc_p_new, info, item_id))
                self.conn.commit()
                self.refresh_list()
                edit_win.destroy()
                # messagebox.showinfo("Success", "Entry updated successfully!")
            else:
                messagebox.showwarning("Validation Error", "Password is required!")
        
        def copy_to_clipboard():
            uname, pswd = ent_user.get().strip(), ent_pass.get().strip()
            info = txt_info.get("1.0", tk.END).strip()

            # Format: Username \n Password \n Website/Notes
            formatted_data = f"{uname}\n{pswd}\n{info}"
            self.root.clipboard_clear()
            self.root.clipboard_append(formatted_data)
            # messagebox.showinfo("Clipboard", "Credentials copied to clipboard!")

        tk.Button(edit_win, text="Copy All", command=copy_to_clipboard, 
                  bg="#2196F3", fg="white", font=("Arial", 10)).pack(pady=10)
        
        tk.Button(edit_win, text="Save Changes", command=update_save, 
                  bg="#4CAF50", fg="white", font=("Arial", 10, "bold"), width=20).pack(pady=20)

    def delete_entry(self):
        sel = self.tree.selection()
        if not sel: return
        if messagebox.askyesno("Confirm Delete", "Are you sure you want to remove this entry?"):
            item_id = self.tree.item(sel)['values'][0]
            self.cursor.execute("DELETE FROM credentials WHERE id=?", (item_id,))
            self.conn.commit()
            self.refresh_list()

    def clear_screen(self):
        for widget in self.root.winfo_children(): widget.destroy()

    def start_timeout(self):
        """Starts the 5-minute countdown."""
        if self.timeout_id:
            self.root.after_cancel(self.timeout_id)
        self.timeout_id = self.root.after(self.timeout_duration, self.lock_vault, True)

    def reset_timeout(self, event=None):
        """Resets the timer whenever user activity is detected."""
        if self.master_key: # Only track activity if the vault is unlocked
            self.start_timeout()

    def lock_vault(self, timeout=False):
        """Wipes the session key and returns to the login screen."""
        self.master_key = None
        if self.timeout_id:
            self.root.after_cancel(self.timeout_id)
            self.timeout_id = None
        # Unbind activity tracking to save resources while locked
        self.root.unbind_all("<Any-KeyPress>")
        self.root.unbind_all("<Any-ButtonPress>")
        self.root.unbind_all("<Motion>")
        self.login_screen()
        if timeout:
            messagebox.showinfo("Session Timeout", "The vault was locked due to inactivity.")
    
    def reindex_ids(self):
        """Standardizes IDs to be sequential (1, 2, 3...) after deletions."""
        if not messagebox.askyesno("Confirm Cleanup", "This will re-number all IDs sequentially. Proceed?"):
            return

        try:
            # Get all current data
            self.cursor.execute("SELECT username, password, info FROM credentials")
            all_data = self.cursor.fetchall()

            # Clear the table
            self.cursor.execute("DELETE FROM credentials")
            
            # Attempt to reset the SQLite internal counter
            try:
                self.cursor.execute("DELETE FROM sqlite_sequence WHERE name='credentials'")
            except sqlite3.OperationalError:
                # This table doesn't exist yet; it's safe to skip
                pass

            # Re-insert everything
            self.cursor.executemany("INSERT INTO credentials (username, password, info) VALUES (?, ?, ?)", all_data)
            
            self.conn.commit()
            self.refresh_list(self.search_var.get())
            messagebox.showinfo("Success", "IDs have been re-indexed successfully.")
            
        except Exception as e:
            messagebox.showerror("Error", f"Failed to re-index: {str(e)}")

if __name__ == "__main__":
    root = tk.Tk()
    app = PasswordVault(root)
    root.mainloop()