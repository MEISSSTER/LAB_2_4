import tkinter as tk
from tkinter import messagebox, ttk

from password_generator import (
    PasswordPolicyError,
    generate_passphrase,
    generate_password,
)


class PasswordApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Система стойких паролей: Мейстер")
        self.geometry("720x650")
        self.minsize(620, 650)

        self.lower = tk.BooleanVar(value=True)
        self.upper = tk.BooleanVar(value=True)
        self.digits = tk.BooleanVar(value=True)
        self.symbols = tk.BooleanVar(value=True)
        self.exclude_ambiguous = tk.BooleanVar(value=False)
        self.entropy_target = tk.StringVar(value="256")
        self.password_length = tk.StringVar(value="")
        self.word_count = tk.StringVar(value="")
        self.separator = tk.StringVar(value="-")

        self._build_ui()

    def _build_ui(self) -> None:
        container = ttk.Frame(self, padding=24)
        container.pack(fill="both", expand=True)

        ttk.Label(
            container,
            text="Система стойких паролей",
            font=("Segoe UI", 20, "bold"),
        ).pack(anchor="w")
        ttk.Label(
            container,
            text="Фамилия: Мейстер",
            font=("Segoe UI", 11, "bold"),
        ).pack(anchor="w", pady=(6, 0))
        ttk.Label(
            container,
            text="Криптографически стойкая генерация на базе secrets/CSPRNG",
        ).pack(anchor="w", pady=(4, 18))

        tabs = ttk.Notebook(container)
        tabs.pack(fill="x")
        self.tabs = tabs

        password_tab = ttk.Frame(tabs, padding=14)
        passphrase_tab = ttk.Frame(tabs, padding=14)
        tabs.add(password_tab, text="Случайный пароль")
        tabs.add(passphrase_tab, text="Парольная фраза")

        self.password_tab = password_tab
        self.passphrase_tab = passphrase_tab
        self._build_password_settings(password_tab)
        self._build_passphrase_settings(passphrase_tab)

        password_frame = ttk.LabelFrame(container, text="Результат", padding=14)
        password_frame.pack(fill="x", pady=(18, 10))

        self.password_text = tk.Text(
            password_frame,
            height=3,
            width=58,
            wrap="char",
            font=("Consolas", 13),
        )
        self.password_text.pack(fill="x")
        self.password_text.configure(state="disabled")

        self.info_label = ttk.Label(password_frame, text="Нажмите «Сгенерировать»")
        self.info_label.pack(anchor="w", pady=(10, 0))

        buttons = ttk.Frame(container)
        buttons.pack(fill="x", pady=(12, 0))
        ttk.Button(
            buttons,
            text="Копировать",
            command=self.copy_password,
        ).pack(side="right", padx=(8, 0))
        ttk.Button(
            buttons,
            text="Сгенерировать",
            command=self.generate,
        ).pack(side="right")

    def _build_password_settings(self, parent: ttk.Frame) -> None:
        ttk.Checkbutton(parent, text="строчные a-z", variable=self.lower).grid(
            row=0, column=0, padx=8, pady=6, sticky="w"
        )
        ttk.Checkbutton(parent, text="прописные A-Z", variable=self.upper).grid(
            row=0, column=1, padx=8, pady=6, sticky="w"
        )
        ttk.Checkbutton(parent, text="цифры 0-9", variable=self.digits).grid(
            row=1, column=0, padx=8, pady=6, sticky="w"
        )
        ttk.Checkbutton(parent, text="спецсимволы", variable=self.symbols).grid(
            row=1, column=1, padx=8, pady=6, sticky="w"
        )
        ttk.Checkbutton(
            parent,
            text="исключить неоднозначные символы",
            variable=self.exclude_ambiguous,
        ).grid(row=2, column=0, columnspan=2, padx=8, pady=6, sticky="w")

        entropy_row = ttk.Frame(parent)
        entropy_row.grid(row=3, column=0, columnspan=2, sticky="w", pady=(8, 0))
        ttk.Label(entropy_row, text="Минимальная энтропия (бит):").pack(side="left")
        ttk.Entry(
            entropy_row,
            textvariable=self.entropy_target,
            width=10,
        ).pack(side="left", padx=(8, 0))
        ttk.Label(entropy_row, text="Длина символов (пусто — авто):").pack(
            side="left", padx=(16, 0)
        )
        ttk.Entry(
            entropy_row,
            textvariable=self.password_length,
            width=8,
        ).pack(side="left", padx=(8, 0))

    def _build_passphrase_settings(self, parent: ttk.Frame) -> None:
        ttk.Label(parent, text="Количество слов (пусто — авто):").grid(
            row=0, column=0, padx=8, pady=8, sticky="w"
        )
        ttk.Entry(parent, textvariable=self.word_count, width=10).grid(
            row=0, column=1, padx=8, pady=8, sticky="w"
        )
        ttk.Label(parent, text="Разделитель:").grid(
            row=1, column=0, padx=8, pady=8, sticky="w"
        )
        ttk.Entry(parent, textvariable=self.separator, width=10).grid(
            row=1, column=1, padx=8, pady=8, sticky="w"
        )

    def generate(self) -> None:
        try:
            target_entropy = float(self.entropy_target.get().replace(",", "."))
        except (TypeError, ValueError):
            messagebox.showerror("Ошибка", "Введите числовое значение энтропии.")
            return

        try:
            if self.tabs.index(self.tabs.select()) == 0:
                length_text = self.password_length.get().strip()
                length = int(length_text) if length_text else None
                password, entropy, pool_size = generate_password(
                    length=length,
                    target_entropy=target_entropy,
                    lower=self.lower.get(),
                    upper=self.upper.get(),
                    digits=self.digits.get(),
                    symbols=self.symbols.get(),
                    exclude_ambiguous=self.exclude_ambiguous.get(),
                )
                unit = f"{len(password)} символов"
                alphabet = f"{pool_size} символов"
            else:
                count_text = self.word_count.get().strip()
                word_count = int(count_text) if count_text else None
                password, entropy, pool_size = generate_passphrase(
                    word_count=word_count,
                    separator=self.separator.get(),
                    target_entropy=target_entropy,
                )
                unit = f"{len(password.split(self.separator.get()))} слов"
                alphabet = f"{pool_size} слов"
        except ValueError:
            messagebox.showerror("Ошибка", "Длина и количество слов должны быть целыми числами.")
            return
        except PasswordPolicyError as error:
            messagebox.showerror("Ошибка настройки", str(error))
            return

        self.password_text.configure(state="normal")
        self.password_text.delete("1.0", "end")
        self.password_text.insert("1.0", password)
        self.password_text.configure(state="disabled")

        if entropy >= 256:
            strength = "очень высокая"
        elif entropy >= 128:
            strength = "высокая"
        else:
            strength = "недостаточная"
        self.info_label.configure(
            text=(
                f"Длина: {unit}  •  Словарь: {alphabet}  •  "
                f"Энтропия: {entropy:.1f} бит  •  Стойкость: {strength}"
            )
        )

    def copy_password(self) -> None:
        password = self.password_text.get("1.0", "end-1c")
        if not password:
            return
        self.clipboard_clear()
        self.clipboard_append(password)


if __name__ == "__main__":
    app = PasswordApp()
    app.mainloop()
