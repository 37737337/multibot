import os
import sqlite3
import logging
import secrets
import json
import datetime
import io
from pathlib import Path

from cryptography.fernet import Fernet
import pyotp
import qrcode
from telegram import InlineKeyboardButton, InlineKeyboardMarkup, InputFile, Update
from telegram.ext import (
    ApplicationBuilder,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

from dotenv import load_dotenv

load_dotenv()

# --- Configuration ---
DATABASE_PATH = os.getenv("DATABASE_PATH", "cloudbot.sqlite")
KEY_PATH = os.getenv("FERNET_KEY_PATH", "fernet.key")
BOT_TOKEN = os.getenv("BOT_TOKEN")
if not BOT_TOKEN:
    raise RuntimeError("Please set the BOT_TOKEN environment variable.")

logging.basicConfig(
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    level=logging.INFO,
)
logger = logging.getLogger(__name__)

# --- Encryption ---

def load_or_create_key() -> bytes:
    env_key = os.getenv("FERNET_KEY")
    if env_key:
        return env_key.encode()

    key_file = Path(KEY_PATH)
    if key_file.exists():
        return key_file.read_bytes()

    new_key = Fernet.generate_key()
    key_file.write_bytes(new_key)
    return new_key

FERNET_KEY = load_or_create_key()
fernet = Fernet(FERNET_KEY)

# --- Database ---
conn = sqlite3.connect(DATABASE_PATH, check_same_thread=False)
conn.row_factory = sqlite3.Row


def initialize_database() -> None:
    with conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                user_id INTEGER PRIMARY KEY,
                username TEXT,
                totp_secret TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS folders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                parent_id INTEGER,
                owner_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (parent_id) REFERENCES folders(id),
                FOREIGN KEY (owner_id) REFERENCES users(user_id)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                file_id TEXT NOT NULL,
                mime_type TEXT,
                size INTEGER,
                folder_id INTEGER,
                owner_id INTEGER NOT NULL,
                favorite INTEGER DEFAULT 0,
                deleted INTEGER DEFAULT 0,
                deleted_at TEXT,
                created_at TEXT NOT NULL,
                metadata TEXT,
                FOREIGN KEY (folder_id) REFERENCES folders(id),
                FOREIGN KEY (owner_id) REFERENCES users(user_id)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS shares (
                token TEXT PRIMARY KEY,
                file_id INTEGER NOT NULL,
                owner_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (file_id) REFERENCES files(id),
                FOREIGN KEY (owner_id) REFERENCES users(user_id)
            )
            """
        )


initialize_database()


def ensure_database_schema() -> None:
    with conn:
        existing_shares = [row[1] for row in conn.execute("PRAGMA table_info(shares)").fetchall()]
        if "expires_at" not in existing_shares:
            conn.execute("ALTER TABLE shares ADD COLUMN expires_at TEXT")
        if "password" not in existing_shares:
            conn.execute("ALTER TABLE shares ADD COLUMN password TEXT")
        if "protection" not in existing_shares:
            conn.execute("ALTER TABLE shares ADD COLUMN protection TEXT DEFAULT 'none'")
        existing_files = [row[1] for row in conn.execute("PRAGMA table_info(files)").fetchall()]
        if "deleted" not in existing_files:
            conn.execute("ALTER TABLE files ADD COLUMN deleted INTEGER DEFAULT 0")
        if "deleted_at" not in existing_files:
            conn.execute("ALTER TABLE files ADD COLUMN deleted_at TEXT")


ensure_database_schema()

# --- Crypto Helpers ---

def encrypt_text(value: str) -> str:
    return fernet.encrypt(value.encode()).decode()


def decrypt_text(value: str) -> str:
    try:
        return fernet.decrypt(value.encode()).decode()
    except Exception:
        return value

# --- Database Helpers ---

def get_or_create_user(user_id: int, username: str | None) -> None:
    with conn:
        conn.execute(
            "INSERT OR IGNORE INTO users (user_id, username) VALUES (?, ?)"
            , (user_id, username or "unknown")
        )
        if username:
            conn.execute(
                "UPDATE users SET username = ? WHERE user_id = ?"
                , (username, user_id)
            )


def create_folder(name: str, owner_id: int, parent_id: int | None = None) -> int:
    encrypted_name = encrypt_text(name)
    created_at = datetime.datetime.utcnow().isoformat()
    with conn:
        cursor = conn.execute(
            "INSERT INTO folders (name, parent_id, owner_id, created_at) VALUES (?, ?, ?, ?)"
            , (encrypted_name, parent_id, owner_id, created_at)
        )
        return cursor.lastrowid


def get_folder(folder_id: int, owner_id: int) -> sqlite3.Row | None:
    if folder_id == 0:
        return None
    row = conn.execute(
        "SELECT * FROM folders WHERE id = ? AND owner_id = ?",
        (folder_id, owner_id),
    ).fetchone()
    return row


def list_subfolders(owner_id: int, parent_id: int | None) -> list[sqlite3.Row]:
    rows = conn.execute(
        "SELECT * FROM folders WHERE owner_id = ? AND parent_id IS ? ORDER BY created_at DESC",
        (owner_id, parent_id),
    ).fetchall()
    return rows


def list_files(owner_id: int, folder_id: int | None) -> list[sqlite3.Row]:
    rows = conn.execute(
        "SELECT * FROM files WHERE owner_id = ? AND folder_id IS ? AND deleted = 0 ORDER BY created_at DESC",
        (owner_id, folder_id),
    ).fetchall()
    return rows


def save_file(name: str, file_id: str, owner_id: int, folder_id: int | None, mime_type: str | None, size: int | None, metadata: dict) -> int:
    encrypted_name = encrypt_text(name)
    created_at = datetime.datetime.utcnow().isoformat()
    with conn:
        cursor = conn.execute(
            "INSERT INTO files (name, file_id, mime_type, size, folder_id, owner_id, created_at, metadata) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
            , (encrypted_name, file_id, mime_type, size, folder_id, owner_id, created_at, json.dumps(metadata, ensure_ascii=False))
        )
        return cursor.lastrowid


def create_text_file(name: str, owner_id: int, folder_id: int | None, content: str = "") -> int:
    text_id = f"text:{secrets.token_urlsafe(12)}"
    return save_file(
        name,
        text_id,
        owner_id,
        folder_id,
        "text/plain",
        len(content.encode("utf-8")),
        {"text_content": content}
    )


def get_file(file_id: int, owner_id: int) -> sqlite3.Row | None:
    row = conn.execute(
        "SELECT * FROM files WHERE id = ? AND owner_id = ? AND deleted = 0",
        (file_id, owner_id),
    ).fetchone()
    return row


def find_folder_by_name(owner_id: int, parent_id: int | None, name: str) -> sqlite3.Row | None:
    lowered = name.strip().lower()
    for row in list_subfolders(owner_id, parent_id):
        if decrypt_text(row["name"]).strip().lower() == lowered:
            return row
    return None


def find_file_by_name(owner_id: int, folder_id: int | None, name: str) -> sqlite3.Row | None:
    lowered = name.strip().lower()
    for row in list_files(owner_id, folder_id):
        if decrypt_text(row["name"]).strip().lower() == lowered:
            return row
    return None


def delete_file_by_id(file_id: int, owner_id: int) -> bool:
    file_row = get_file(file_id, owner_id)
    if not file_row:
        return False
    with conn:
        conn.execute("DELETE FROM shares WHERE file_id = ?", (file_id,))
        conn.execute("DELETE FROM files WHERE id = ? AND owner_id = ?", (file_id, owner_id))
    return True


def trash_file_by_id(file_id: int, owner_id: int) -> bool:
    row = conn.execute(
        "SELECT * FROM files WHERE id = ? AND owner_id = ? AND deleted = 0",
        (file_id, owner_id),
    ).fetchone()
    if not row:
        return False
    with conn:
        conn.execute(
            "UPDATE files SET deleted = 1, deleted_at = ? WHERE id = ? AND owner_id = ?",
            (datetime.datetime.utcnow().isoformat(), file_id, owner_id),
        )
    return True


def restore_file_by_name(owner_id: int, name: str) -> bool:
    lowered = name.strip().lower()
    row = conn.execute("SELECT * FROM files WHERE owner_id = ? AND deleted = 1", (owner_id,)).fetchall()
    for file_row in row:
        if decrypt_text(file_row["name"]).strip().lower() == lowered:
            with conn:
                conn.execute(
                    "UPDATE files SET deleted = 0, deleted_at = NULL WHERE id = ? AND owner_id = ?",
                    (file_row["id"], owner_id),
                )
            return True
    return False


def list_trash_files(owner_id: int) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM files WHERE owner_id = ? AND deleted = 1 ORDER BY deleted_at DESC",
        (owner_id,),
    ).fetchall()


def copy_file_to_folder(
    file_row: sqlite3.Row,
    owner_id: int,
    folder_id: int | None
) -> int:

    return save_file(
        decrypt_text(file_row["name"]),
        file_row["file_id"],
        owner_id,
        folder_id,
        file_row["mime_type"],
        file_row["size"],
        json.loads(file_row["metadata"] or "{}"),
    )

def delete_folder_recursive(
    folder_id: int,
    owner_id: int
) -> bool:

    folder = get_folder(
        folder_id,
        owner_id
    )

    if not folder:
        return False

    # DELETE FILES

    for file_row in list_files(
        owner_id,
        folder_id
    ):

        delete_file_by_id(
            file_row["id"],
            owner_id
        )

    # DELETE SUBFOLDERS

    for subfolder in list_subfolders(
        owner_id,
        folder_id
    ):

        delete_folder_recursive(
            subfolder["id"],
            owner_id
        )

    # DELETE FOLDER

    with conn:

        conn.execute(
            """
            DELETE FROM folders
            WHERE id = ?
            AND owner_id = ?
            """,
            (
                folder_id,
                owner_id
            )
        )

    return True


def resolve_folder_path(owner_id: int, start_folder_id: int, path: str) -> int | None:
    if not path:
        return start_folder_id
    segments = [segment.strip() for segment in path.replace('\\', '/').split('/') if segment.strip()]
    current_id = 0 if path.startswith('/') else start_folder_id
    if current_id != 0 and current_id is not None and not get_folder(current_id, owner_id):
        return None

    for segment in segments:
        if segment == '.':
            continue
        if segment == '..':
            parent = get_folder(current_id, owner_id)
            current_id = parent["parent_id"] or 0 if parent else 0
            continue
        next_folder = find_folder_by_name(owner_id, None if current_id == 0 else current_id, segment)
        if not next_folder:
            return None
        current_id = next_folder["id"]
    return current_id


def current_folder_path(folder_id: int, owner_id: int) -> str:
    if folder_id == 0:
        return "/"
    parts = []
    current = folder_id
    while current and current != 0:
        folder = get_folder(current, owner_id)
        if not folder:
            break
        parts.append(pretty_name(folder))
        current = folder["parent_id"] or 0
    return "/" + "/".join(reversed(parts)) if parts else "/"


def toggle_favorite(file_id: int, owner_id: int) -> bool:
    row = get_file(file_id, owner_id)
    if not row:
        return False
    new_value = 0 if row["favorite"] else 1
    with conn:
        conn.execute(
            "UPDATE files SET favorite = ? WHERE id = ? AND owner_id = ?",
            (new_value, file_id, owner_id),
        )
    return bool(new_value)


def all_favorites(owner_id: int) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM files WHERE owner_id = ? AND favorite = 1 ORDER BY created_at DESC",
        (owner_id,),
    ).fetchall()


def count_files(owner_id: int) -> int:
    result = conn.execute(
        "SELECT COUNT(*) FROM files WHERE owner_id = ?",
        (owner_id,),
    ).fetchone()
    return result[0] if result else 0


def count_folders(owner_id: int) -> int:
    result = conn.execute(
        "SELECT COUNT(*) FROM folders WHERE owner_id = ?",
        (owner_id,),
    ).fetchone()
    return result[0] if result else 0


def search_items(owner_id: int, query: str) -> tuple[list[sqlite3.Row], list[sqlite3.Row]]:
    query = query.lower()
    folders = []
    files = []
    for row in conn.execute("SELECT * FROM folders WHERE owner_id = ?", (owner_id,)).fetchall():
        name = decrypt_text(row["name"]).lower()
        if query in name:
            folders.append(row)
    for row in conn.execute("SELECT * FROM files WHERE owner_id = ?", (owner_id,)).fetchall():
        name = decrypt_text(row["name"]).lower()
        if query in name:
            files.append(row)
    return folders, files


def create_share_link(file_id: int, owner_id: int, expires_at: str | None = None, password: str | None = None, protection: str = "none") -> str | None:
    file_row = get_file(file_id, owner_id)
    if not file_row:
        return None
    token = secrets.token_urlsafe(16)
    created_at = datetime.datetime.utcnow().isoformat()
    with conn:
        conn.execute(
            "INSERT INTO shares (token, file_id, owner_id, created_at, expires_at, password, protection) VALUES (?, ?, ?, ?, ?, ?, ?)"
            , (token, file_id, owner_id, created_at, expires_at, password, protection)
        )
    return token


async def get_bot_username(context: ContextTypes.DEFAULT_TYPE) -> str:
    try:
        bot = await context.bot.get_me()
        return bot.username or "your_bot_username"
    except Exception:
        return os.getenv("BOT_USERNAME") or "your_bot_username"


def get_shared_file(token: str) -> sqlite3.Row | None:
    share_row = conn.execute(
        "SELECT * FROM shares WHERE token = ?",
        (token,),
    ).fetchone()
    if not share_row:
        return None
    if share_row["expires_at"]:
        try:
            if datetime.datetime.fromisoformat(share_row["expires_at"]) < datetime.datetime.utcnow():
                return None
        except ValueError:
            pass
    return get_file(share_row["file_id"], share_row["owner_id"])
    share_row = conn.execute(
        "SELECT * FROM shares WHERE token = ?",
        (token,),
    ).fetchone()
    if not share_row:
        return None
    return get_file(share_row["file_id"], share_row["owner_id"])


def get_totp_secret(owner_id: int) -> str | None:
    row = conn.execute(
        "SELECT totp_secret FROM users WHERE user_id = ?",
        (owner_id,),
    ).fetchone()
    return row["totp_secret"] if row else None


def set_totp_secret(owner_id: int, secret: str) -> None:
    with conn:
        conn.execute(
            "UPDATE users SET totp_secret = ? WHERE user_id = ?",
            (secret, owner_id),
        )

# --- UI Helpers ---

def pretty_name(row: sqlite3.Row) -> str:
    return decrypt_text(row["name"])


def format_folder_line(row: sqlite3.Row) -> str:
    return f"📁 {pretty_name(row)}"


def format_file_line(row: sqlite3.Row) -> str:
    favorite = "⭐ " if row["favorite"] else ""
    return f"{favorite}📄 {pretty_name(row)}"


def build_folder_keyboard(folder_id: int, owner_id: int) -> InlineKeyboardMarkup:
    keyboard = []
    folders = list_subfolders(owner_id, None if folder_id == 0 else folder_id)
    files = list_files(owner_id, None if folder_id == 0 else folder_id)

    for row in folders:
        keyboard.append([
            InlineKeyboardButton(format_folder_line(row), callback_data=f"open_folder|{row['id']}")
        ])
    for row in files:
        keyboard.append([
            InlineKeyboardButton(format_file_line(row), callback_data=f"open_file|{row['id']}")
        ])

    keyboard.append([
        InlineKeyboardButton("📤 Upload", callback_data="upload_prompt"),
        InlineKeyboardButton("📁 Folder", callback_data="create_folder_prompt"),
    ])
    keyboard.append([
        InlineKeyboardButton("🔍 Search", callback_data="search_prompt"),
        InlineKeyboardButton("⭐ Favorites", callback_data="view_favorites"),
    ])
    keyboard.append([
        InlineKeyboardButton("⚙️ Settings", callback_data="settings"),
        InlineKeyboardButton("📎 Share", callback_data="share_prompt"),
    ])

    if folder_id != 0:
        folder = get_folder(folder_id, owner_id)
        parent_id = folder["parent_id"] if folder else None
        keyboard.append([
            InlineKeyboardButton("⬅️ Назад", callback_data=f"open_folder|{parent_id or 0}"),
            InlineKeyboardButton("🗑️ Удалить папку", callback_data=f"delete_folder|{folder_id}")
        ])

    return InlineKeyboardMarkup(keyboard)


def build_back_keyboard(folder_id: int, owner_id: int) -> InlineKeyboardMarkup:
    parent_id = 0
    if folder_id != 0:
        folder = get_folder(folder_id, owner_id)
        parent_id = folder["parent_id"] or 0
    return InlineKeyboardMarkup([
        [InlineKeyboardButton("⬅️ Назад в облако", callback_data=f"open_folder|{parent_id}")]
    ])


def current_folder_name(folder_id: int, owner_id: int) -> str:
    if folder_id == 0:
        return "Корень"
    folder = get_folder(folder_id, owner_id)
    return pretty_name(folder) if folder else "Корень"

# --- Bot Handlers ---

async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if not user:
        return
    get_or_create_user(user.id, user.username)
    context.user_data["current_folder"] = 0
    
    if "last_menu_message_id" in context.user_data:
        try:
            await context.bot.delete_message(chat_id=update.effective_chat.id, message_id=context.user_data["last_menu_message_id"])
        except Exception:
            pass
        del context.user_data["last_menu_message_id"]

    args = context.args
    if args and args[0].startswith("share_"):
        token = args[0][6:]
        share_row = conn.execute("SELECT * FROM shares WHERE token = ?", (token,)).fetchone()
        shared_file = get_shared_file(token)
        if shared_file and share_row:
            protection = share_row["protection"] or "none"
            context.user_data["pending_share_token"] = token
            if protection == "password":
                await update.message.reply_text(
                    "Ссылка защищена паролем. Отправьте пароль текстом, чтобы получить доступ к файлу."
                )
                return
            if protection == "2fa":
                await update.message.reply_text(
                    "Ссылка защищена 2FA кодом. Отправьте код текстом или используйте /sharecode <код>."
                )
                return
            await send_shared_file(update, context, shared_file)
            context.user_data.pop("pending_share_token", None)
            return
        await update.message.reply_text("Ссылка недействительна или файл не найден.")
        return

    await update.message.reply_text(
        "Добро пожаловать в облако ☁️\nОтправь файл, чтобы загрузить его в текущую папку, или используй меню ниже.",
        reply_markup=build_folder_keyboard(0, user.id),
    )


async def send_shared_file(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    file_row: sqlite3.Row
) -> None:

    caption = (
        f"Файл из общей ссылки: "
        f"{pretty_name(file_row)}"
    )

    file_id = file_row["file_id"]
    mime = file_row["mime_type"] or ""

    try:

        # ==========================================
        # TEXT FILE
        # ==========================================

        if file_id.startswith("text:"):

            metadata = json.loads(
                file_row["metadata"] or "{}"
            )

            content = metadata.get(
                "text_content",
                ""
            )

            buffer = io.BytesIO(
                content.encode("utf-8")
            )

            buffer.name = pretty_name(
                file_row
            )

            buffer.seek(0)

            await context.bot.send_document(
                chat_id=update.effective_chat.id,
                document=InputFile(
                    buffer,
                    filename=pretty_name(
                        file_row
                    )
                ),
                caption=caption,
            )

            return

        # ==========================================
        # PHOTO
        # ==========================================

        if mime.startswith("image/"):

            await context.bot.send_photo(
                chat_id=update.effective_chat.id,
                photo=file_id,
                caption=caption,
            )

            return

        # ==========================================
        # VIDEO
        # ==========================================

        if mime.startswith("video/"):

            await context.bot.send_video(
                chat_id=update.effective_chat.id,
                video=file_id,
                caption=caption,
            )

            return

        # ==========================================
        # AUDIO
        # ==========================================

        if mime.startswith("audio/"):

            await context.bot.send_audio(
                chat_id=update.effective_chat.id,
                audio=file_id,
                caption=caption,
            )

            return

        # ==========================================
        # VOICE
        # ==========================================

        if mime == "audio/ogg":

            await context.bot.send_voice(
                chat_id=update.effective_chat.id,
                voice=file_id,
                caption=caption,
            )

            return

        # ==========================================
        # DEFAULT DOCUMENT
        # ==========================================

        await context.bot.send_document(
            chat_id=update.effective_chat.id,
            document=file_id,
            caption=caption,
        )

    except Exception as e:

        await update.message.reply_text(
            f"Ошибка отправки:\n{e}"
        )


async def folder_view(update: Update, context: ContextTypes.DEFAULT_TYPE, folder_id: int) -> None:
    user = update.effective_user
    if not user:
        return
    context.user_data["current_folder"] = folder_id
    text = f"Путь: {current_folder_path(folder_id, user.id)}\nОтправь файл, чтобы загрузить его сюда. Используй кнопки для управления папками и файлами."
    if folder_id != 0:
        parent = get_folder(folder_id, user.id)
        if parent is None:
            if update.callback_query:
                await update.callback_query.answer("Папка не найдена.")
            return
    reply_markup = build_folder_keyboard(folder_id, user.id)

    if update.callback_query:
        await update.callback_query.edit_message_text(text=text, reply_markup=reply_markup)
    else:
        last_menu_id = context.user_data.get("last_menu_message_id")
        if last_menu_id:
            try:
                await context.bot.edit_message_text(text=text, chat_id=update.effective_chat.id, message_id=last_menu_id, reply_markup=reply_markup)
                return
            except Exception:
                pass
        message = await update.message.reply_text(text, reply_markup=reply_markup)
        context.user_data["last_menu_message_id"] = message.message_id


async def open_folder_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    await query.answer()
    _, folder_id = query.data.split("|", 1)
    folder_id = int(folder_id)
    await folder_view(update, context, folder_id)


async def open_file_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    user = update.effective_user
    if not user:
        return
    await query.answer()
    _, file_id = query.data.split("|", 1)
    file_id = int(file_id)
    file_row = get_file(file_id, user.id)
    if not file_row:
        await query.edit_message_text("Файл не найден или у вас нет доступа.")
        return

    name = pretty_name(file_row)
    metadata = json.loads(file_row["metadata"] or "{}")
    buttons = [
        [InlineKeyboardButton("⬇️ Скачать", callback_data=f"download_file|{file_id}"), InlineKeyboardButton("⭐ Избранное", callback_data=f"toggle_favorite|{file_id}")],
        [InlineKeyboardButton("🔗 Ссылка", callback_data=f"share_file|{file_id}"), InlineKeyboardButton("🗑️ Удалить файл", callback_data=f"delete_file|{file_id}")],
        [InlineKeyboardButton("⬅️ Назад", callback_data=f"open_folder|{file_row['folder_id'] or 0}")],
    ]
    caption = f"📄 {name}\nТип: {file_row['mime_type'] or 'неизвестно'}\nРазмер: {file_row['size'] or 'неизвестно'} bytes"
    if update.callback_query:
        await query.edit_message_text(caption, reply_markup=InlineKeyboardMarkup(buttons))
    else:
        await update.message.reply_text(caption, reply_markup=InlineKeyboardMarkup(buttons))


async def download_file_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    user = update.effective_user
    if not user:
        return
    await query.answer()
    _, file_id = query.data.split("|", 1)
    file_id = int(file_id)
    file_row = get_file(file_id, user.id)
    if not file_row:
        await query.edit_message_text("Файл не найден или у вас нет доступа.")
        return

    caption = f"Отправка файла: {pretty_name(file_row)}"
    if file_row["file_id"].startswith("text:"):
        metadata = json.loads(file_row["metadata"] or "{}")
        content = metadata.get("text_content", "")
        buffer = io.BytesIO(content.encode("utf-8"))
        buffer.name = pretty_name(file_row)
        buffer.seek(0)
        await context.bot.send_document(
            chat_id=update.effective_chat.id,
            document=InputFile(buffer, filename=pretty_name(file_row)),
            caption=caption,
        )
    elif file_row["mime_type"] and file_row["mime_type"].startswith("image/"):
        await context.bot.send_photo(chat_id=update.effective_chat.id, photo=file_row["file_id"], caption=caption)
    else:
        await context.bot.send_document(chat_id=update.effective_chat.id, document=file_row["file_id"], caption=caption)


async def toggle_favorite_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    user = update.effective_user
    if not user:
        return
    await query.answer()
    _, file_id = query.data.split("|", 1)
    file_id = int(file_id)
    status = toggle_favorite(file_id, user.id)
    text = "Добавлено в избранное ⭐" if status else "Удалено из избранного"
    await query.edit_message_text(text)


async def share_file_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    user = update.effective_user
    if not user:
        return
    await query.answer()
    _, file_id = query.data.split("|", 1)
    file_id = int(file_id)
    file_row = get_file(file_id, user.id)
    if not file_row:
        await query.edit_message_text("Файл не найден или недоступен.")
        return
    buttons = [
        [InlineKeyboardButton("1 час", callback_data=f"share_with_expiry|{file_id}|3600"), InlineKeyboardButton("1 день", callback_data=f"share_with_expiry|{file_id}|86400")],
        [InlineKeyboardButton("7 дней", callback_data=f"share_with_expiry|{file_id}|604800"), InlineKeyboardButton("Без ограничения", callback_data=f"share_with_expiry|{file_id}|0")],
        [InlineKeyboardButton("⬅️ Назад", callback_data=f"open_folder|{file_row['folder_id'] or 0}")],
    ]
    await query.edit_message_text("Выберите срок действия ссылки:", reply_markup=InlineKeyboardMarkup(buttons))


async def share_with_expiry_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    user = update.effective_user
    if not user:
        return
    await query.answer()
    _, file_id, ttl = query.data.split("|", 2)
    file_id = int(file_id)
    ttl = int(ttl)
    file_row = get_file(file_id, user.id)
    if not file_row:
        await query.edit_message_text("Файл не найден.")
        return
    context.user_data["share_file_id"] = file_id
    context.user_data["share_ttl"] = ttl
    buttons = [
        [InlineKeyboardButton("🔓 Без защиты", callback_data=f"share_protection|{file_id}|{ttl}|none")],
        [InlineKeyboardButton("🔑 Пароль", callback_data=f"share_protection|{file_id}|{ttl}|password")],
        [InlineKeyboardButton("🔐 2FA код", callback_data=f"share_protection|{file_id}|{ttl}|2fa")],
        [InlineKeyboardButton("⬅️ Назад", callback_data=f"open_file|{file_id}")],
    ]
    await query.edit_message_text("Выберите тип защиты ссылки:", reply_markup=InlineKeyboardMarkup(buttons))


async def share_protection_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    user = update.effective_user
    if not user:
        return
    await query.answer()
    parts = query.data.split("|", 3)
    file_id = int(parts[1])
    ttl = int(parts[2])
    protection = parts[3]
    file_row = get_file(file_id, user.id)
    if not file_row:
        await query.edit_message_text("Файл не найден.")
        return
    expires_at = None
    if ttl > 0:
        expires_at = (datetime.datetime.utcnow() + datetime.timedelta(seconds=ttl)).isoformat()
    password = None
    if protection == "password":
        await query.edit_message_text("Отправьте желаемый пароль (ответьте на это сообщение текстом).")
        context.user_data["pending_share_file_id"] = file_id
        context.user_data["pending_share_expires_at"] = expires_at
        context.user_data["pending_share_protection"] = "password"
        return
    elif protection == "2fa":
        await query.edit_message_text("Ссылка будет защищена вашим 2FA кодом. Пользователь должен ввести код текстом или /sharecode <код>.")
    else:
        await query.edit_message_text("Ссылка создана без защиты.")
    token = create_share_link(file_id, user.id, expires_at=expires_at, password=password, protection=protection)
    if not token:
        await query.edit_message_text("Не удалось создать ссылку.")
        return
    bot_username = await get_bot_username(context)
    link = f"https://t.me/{bot_username}?start=share_{token}"
    protection_name = {"none": "без защиты", "password": "с паролем", "2fa": "с 2FA"}.get(protection, "")
    duration_name = {3600: "1 час", 86400: "1 день", 604800: "7 дней", 0: "без ограничения"}.get(ttl, "срок")
    await query.edit_message_text(f"Ссылка ({protection_name}, {duration_name}):\n{link}")


async def create_folder_prompt_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    if not query:
        return
    await query.answer()
    await query.edit_message_text("Используйте команду /mkdir <имя папки> для создания новой папки в текущем каталоге.")


async def delete_file_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    user = update.effective_user
    if not user:
        return
    await query.answer()
    _, file_id = query.data.split("|", 1)
    file_id = int(file_id)
    file_row = get_file(file_id, user.id)
    if not file_row:
        await query.edit_message_text("Файл не найден или у вас нет доступа.")
        return
    folder_id = file_row["folder_id"] or 0
    delete_file_by_id(file_id, user.id)
    await query.edit_message_text(f"Файл '{pretty_name(file_row)}' удалён.", reply_markup=build_folder_keyboard(folder_id, user.id))


async def delete_folder_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    user = update.effective_user
    if not user:
        return
    await query.answer()
    _, folder_id = query.data.split("|", 1)
    folder_id = int(folder_id)
    folder = get_folder(folder_id, user.id)
    if not folder:
        await query.edit_message_text("Папка не найдена или у вас нет доступа.")
        return
    parent_id = folder["parent_id"] or 0
    deleted_name = current_folder_path(folder_id, user.id)
    delete_folder_recursive(folder_id, user.id)
    await query.edit_message_text(f"Папка '{deleted_name}' и её содержимое удалены.", reply_markup=build_folder_keyboard(parent_id, user.id))


async def view_favorites_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    user = update.effective_user
    if not user:
        return
    await query.answer()
    favorites = all_favorites(user.id)
    if not favorites:
        await query.edit_message_text("У вас пока нет избранных файлов.", reply_markup=build_back_keyboard(context.user_data.get("current_folder", 0), user.id))
        return
    keyboard = [[InlineKeyboardButton(format_file_line(row), callback_data=f"open_file|{row['id']}")] for row in favorites]
    keyboard.append([InlineKeyboardButton("⬅️ Назад", callback_data=f"open_folder|{context.user_data.get('current_folder', 0)}")])
    await query.edit_message_text("⭐ Ваши избранные файлы:", reply_markup=InlineKeyboardMarkup(keyboard))


async def settings_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    user = update.effective_user
    if not user:
        return
    await query.answer()
    secret = get_totp_secret(user.id)
    status = "Включена" if secret else "Не настроена"
    text = (
        f"⚙️ Настройки\n"
        f"2FA: {status}\n"
        f"Всего файлов: {count_files(user.id)}\n"
        f"Всего папок: {count_folders(user.id)}\n\n"
        "Используйте /setup2fa для установки 2FA и /stats для статистики."
    )
    keyboard = InlineKeyboardMarkup([
        [InlineKeyboardButton("Установить 2FA", callback_data="setup_2fa")],
        [InlineKeyboardButton("⬅️ Назад", callback_data=f"open_folder|{context.user_data.get('current_folder', 0)}")],
    ])
    await query.edit_message_text(text, reply_markup=keyboard)


async def setup_2fa_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    user = update.effective_user
    if not user:
        return
    await query.answer()
    secret = get_totp_secret(user.id)
    if not secret:
        secret = pyotp.random_base32()
        set_totp_secret(user.id, secret)
    totp = pyotp.TOTP(secret)
    uri = totp.provisioning_uri(name=str(user.id), issuer_name="CloudBot ☁️")
    image = qrcode.make(uri)
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    buffer.seek(0)
    await context.bot.send_photo(chat_id=update.effective_chat.id, photo=buffer, caption="Сканируйте QR-код в вашем Authenticator приложении и используйте /verify2fa <код>.")


async def verify_2fa(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if not user:
        return
    args = context.args
    if not args:
        await update.message.reply_text("Используйте /verify2fa <код>.")
        return
    code = args[0].strip()
    secret = get_totp_secret(user.id)
    if not secret:
        await update.message.reply_text("2FA не настроена. Сначала используйте /setup2fa.")
        return
    totp = pyotp.TOTP(secret)
    if totp.verify(code, valid_window=1):
        await update.message.reply_text("✅ 2FA успешно подтверждена.")
    else:
        await update.message.reply_text("❌ Код неверный или истек.")


async def stats_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if not user:
        return
    await update.message.reply_text(
        f"📊 Статистика:\nФайлов: {count_files(user.id)}\nПапок: {count_folders(user.id)}"
    )


async def settings_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if not user:
        return
    secret = get_totp_secret(user.id)
    status = "Включена" if secret else "Не настроена"
    text = (
        f"⚙️ Настройки\n"
        f"2FA: {status}\n"
        f"Всего файлов: {count_files(user.id)}\n"
        f"Всего папок: {count_folders(user.id)}\n\n"
        "Используйте /setup2fa для установки 2FA и /stats для статистики."
    )
    keyboard = InlineKeyboardMarkup([
        [InlineKeyboardButton("Установить 2FA", callback_data="setup_2fa")],
        [InlineKeyboardButton("⬅️ Назад", callback_data=f"open_folder|{context.user_data.get('current_folder', 0)}")],
    ])
    await update.message.reply_text(text, reply_markup=keyboard)


async def favorites_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if not user:
        return
    favorites = all_favorites(user.id)
    if not favorites:
        await update.message.reply_text("У вас пока нет избранных файлов.")
        return
    keyboard = [[InlineKeyboardButton(format_file_line(row), callback_data=f"open_file|{row['id']}")] for row in favorites]
    keyboard.append([InlineKeyboardButton("⬅️ Назад", callback_data=f"open_folder|{context.user_data.get('current_folder', 0)}")])
    await update.message.reply_text("⭐ Ваши избранные файлы:", reply_markup=InlineKeyboardMarkup(keyboard))


async def share_command(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE
) -> None:

    user = update.effective_user

    if not user:
        return

    if not context.args:

        await update.message.reply_text(
            "Использование: /share <имя файла> [1h|1d|7d|0]"
        )

        return

    duration = 86400

    if (
        len(context.args) > 1
        and context.args[-1].lower()
        in {"1h", "1d", "7d", "0"}
    ):

        unit = context.args[-1].lower()

        duration = {
            "1h": 3600,
            "1d": 86400,
            "7d": 604800,
            "0": 0,
        }[unit]

        name = " ".join(
            context.args[:-1]
        ).strip()

    else:

        name = " ".join(
            context.args
        ).strip()

    folder_id = context.user_data.get(
        "current_folder",
        0
    )

    file_row = find_file_by_name(
        user.id,
        None if folder_id == 0 else folder_id,
        name
    )

    if not file_row:

        await update.message.reply_text(
            "Файл не найден в текущей папке."
        )

        return

    expires_at = None

    if duration != 0:

        expires_at = (
            datetime.datetime.utcnow()
            + datetime.timedelta(
                seconds=duration
            )
        ).isoformat()

    token = create_share_link(
        file_row["id"],
        user.id,
        expires_at=expires_at
    )

    if not token:

        await update.message.reply_text(
            "Не удалось создать ссылку."
        )

        return

    bot_username = await get_bot_username(
        context
    )

    link = (
        f"https://t.me/"
        f"{bot_username}"
        f"?start=share_{token}"
    )

    await update.message.reply_text(
        f"Ссылка для доступа:\n{link}"
    )


async def sharelink_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if not user:
        return
    if not context.args:
        await update.message.reply_text(
            "Использование: /sharelink <имя файла> [1h|1d|7d|0] [none|password|2fa]"
        )
        return
    protection = "none"
    duration = 86400
    args = list(context.args)
    if args and args[-1].lower() in {"none", "password", "2fa"}:
        protection = args.pop().lower()
    if args and args[-1].lower() in {"1h", "1d", "7d", "0"}:
        unit = args.pop().lower()
        duration = {"1h": 3600, "1d": 86400, "7d": 604800, "0": 0}[unit]
    name = " ".join(args).strip()
    if not name:
        await update.message.reply_text("Укажите имя файла для создания ссылки.")
        return
    folder_id = context.user_data.get("current_folder", 0)
    file_row = find_file_by_name(user.id, None if folder_id == 0 else folder_id, name)
    if not file_row:
        await update.message.reply_text("Файл не найден в текущей папке.")
        return
    expires_at = None if duration == 0 else (datetime.datetime.utcnow() + datetime.timedelta(seconds=duration)).isoformat()
    if protection == "password":
        context.user_data["pending_share_file_id"] = file_row["id"]
        context.user_data["pending_share_expires_at"] = expires_at
        context.user_data["pending_share_protection"] = "password"
        await update.message.reply_text("Отправьте пароль текстом, чтобы создать защищённую ссылку.")
        return
    token = create_share_link(file_row["id"], user.id, expires_at=expires_at, protection=protection)
    if not token:
        await update.message.reply_text("Не удалось создать ссылку.")
        return
    bot_username = await get_bot_username(context)
    link = f"https://t.me/{bot_username}?start=share_{token}"
    protection_name = {"none": "без защиты", "password": "с паролем", "2fa": "с 2FA"}.get(protection, "без защиты")
    duration_name = {3600: "1 час", 86400: "1 день", 604800: "7 дней", 0: "без ограничения"}.get(duration, "срок")
    await update.message.reply_text(f"Ссылка ({protection_name}, {duration_name}):\n{link}")


async def sharecode_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if not user:
        return
    if not context.args:
        await update.message.reply_text("Использование: /sharecode <код>")
        return
    token = context.user_data.get("pending_share_token")
    if not token:
        await update.message.reply_text("Нет активной ссылки для подтверждения.")
        return
    code = context.args[0].strip()
    share_row = conn.execute("SELECT * FROM shares WHERE token = ?", (token,)).fetchone()
    if not share_row:
        await update.message.reply_text("Ссылка недействительна или истекла.")
        return
    if share_row["protection"] == "password":
        if code != share_row["password"]:
            await update.message.reply_text("Неверный пароль.")
            return
    elif share_row["protection"] == "2fa":
        secret = get_totp_secret(share_row["owner_id"])
        if not secret:
            await update.message.reply_text("Владелец ссылки не настроил 2FA.")
            return
        totp = pyotp.TOTP(secret)
        if not totp.verify(code, valid_window=1):
            await update.message.reply_text("Неверный код 2FA.")
            return
    else:
        await update.message.reply_text("Эта ссылка не требует кода. Просто откройте её снова.")
        return
    file_row = get_file(share_row["file_id"], share_row["owner_id"])
    if not file_row:
        await update.message.reply_text("Файл недоступен.")
        return
    await send_shared_file(update, context, file_row)
    context.user_data.pop("pending_share_token", None)


async def setup_2fa_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if not user:
        return
    secret = get_totp_secret(user.id)
    if not secret:
        secret = pyotp.random_base32()
        set_totp_secret(user.id, secret)
    totp = pyotp.TOTP(secret)
    uri = totp.provisioning_uri(name=str(user.id), issuer_name="CloudBot ☁️")
    image = qrcode.make(uri)
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    buffer.seek(0)
    await context.bot.send_photo(chat_id=update.effective_chat.id, photo=buffer, caption="Сканируйте QR-код в вашем Authenticator приложении и используйте /verify2fa <код>.")


async def cd_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if not user:
        return
    if not context.args:
        await update.message.reply_text("Использование: /cd <путь>. Например: /cd папка/подпапка или /cd ..")
        return
    path = " ".join(context.args).strip()
    current_folder = context.user_data.get("current_folder", 0)
    target_folder_id = resolve_folder_path(user.id, current_folder, path)
    if target_folder_id is None:
        await update.message.reply_text("Путь не найден. Проверьте имя папки и попробуйте снова.")
        return
    await folder_view(update, context, target_folder_id)


async def pwd_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if not user:
        return
    folder_id = context.user_data.get("current_folder", 0)
    await update.message.reply_text(f"Текущая папка: {current_folder_path(folder_id, user.id)}")


async def ls_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    folder_id = context.user_data.get("current_folder", 0)
    await folder_view(update, context, folder_id)


async def rm_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if not user:
        return
    if not context.args:
        await update.message.reply_text("Использование: /rm <имя файла>")
        return
    filename = " ".join(context.args).strip()
    folder_id = context.user_data.get("current_folder", 0)
    file_row = find_file_by_name(user.id, None if folder_id == 0 else folder_id, filename)
    if not file_row:
        await update.message.reply_text("Файл не найден в текущей папке.")
        return
    delete_file_by_id(file_row["id"], user.id)
    await update.message.reply_text(f"Файл '{filename}' удалён из {current_folder_path(folder_id, user.id)}.")


async def rmdir_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if not user:
        return
    if not context.args:
        await update.message.reply_text("Использование: /rmdir <путь к папке>")
        return
    path = " ".join(context.args).strip()
    current_folder = context.user_data.get("current_folder", 0)
    target_folder_id = resolve_folder_path(user.id, current_folder, path)
    if target_folder_id is None or target_folder_id == 0:
        await update.message.reply_text("Папка не найдена или нельзя удалить корень.")
        return
    deleted_path = current_folder_path(target_folder_id, user.id)
    parent_id = get_folder(target_folder_id, user.id)["parent_id"] or 0
    delete_folder_recursive(target_folder_id, user.id)
    await update.message.reply_text(f"Папка '{deleted_path}' и её содержимое удалены.")


async def mkdir_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if not user:
        return
    if not context.args:
        await update.message.reply_text("Использование: /mkdir <имя папки>")
        return
    name = " ".join(context.args).strip()
    folder_id = context.user_data.get("current_folder", 0)
    create_folder(name, user.id, None if folder_id == 0 else folder_id)
    await update.message.reply_text(f"Папка '{name}' создана.")


async def touch_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if not user:
        return
    if not context.args:
        await update.message.reply_text("Использование: /touch <имя_файла> [путь_до_папки]")
        return
    current_folder = context.user_data.get("current_folder", 0)
    target_folder_path = None
    filename = " ".join(context.args).strip()
    if len(context.args) > 1 and ("/" in context.args[-1] or context.args[-1] == ".." or context.args[-1].startswith(".")):
        target_folder_path = context.args[-1]
        filename = " ".join(context.args[:-1]).strip()
    target_folder_id = current_folder if not target_folder_path else resolve_folder_path(user.id, current_folder, target_folder_path)
    if target_folder_id is None:
        await update.message.reply_text("Папка назначения не найдена.")
        return
    create_text_file(filename, user.id, None if target_folder_id == 0 else target_folder_id)
    await update.message.reply_text(f"Файл '{filename}' создан в папке '{current_folder_path(target_folder_id, user.id)}'.")


async def rename_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if not user:
        return
    if len(context.args) < 2:
        await update.message.reply_text("Использование: /rename <старое_имя> <новое_имя>")
        return
    current_folder = context.user_data.get("current_folder", 0)
    old_name = context.args[0].strip()
    new_name = " ".join(context.args[1:]).strip()
    file_row = find_file_by_name(user.id, None if current_folder == 0 else current_folder, old_name)
    if file_row:
        with conn:
            conn.execute(
                "UPDATE files SET name = ? WHERE id = ? AND owner_id = ?",
                (encrypt_text(new_name), file_row["id"], user.id),
            )
        await update.message.reply_text(f"Файл '{old_name}' переименован в '{new_name}'.")
        return
    folder_row = find_folder_by_name(user.id, current_folder, old_name)
    if folder_row:
        with conn:
            conn.execute(
                "UPDATE folders SET name = ? WHERE id = ? AND owner_id = ?",
                (encrypt_text(new_name), folder_row["id"], user.id),
            )
        await update.message.reply_text(f"Папка '{old_name}' переименована в '{new_name}'.")
        return
    await update.message.reply_text("Файл или папка не найдены в текущей папке.")


async def copy_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if not user:
        return
    if len(context.args) < 2:
        await update.message.reply_text("Использование: /copy <имя файла> <путь_или_имя_папки>")
        return
    current_folder = context.user_data.get("current_folder", 0)
    target_path = context.args[-1]
    source_name = " ".join(context.args[:-1]).strip()
    file_row = find_file_by_name(user.id, None if current_folder == 0 else current_folder, source_name)
    if not file_row:
        await update.message.reply_text("Файл не найден в текущей папке.")
        return
    target_folder_id = resolve_folder_path(user.id, current_folder, target_path)
    if target_folder_id is None:
        await update.message.reply_text("Папка назначения не найдена.")
        return
    copy_file_to_folder(file_row, user.id, None if target_folder_id == 0 else target_folder_id)
    await update.message.reply_text(f"Файл '{source_name}' скопирован в '{current_folder_path(target_folder_id, user.id)}'.")


async def cat_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if not user:
        return
    if not context.args:
        await update.message.reply_text("Использование: /cat <имя_текстового_файла>")
        return
    filename = " ".join(context.args).strip()
    folder_id = context.user_data.get("current_folder", 0)
    file_row = find_file_by_name(user.id, None if folder_id == 0 else folder_id, filename)
    if not file_row or not file_row["file_id"].startswith("text:"):
        await update.message.reply_text("Текстовый файл не найден.")
        return
    metadata = json.loads(file_row["metadata"] or "{}")
    content = metadata.get("text_content", "")
    await update.message.reply_text(f"📄 Содержимое {filename}:\n{content[:4000]}")


async def trash_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if not user:
        return
    if not context.args:
        await update.message.reply_text("Использование: /trash <имя файла>")
        return
    filename = " ".join(context.args).strip()
    folder_id = context.user_data.get("current_folder", 0)
    file_row = find_file_by_name(user.id, None if folder_id == 0 else folder_id, filename)
    if not file_row:
        await update.message.reply_text("Файл не найден в текущей папке.")
        return
    trash_file_by_id(file_row["id"], user.id)
    await update.message.reply_text(f"Файл '{filename}' перемещён в корзину.")


async def restore_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if not user:
        return
    if not context.args:
        await update.message.reply_text("Использование: /restore <имя файла>")
        return
    filename = " ".join(context.args).strip()
    if restore_file_by_name(user.id, filename):
        await update.message.reply_text(f"Файл '{filename}' восстановлен из корзины.")
        return
    await update.message.reply_text("Файл не найден в корзине.")


async def trashcan_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if not user:
        return
    trashed = list_trash_files(user.id)
    if not trashed:
        await update.message.reply_text("Корзина пуста.")
        return
    text = "🗑️ Корзина:\n"
    for row in trashed:
        text += f"- {pretty_name(row)}\n"
    await update.message.reply_text(text)


async def info_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if not user:
        return
    if not context.args:
        await update.message.reply_text("Использование: /info <имя файла>")
        return
    filename = " ".join(context.args).strip()
    folder_id = context.user_data.get("current_folder", 0)
    file_row = find_file_by_name(user.id, None if folder_id == 0 else folder_id, filename)
    if not file_row:
        await update.message.reply_text("Файл не найден в текущей папке.")
        return
    metadata = json.loads(file_row["metadata"] or "{}")
    await update.message.reply_text(
        f"📄 {pretty_name(file_row)}\n"
        f"Тип: {file_row['mime_type'] or 'неизвестно'}\n"
        f"Размер: {file_row['size'] or 'неизвестно'} bytes\n"
        f"Папка: {current_folder_path(file_row['folder_id'] or 0, user.id)}\n"
        f"Избранное: {'да' if file_row['favorite'] else 'нет'}\n"
        f"Создан: {file_row['created_at']}\n"
        f"Метаданные: {json.dumps(metadata, ensure_ascii=False)}"
    )


async def search_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if not user:
        return
    if not context.args:
        await update.message.reply_text("Использование: /search <имя файла или папки>")
        return
    query = " ".join(context.args).strip()
    folders, files = search_items(user.id, query)
    if not folders and not files:
        await update.message.reply_text("Ничего не найдено.")
        return
    keyboard = []
    text = "Результаты поиска:\n"
    for row in folders:
        keyboard.append([InlineKeyboardButton(format_folder_line(row), callback_data=f"open_folder|{row['id']}")])
        text += f"{format_folder_line(row)}\n"
    for row in files:
        keyboard.append([InlineKeyboardButton(format_file_line(row), callback_data=f"open_file|{row['id']}")])
        text += f"{format_file_line(row)}\n"
    keyboard.append([InlineKeyboardButton("⬅️ Назад", callback_data=f"open_folder|{context.user_data.get('current_folder', 0)}")])
    await update.message.reply_text(text, reply_markup=InlineKeyboardMarkup(keyboard))


async def upload_handler(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if not user or not update.message:
        return
    get_or_create_user(user.id, user.username)
    
    if context.user_data.get("pending_share_token") and update.message.text:
        pending_token = context.user_data["pending_share_token"]
        share_row = conn.execute("SELECT * FROM shares WHERE token = ?", (pending_token,)).fetchone()
        if share_row:
            protection = share_row["protection"] or "none"
            if protection == "password":
                password = update.message.text.strip()
                if not password:
                    await update.message.reply_text("Отправьте пароль текстом.")
                    return
                if password != share_row["password"]:
                    await update.message.reply_text("Неверный пароль.")
                    return
                file_row = get_file(share_row["file_id"], share_row["owner_id"])
                if not file_row:
                    await update.message.reply_text("Файл недоступен.")
                    return
                await send_shared_file(update, context, file_row)
                context.user_data.pop("pending_share_token", None)
                return
            if protection == "2fa":
                code = update.message.text.strip()
                secret = get_totp_secret(share_row["owner_id"])
                if not secret:
                    await update.message.reply_text("Владелец ссылки не настроил 2FA.")
                    context.user_data.pop("pending_share_token", None)
                    return
                totp = pyotp.TOTP(secret)
                if not totp.verify(code, valid_window=1):
                    await update.message.reply_text("Неверный код 2FA.")
                    return
                file_row = get_file(share_row["file_id"], share_row["owner_id"])
                if not file_row:
                    await update.message.reply_text("Файл недоступен.")
                    context.user_data.pop("pending_share_token", None)
                    return
                await send_shared_file(update, context, file_row)
                context.user_data.pop("pending_share_token", None)
                return
            if protection == "none":
                file_row = get_file(share_row["file_id"], share_row["owner_id"])
                if file_row:
                    await send_shared_file(update, context, file_row)
                context.user_data.pop("pending_share_token", None)
                return

    if context.user_data.get("pending_share_protection") == "password":
        password = update.message.text.strip()
        file_id = context.user_data.get("pending_share_file_id")
        expires_at = context.user_data.get("pending_share_expires_at")
        if file_id:
            token = create_share_link(file_id, user.id, expires_at=expires_at, password=password, protection="password")
            if token:
                bot_username = await get_bot_username(context)
                link = f"https://t.me/{bot_username}?start=share_{token}"
                duration_name = {3600: "1 час", 86400: "1 день", 604800: "7 дней", 0: "без ограничения"}.get(
                    context.user_data.get("share_ttl", 86400), "срок"
                )
                await update.message.reply_text(f"Ссылка (защищена паролем, {duration_name}):\n{link}")
            context.user_data.pop("pending_share_protection", None)
            context.user_data.pop("pending_share_file_id", None)
            context.user_data.pop("pending_share_expires_at", None)
            return

    doc = update.message.document
    if doc:
        media = doc
        filename = doc.file_name or f"file_{doc.file_id}"
        mime_type = doc.mime_type
        size = doc.file_size
        file_id = doc.file_id
    elif update.message.photo:
        media = update.message.photo[-1]
        filename = f"photo_{media.file_unique_id}.jpg"
        mime_type = "image/jpeg"
        size = media.file_size
        file_id = media.file_id
    elif update.message.video:
        media = update.message.video
        filename = media.file_name or f"video_{media.file_unique_id}.mp4"
        mime_type = media.mime_type
        size = media.file_size
        file_id = media.file_id
    elif update.message.audio:
        media = update.message.audio
        filename = media.file_name or f"audio_{media.file_unique_id}.mp3"
        mime_type = media.mime_type
        size = media.file_size
        file_id = media.file_id
    elif update.message.voice:
        media = update.message.voice
        filename = f"voice_{media.file_unique_id}.ogg"
        mime_type = media.mime_type
        size = media.file_size
        file_id = media.file_id
    else:
        await update.message.reply_text("Отправьте документ, фото, видео или голосовое сообщение для загрузки.")
        return

    folder_id = context.user_data.get("current_folder", 0)
    save_file(
        filename,
        file_id,
        user.id,
        None if folder_id == 0 else folder_id,
        mime_type,
        size,
        {"uploaded_at": datetime.datetime.utcnow().isoformat()},
    )
    await update.message.reply_text(f"Файл '{filename}' загружен в папку '{current_folder_name(folder_id, user.id)}'. Используйте /start для обновления меню.")


async def mv_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if not user:
        return
    if len(context.args) < 2:
        await update.message.reply_text("Использование: /mv <имя файла> <путь_или_имя_папки>")
        return
    target_folder_path = context.args[-1]
    source_name = " ".join(context.args[:-1]).strip()
    current_folder = context.user_data.get("current_folder", 0)
    file_row = find_file_by_name(user.id, None if current_folder == 0 else current_folder, source_name)
    if not file_row:
        await update.message.reply_text("Файл не найден в текущей папке.")
        return
    target_folder_id = resolve_folder_path(user.id, current_folder, target_folder_path)
    if target_folder_id is None:
        await update.message.reply_text("Папка назначения не найдена.")
        return
    with conn:
        conn.execute("UPDATE files SET folder_id = ? WHERE id = ? AND owner_id = ?", (None if target_folder_id == 0 else target_folder_id, file_row["id"], user.id))
    await update.message.reply_text(f"Файл '{source_name}' перемещён в папку '{current_folder_path(target_folder_id, user.id)}'.")


async def callback_dispatcher(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    if not query or not query.data:
        return

    if query.data.startswith("open_folder|"):
        return await open_folder_callback(update, context)
    if query.data.startswith("open_file|"):
        return await open_file_callback(update, context)
    if query.data.startswith("download_file|"):
        return await download_file_callback(update, context)
    if query.data.startswith("toggle_favorite|"):
        return await toggle_favorite_callback(update, context)
    if query.data.startswith("share_file|"):
        return await share_file_callback(update, context)
    if query.data == "view_favorites":
        return await view_favorites_callback(update, context)
    if query.data == "settings":
        return await settings_callback(update, context)
    if query.data == "setup_2fa":
        return await setup_2fa_callback(update, context)
    if query.data == "search_prompt":
        await query.answer()
        await query.edit_message_text("Введите команду /search <имя> для поиска по облаку.")
        return
    if query.data == "share_prompt":
        await query.answer()
        await query.edit_message_text("Выберите файл и нажмите кнопку чтобы открыть его, затем используйте Share для создания ссылки.")
        return
    if query.data == "upload_prompt":
        await query.answer()
        await query.edit_message_text("Отправьте файл в чат, чтобы загрузить его в текущую папку.")
        return
    if query.data == "create_folder_prompt":
        return await create_folder_prompt_callback(update, context)
    if query.data.startswith("delete_file|"):
        return await delete_file_callback(update, context)
    if query.data.startswith("delete_folder|"):
        return await delete_folder_callback(update, context)
    if query.data.startswith("share_with_expiry|"):
        return await share_with_expiry_callback(update, context)
    if query.data.startswith("share_protection|"):
        return await share_protection_callback(update, context)
    if query.data == "noop":
        await query.answer("Используйте /mkdir для создания новой папки.")
        return

    await query.answer()
    await query.edit_message_text("Неизвестная команда.")


async def unknown_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.message.reply_text(
        "Я не знаю эту команду. Используйте /start, /mkdir, /touch, /rename, /copy, /cat, /trash, /restore, /trashcan, /info, /mv, /cd, /pwd, /ls, /rm, /rmdir, /search, /settings, /favorites, /share, /sharelink, /sharecode, /setup2fa, /stats или отправьте файл для загрузки."
    )


def main() -> None:
    application = ApplicationBuilder().token(BOT_TOKEN).build()

    application.add_handler(CommandHandler(["start", "help"], start))
    application.add_handler(CommandHandler("mkdir", mkdir_command))
    application.add_handler(CommandHandler("touch", touch_command))
    application.add_handler(CommandHandler("rename", rename_command))
    application.add_handler(CommandHandler("copy", copy_command))
    application.add_handler(CommandHandler("cat", cat_command))
    application.add_handler(CommandHandler("trash", trash_command))
    application.add_handler(CommandHandler("restore", restore_command))
    application.add_handler(CommandHandler("trashcan", trashcan_command))
    application.add_handler(CommandHandler("info", info_command))
    application.add_handler(CommandHandler("mv", mv_command))
    application.add_handler(CommandHandler("cd", cd_command))
    application.add_handler(CommandHandler("pwd", pwd_command))
    application.add_handler(CommandHandler("ls", ls_command))
    application.add_handler(CommandHandler("rm", rm_command))
    application.add_handler(CommandHandler("rmdir", rmdir_command))
    application.add_handler(CommandHandler("search", search_command))
    application.add_handler(CommandHandler("settings", settings_command))
    application.add_handler(CommandHandler("favorites", favorites_command))
    application.add_handler(CommandHandler("share", share_command))
    application.add_handler(CommandHandler("sharelink", sharelink_command))
    application.add_handler(CommandHandler("sharecode", sharecode_command))
    application.add_handler(CommandHandler("setup2fa", setup_2fa_command))
    application.add_handler(CommandHandler("verify2fa", verify_2fa))
    application.add_handler(CommandHandler("stats", stats_command))
    application.add_handler(MessageHandler(filters.ALL & ~filters.COMMAND, upload_handler))
    application.add_handler(CallbackQueryHandler(callback_dispatcher))
    application.add_handler(MessageHandler(filters.COMMAND, unknown_command))

    logger.info("Cloud bot starting...")
    application.run_polling()


if __name__ == "__main__":
    main()
