"""Спільні налаштування MAS: модель, шляхи до даних, ліміти, налаштування tracing."""

import os
import sys
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent

# NVIDIA_API_KEY і ключі Langfuse беруться з файлу .env у корені проєкту
load_dotenv(BASE_DIR / ".env")

# Python з python.org на macOS не бачить системних сертифікатів, і async-клієнти (aiohttp) падають
# з CERTIFICATE_VERIFY_FAILED. Беремо набір сертифікатів certifi.
try:
    import certifi

    os.environ.setdefault("SSL_CERT_FILE", certifi.where())
except ImportError:
    pass

# CrewAI: без власної хмарної телеметрії й інтерактивного запиту «переглянути traces?» наприкінці запуску
os.environ.setdefault("CREWAI_TRACING_ENABLED", "false")
os.environ.setdefault("CREWAI_DISABLE_TELEMETRY", "true")

# --- LLM (NVIDIA AI Endpoints, OpenAI-сумісний API) ---
LLM_MODEL = os.getenv("LLM_MODEL", "nvidia/nemotron-3.5-super-vl-120b-a12b")
NVIDIA_BASE_URL = "https://integrate.api.nvidia.com/v1"
LLM_TEMPERATURE = 0.2
LLM_SEED = 42
LLM_MAX_TOKENS = 8192
LLM_CONTEXT_WINDOW = 131072  # вікно контексту моделі (потрібне CrewAI для керування контекстом)
LLM_ATTEMPTS = 3  # спроб отримати structured output, що розбирається за схемою

# --- MAS ---
MAX_SUPERVISOR_STEPS = 8  # скільки разів supervisor може передати роботу агенту
MAX_WORKER_STEPS = 6  # викликів LLM одного агента на одне доручення
GRAPH_RECURSION_LIMIT = 80

# --- MCP-сервер ---
MCP_SERVER_NAME = "netcorp"

# --- Дані (шляхи можна перевизначити змінними середовища, напр. у тестах) ---
INVENTORY_PATH = Path(os.getenv("NETCORP_INVENTORY", BASE_DIR / "data" / "inventory.json"))
CHANGE_REQUESTS_PATH = Path(os.getenv("NETCORP_CHANGE_REQUESTS", BASE_DIR / "data" / "change_requests.json"))
# фіксована «поточна дата» для відтворюваних демо (формат YYYY-MM-DD HH:MM); порожньо — справжній час
NOW_OVERRIDE = os.getenv("NETCORP_NOW", "")

STATE_DB_PATH = BASE_DIR / "mas_state.db"
RESULTS_DIR = BASE_DIR / "results"

# --- Tracing ---
LANGFUSE_ENABLED = bool(os.getenv("LANGFUSE_PUBLIC_KEY") and os.getenv("LANGFUSE_SECRET_KEY"))
