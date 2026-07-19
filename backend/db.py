"""Supabase client initialization."""
import os
from typing import Any

from dotenv import load_dotenv

load_dotenv()

supabase: Any = None


def _required_env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"missing required environment variable: {name}")
    return value


def get_supabase_client() -> Any:
    """Create a Supabase client from environment configuration."""
    global supabase
    if supabase is None:
        from supabase import create_client

        supabase = create_client(
            _required_env("SUPABASE_URL"),
            _required_env("SUPABASE_KEY"),
        )
    return supabase
