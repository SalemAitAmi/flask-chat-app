#!/usr/bin/env python3
"""
Database reset utility.

  python reset_db.py --test   Drop every table in instance/test_chat_database.db and recreate the
                              current schema. Non-interactive; used by Playwright global setup.
                              The path is hard-coded: this mode can never touch the real database.
  python reset_db.py --main   Wipe instance/chat_database.db. Interactive only: requires a terminal
                              and typing the database file name to confirm.

Tables are dropped instead of deleting the file, so a running server (which keeps the file open;
EBUSY on Windows) keeps working against the fresh schema.
"""
import sqlite3
import sys
from pathlib import Path

INSTANCE_DIR = Path(__file__).resolve().parent / 'instance'
TEST_DB_FILE = INSTANCE_DIR / 'test_chat_database.db'
MAIN_DB_FILE = INSTANCE_DIR / 'chat_database.db'


def _drop_all_tables(db_file: Path) -> int:
    conn = sqlite3.connect(str(db_file), timeout=30)
    try:
        conn.execute('PRAGMA foreign_keys = OFF')
        tables = [r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        for t in tables:
            conn.execute(f'DROP TABLE IF EXISTS "{t}"')
        conn.commit()
        try:
            conn.execute('VACUUM')   # rewrite the file so dropped data does not linger in free pages
        except sqlite3.OperationalError:
            pass
        return len(tables)
    finally:
        conn.close()


def _create_schema(db_file: Path) -> None:
    from sqlalchemy import create_engine
    from db_management import db   # importing registers every model on db.metadata
    engine = create_engine(f'sqlite:///{db_file.as_posix()}')
    try:
        db.metadata.create_all(engine)
    finally:
        engine.dispose()


def reset_test_database() -> None:
    """Always and only the test database."""
    INSTANCE_DIR.mkdir(exist_ok=True)
    dropped = _drop_all_tables(TEST_DB_FILE)
    _create_schema(TEST_DB_FILE)
    print(f"[reset_db] {TEST_DB_FILE.name}: dropped {dropped} table(s), schema recreated")


def reset_main_database() -> bool:
    if not sys.stdin.isatty():
        print("[reset_db] Refusing to reset the main database without an interactive terminal.")
        return False
    if not MAIN_DB_FILE.exists():
        print(f"[reset_db] {MAIN_DB_FILE} does not exist; nothing to do.")
        return True
    answer = input(f"This permanently deletes ALL users, keys and messages in {MAIN_DB_FILE}.\n"
                   f"Type the file name ({MAIN_DB_FILE.name}) to confirm: ")
    if answer.strip() != MAIN_DB_FILE.name:
        print("[reset_db] Aborted.")
        return False
    dropped = _drop_all_tables(MAIN_DB_FILE)
    _create_schema(MAIN_DB_FILE)
    print(f"[reset_db] {MAIN_DB_FILE.name}: dropped {dropped} table(s), schema recreated")
    return True


if __name__ == '__main__':
    if sys.argv[1:] == ['--test']:
        reset_test_database()
        sys.exit(0)
    if sys.argv[1:] == ['--main']:
        sys.exit(0 if reset_main_database() else 1)
    print(__doc__)
    sys.exit(2)