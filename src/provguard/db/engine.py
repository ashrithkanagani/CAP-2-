"""Database engine and session lifecycle management."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session, sessionmaker

from provguard.db.base import Base
from provguard.db.migrations import run_migrations


class Database:
    """Injectable SQLAlchemy 2.0 database handle."""

    def __init__(self, database_url: str) -> None:
        self._database_url = database_url
        url = make_url(database_url)
        connect_args: dict[str, Any] = {}
        if url.drivername.startswith("sqlite"):
            connect_args["check_same_thread"] = False
            if url.database and url.database != ":memory:":
                db_path = Path(url.database)
                db_path.parent.mkdir(parents=True, exist_ok=True)

        self._engine: Engine = create_engine(
            database_url,
            connect_args=connect_args,
            future=True,
        )

        if url.drivername.startswith("sqlite"):

            @event.listens_for(self._engine, "connect")
            def _configure_sqlite(dbapi_connection: Any, _connection_record: Any) -> None:
                cursor = dbapi_connection.cursor()
                cursor.execute("PRAGMA foreign_keys=ON")
                cursor.execute("PRAGMA journal_mode=WAL")
                cursor.close()

        self._session_factory: sessionmaker[Session] = sessionmaker(
            bind=self._engine,
            expire_on_commit=False,
            autoflush=False,
        )

    @property
    def engine(self) -> Engine:
        """Return the underlying SQLAlchemy engine."""
        return self._engine

    def create_schema(self) -> None:
        """Create database tables and apply additive schema migrations."""
        Base.metadata.create_all(bind=self._engine)
        run_migrations(self._engine)

    @contextmanager
    def session(self) -> Iterator[Session]:
        """Yield a transactional SQLAlchemy session."""
        session = self._session_factory()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def dispose(self) -> None:
        """Dispose connection pools cleanly."""
        self._engine.dispose()
