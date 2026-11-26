"""SQLite persistence layer. SQL is parameterized and writes are transactional."""
from __future__ import annotations

import hashlib
import secrets
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from domain import AccountStatus, ProductStatus, ReservationStatus, Role


SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE,
 password_hash TEXT NOT NULL, role TEXT NOT NULL, status TEXT NOT NULL,
 created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS products (
 id INTEGER PRIMARY KEY AUTOINCREMENT, seller_id INTEGER NOT NULL REFERENCES users(id),
 title TEXT NOT NULL, description TEXT NOT NULL, category TEXT NOT NULL,
 price TEXT NOT NULL, status TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1,
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_products_status ON products(status);
CREATE INDEX IF NOT EXISTS idx_products_category ON products(category);
CREATE INDEX IF NOT EXISTS idx_products_seller ON products(seller_id);
CREATE TABLE IF NOT EXISTS reservations (
 id INTEGER PRIMARY KEY AUTOINCREMENT, buyer_id INTEGER NOT NULL REFERENCES users(id),
 product_id INTEGER NOT NULL REFERENCES products(id), status TEXT NOT NULL,
 request_key TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
 UNIQUE(buyer_id, request_key)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_active_reservation_product
 ON reservations(product_id) WHERE status IN ('active','trading');
CREATE TABLE IF NOT EXISTS trades (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 reservation_id INTEGER NOT NULL UNIQUE REFERENCES reservations(id),
 completed_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS reports (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 reporter_id INTEGER NOT NULL REFERENCES users(id),
 product_id INTEGER NOT NULL REFERENCES products(id), reason TEXT NOT NULL,
 status TEXT NOT NULL, created_at TEXT NOT NULL,
 handled_by INTEGER REFERENCES users(id), handled_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_reports_status ON reports(status);
CREATE TABLE IF NOT EXISTS audit_logs (
 id INTEGER PRIMARY KEY AUTOINCREMENT, operator_id INTEGER REFERENCES users(id),
 action TEXT NOT NULL, target_type TEXT NOT NULL, target_id INTEGER,
 before_status TEXT, after_status TEXT, result TEXT NOT NULL,
 created_at TEXT NOT NULL
);
"""


class Repository:
    """Encapsulates SQL and converts database errors to service-level results."""

    def __init__(self, database: str | Path):
        self.database = str(database)
        self.connection = sqlite3.connect(self.database, check_same_thread=False)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA foreign_keys = ON")
        self.connection.execute("PRAGMA busy_timeout = 5000")
        self.initialize()

    def initialize(self) -> None:
        with self.connection:
            self.connection.executescript(SCHEMA)

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Serialize a state transition and commit it atomically."""
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            yield self.connection
            self.connection.commit()
        except Exception:
            self.connection.rollback()
            raise

    def close(self) -> None:
        self.connection.close()

    @staticmethod
    def password_digest(password: str, salt: str | None = None) -> str:
        salt = salt or secrets.token_hex(16)
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt.encode("ascii"), 180_000
        ).hex()
        return f"{salt}${digest}"

    @staticmethod
    def verify_password(password: str, encoded: str) -> bool:
        try:
            salt, expected = encoded.split("$", 1)
        except ValueError:
            return False
        actual = Repository.password_digest(password, salt).split("$", 1)[1]
        return secrets.compare_digest(actual, expected)

    def create_user(self, name: str, password: str, role: Role, created_at: str) -> int:
        digest = self.password_digest(password)
        cursor = self.connection.execute(
            "INSERT INTO users(name,password_hash,role,status,created_at) VALUES(?,?,?,?,?)",
            (name, digest, role.value, AccountStatus.ACTIVE.value, created_at),
        )
        return int(cursor.lastrowid)

    def find_user_by_name(self, name: str) -> sqlite3.Row | None:
        return self.connection.execute(
            "SELECT * FROM users WHERE name=?", (name,)
        ).fetchone()

    def get_user(self, user_id: int) -> sqlite3.Row | None:
        return self.connection.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()

    def add_product(self, seller_id: int, title: str, description: str,
                    category: str, price: str, created_at: str) -> int:
        cursor = self.connection.execute(
            "INSERT INTO products(seller_id,title,description,category,price,status,"
            "version,created_at,updated_at) VALUES(?,?,?,?,?,'draft',1,?,?)",
            (seller_id, title, description, category, price, created_at, created_at),
        )
        return int(cursor.lastrowid)

    def get_product(self, product_id: int) -> sqlite3.Row | None:
        return self.connection.execute(
            "SELECT p.*,u.name AS seller_name FROM products p "
            "JOIN users u ON u.id=p.seller_id WHERE p.id=?", (product_id,)
        ).fetchone()

    def save_product(self, product_id: int, title: str, description: str,
                     category: str, price: str, status: str, version: int,
                     updated_at: str) -> None:
        self.connection.execute(
            "UPDATE products SET title=?,description=?,category=?,price=?,status=?,"
            "version=?,updated_at=? WHERE id=?",
            (title, description, category, price, status, version, updated_at, product_id),
        )

    def list_products(self, *, query: str = "", category: str = "",
                      status: str = "published", offset: int = 0,
                      limit: int = 20) -> tuple[list[sqlite3.Row], int]:
        clauses: list[str] = []
        parameters: list[Any] = []
        if status:
            clauses.append("p.status=?")
            parameters.append(status)
        if category:
            clauses.append("p.category=?")
            parameters.append(category)
        if query:
            clauses.append("(p.title LIKE ? OR p.description LIKE ?)")
            pattern = f"%{query}%"
            parameters.extend((pattern, pattern))
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        total = self.connection.execute(
            "SELECT COUNT(*) FROM products p" + where, parameters
        ).fetchone()[0]
        rows = self.connection.execute(
            "SELECT p.*,u.name AS seller_name FROM products p JOIN users u "
            "ON u.id=p.seller_id" + where + " ORDER BY p.created_at DESC LIMIT ? OFFSET ?",
            [*parameters, limit, offset],
        ).fetchall()
        return rows, int(total)

    def list_seller_products(self, seller_id: int) -> list[sqlite3.Row]:
        return self.connection.execute(
            "SELECT * FROM products WHERE seller_id=? ORDER BY updated_at DESC",
            (seller_id,),
        ).fetchall()

    def list_pending_products(self) -> list[sqlite3.Row]:
        return self.connection.execute(
            "SELECT p.*,u.name AS seller_name FROM products p JOIN users u "
            "ON u.id=p.seller_id WHERE p.status='pending' ORDER BY p.created_at"
        ).fetchall()

    def find_request(self, buyer_id: int, request_key: str) -> sqlite3.Row | None:
        return self.connection.execute(
            "SELECT * FROM reservations WHERE buyer_id=? AND request_key=?",
            (buyer_id, request_key),
        ).fetchone()

    def active_reservation(self, product_id: int) -> sqlite3.Row | None:
        return self.connection.execute(
            "SELECT * FROM reservations WHERE product_id=? AND status IN ('active','trading')",
            (product_id,),
        ).fetchone()

    def add_reservation(self, buyer_id: int, product_id: int, request_key: str,
                        created_at: str) -> int:
        cursor = self.connection.execute(
            "INSERT INTO reservations(buyer_id,product_id,status,request_key,created_at,updated_at) "
            "VALUES(?,?,?, ?,?,?)",
            (buyer_id, product_id, ReservationStatus.ACTIVE.value, request_key,
             created_at, created_at),
        )
        return int(cursor.lastrowid)

    def get_reservation(self, reservation_id: int) -> sqlite3.Row | None:
        return self.connection.execute(
            "SELECT r.*,p.seller_id,p.title FROM reservations r JOIN products p "
            "ON p.id=r.product_id WHERE r.id=?", (reservation_id,)
        ).fetchone()

    def save_reservation(self, reservation_id: int, status: str, updated_at: str) -> None:
        self.connection.execute(
            "UPDATE reservations SET status=?,updated_at=? WHERE id=?",
            (status, updated_at, reservation_id),
        )

    def list_reservations_for_user(self, user_id: int, role: Role) -> list[sqlite3.Row]:
        if role == Role.SELLER:
            return self.connection.execute(
                "SELECT r.*,p.title,p.seller_id,u.name AS buyer_name FROM reservations r "
                "JOIN products p ON p.id=r.product_id JOIN users u ON u.id=r.buyer_id "
                "WHERE p.seller_id=? ORDER BY r.created_at DESC", (user_id,)
            ).fetchall()
        return self.connection.execute(
            "SELECT r.*,p.title,p.seller_id,u.name AS buyer_name FROM reservations r "
            "JOIN products p ON p.id=r.product_id JOIN users u ON u.id=r.buyer_id "
            "WHERE r.buyer_id=? ORDER BY r.created_at DESC", (user_id,)
        ).fetchall()

    def add_trade(self, reservation_id: int, completed_at: str) -> int:
        cursor = self.connection.execute(
            "INSERT INTO trades(reservation_id,completed_at) VALUES(?,?)",
            (reservation_id, completed_at),
        )
        return int(cursor.lastrowid)

    def add_report(self, reporter_id: int, product_id: int, reason: str,
                   created_at: str) -> int:
        cursor = self.connection.execute(
            "INSERT INTO reports(reporter_id,product_id,reason,status,created_at) "
            "VALUES(?,?,?,'open',?)", (reporter_id, product_id, reason, created_at),
        )
        return int(cursor.lastrowid)

    def get_report(self, report_id: int) -> sqlite3.Row | None:
        return self.connection.execute("SELECT * FROM reports WHERE id=?", (report_id,)).fetchone()

    def save_report(self, report_id: int, status: str, actor_id: int,
                    handled_at: str) -> None:
        self.connection.execute(
            "UPDATE reports SET status=?,handled_by=?,handled_at=? WHERE id=?",
            (status, actor_id, handled_at, report_id),
        )

    def list_reports(self, open_only: bool = True) -> list[sqlite3.Row]:
        sql = "SELECT r.*,p.title,u.name AS reporter_name FROM reports r "
        sql += "JOIN products p ON p.id=r.product_id JOIN users u ON u.id=r.reporter_id"
        if open_only:
            sql += " WHERE r.status='open'"
        return self.connection.execute(sql + " ORDER BY r.created_at DESC").fetchall()

    def write_audit(self, operator_id: int | None, action: str, target_type: str,
                    target_id: int | None, before: str | None, after: str | None,
                    result: str, created_at: str) -> None:
        self.connection.execute(
            "INSERT INTO audit_logs(operator_id,action,target_type,target_id,before_status,"
            "after_status,result,created_at) VALUES(?,?,?,?,?,?,?,?)",
            (operator_id, action, target_type, target_id, before, after, result, created_at),
        )

    def list_audits(self, limit: int = 100) -> list[sqlite3.Row]:
        return self.connection.execute(
            "SELECT a.*,u.name AS operator_name FROM audit_logs a LEFT JOIN users u "
            "ON u.id=a.operator_id ORDER BY a.id DESC LIMIT ?", (limit,)
        ).fetchall()

    def statistics(self) -> dict[str, Any]:
        products = self.connection.execute(
            "SELECT status,COUNT(*) AS total FROM products GROUP BY status"
        ).fetchall()
        reservations = self.connection.execute(
            "SELECT status,COUNT(*) AS total FROM reservations GROUP BY status"
        ).fetchall()
        categories = self.connection.execute(
            "SELECT category,COUNT(*) AS total FROM products GROUP BY category "
            "ORDER BY total DESC LIMIT 8"
        ).fetchall()
        return {"products": products, "reservations": reservations,
                "categories": categories}

    def seed_demo_data(self, now: str) -> None:
        if self.connection.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
            return
        with self.transaction():
            seller = self.create_user("seller", "seller123", Role.SELLER, now)
            self.create_user("buyer", "buyer123", Role.BUYER, now)
            self.create_user("admin", "admin123", Role.ADMIN, now)
            examples = [
                ("高等数学教材", "九成新，笔记少，适合备考。", "书籍", "25.00"),
                ("无线鼠标", "正常使用，含接收器。", "数码", "35.00"),
                ("折叠雨伞", "轻便耐用，八成新。", "生活", "12.00"),
            ]
            for title, description, category, price in examples:
                product_id = self.add_product(seller, title, description, category, price, now)
                self.connection.execute(
                    "UPDATE products SET status='published' WHERE id=?", (product_id,)
                )
