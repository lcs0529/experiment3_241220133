"""Application services implement UML use cases and enforce authorization."""
from __future__ import annotations

import secrets
import sqlite3
from decimal import Decimal
from typing import Any

from domain import (
    AccountStatus, Conflict, DomainError, Forbidden, NotFound, Page,
    ProductStatus, ReportStatus, ReservationStatus, Role, User,
    ValidationError, utc_now,
)
from repository import Repository


def user_from_row(row: Any) -> User:
    return User(row["id"], row["name"], Role(row["role"]),
                AccountStatus(row["status"]), row["created_at"])


class AuditService:
    def __init__(self, repository: Repository):
        self.repository = repository

    def record(self, actor: User | None, action: str, target_type: str,
               target_id: int | None, before: str | None = None,
               after: str | None = None, result: str = "success") -> None:
        self.repository.write_audit(
            actor.id if actor else None, action, target_type, target_id,
            before, after, result, utc_now(),
        )

    def recent(self, actor: User, limit: int = 100) -> list[Any]:
        actor.ensure_active()
        if not actor.can_moderate():
            raise Forbidden("仅管理员可以查看操作日志")
        return self.repository.list_audits(max(1, min(limit, 500)))


class AuthService:
    def __init__(self, repository: Repository, audit: AuditService):
        self.repository = repository
        self.audit = audit

    def register(self, name: str, password: str, role: str = "buyer") -> User:
        clean_name = str(name or "").strip()
        if not 3 <= len(clean_name) <= 32:
            raise ValidationError("用户名长度需为 3 到 32 个字符")
        if len(password or "") < 8 or len(password) > 128:
            raise ValidationError("密码长度需为 8 到 128 个字符")
        try:
            selected_role = Role(role)
        except ValueError:
            raise ValidationError("角色无效") from None
        if selected_role == Role.ADMIN:
            raise Forbidden("不能通过公开注册创建管理员")
        try:
            user_id = self.repository.create_user(clean_name, password, selected_role, utc_now())
        except sqlite3.IntegrityError:
            raise Conflict("用户名已被使用") from None
        user = user_from_row(self.repository.get_user(user_id))
        self.audit.record(user, "register", "user", user.id)
        return user

    def login(self, name: str, password: str) -> User:
        row = self.repository.find_user_by_name(str(name or "").strip())
        if row is None or not self.repository.verify_password(password or "", row["password_hash"]):
            raise Forbidden("用户名或密码错误")
        user = user_from_row(row)
        user.ensure_active()
        self.audit.record(user, "login", "user", user.id)
        return user

    def get_user(self, user_id: int) -> User | None:
        row = self.repository.get_user(user_id)
        return user_from_row(row) if row else None


class ProductService:
    def __init__(self, repository: Repository, audit: AuditService):
        self.repository = repository
        self.audit = audit

    def create(self, actor: User, title: str, description: str,
               category: str, price: str) -> int:
        actor.ensure_active()
        if not actor.can_sell():
            raise Forbidden("买家账号不能发布商品")
        title, description, category, amount = self._validate(title, description, category, price)
        product_id = self.repository.add_product(
            actor.id, title, description, category, str(amount), utc_now()
        )
        self.audit.record(actor, "create", "product", product_id, after="draft")
        return product_id

    @staticmethod
    def _validate(title: str, description: str, category: str,
                  price: str) -> tuple[str, str, str, Decimal]:
        from domain import Product
        return Product.validate_fields(title, description, category, price)

    def edit(self, actor: User, product_id: int, title: str,
             description: str, category: str, price: str) -> None:
        actor.ensure_active()
        row = self.repository.get_product(product_id)
        if row is None:
            raise NotFound("商品不存在")
        if actor.id != row["seller_id"] and not actor.can_moderate():
            raise Forbidden("无权编辑该商品")
        if row["status"] not in ("draft", "changes"):
            raise Conflict("仅草稿或待修改商品可编辑")
        title, description, category, amount = self._validate(title, description, category, price)
        self.repository.save_product(
            product_id, title, description, category, str(amount), row["status"],
            row["version"] + 1, utc_now(),
        )
        self.audit.record(actor, "edit", "product", product_id)

    def submit(self, actor: User, product_id: int) -> None:
        actor.ensure_active()
        row = self._owned_product(actor, product_id)
        if row["status"] not in ("draft", "changes"):
            raise Conflict("当前商品状态不能提交审核")
        self.repository.save_product(
            product_id, row["title"], row["description"], row["category"],
            row["price"], "pending", row["version"] + 1, utc_now(),
        )
        self.audit.record(actor, "submit_review", "product", product_id,
                          row["status"], "pending")

    def review(self, actor: User, product_id: int, approved: bool) -> None:
        actor.ensure_active()
        if not actor.can_moderate():
            raise Forbidden("仅管理员可以审核商品")
        row = self.repository.get_product(product_id)
        if row is None:
            raise NotFound("商品不存在")
        if row["status"] != "pending":
            raise Conflict("该商品当前不在待审核状态")
        new_status = "published" if approved else "changes"
        self.repository.save_product(
            product_id, row["title"], row["description"], row["category"],
            row["price"], new_status, row["version"] + 1, utc_now(),
        )
        self.audit.record(actor, "review_approve" if approved else "review_reject",
                          "product", product_id, "pending", new_status)

    def take_offline(self, actor: User, product_id: int) -> None:
        actor.ensure_active()
        row = self.repository.get_product(product_id)
        if row is None:
            raise NotFound("商品不存在")
        if actor.id != row["seller_id"] and not actor.can_moderate():
            raise Forbidden("无权下架该商品")
        if row["status"] not in ("published", "reserved"):
            raise Conflict("当前状态不能下架")
        self.repository.save_product(
            product_id, row["title"], row["description"], row["category"],
            row["price"], "offline", row["version"] + 1, utc_now(),
        )
        self.audit.record(actor, "offline", "product", product_id,
                          row["status"], "offline")

    def _owned_product(self, actor: User, product_id: int) -> Any:
        row = self.repository.get_product(product_id)
        if row is None:
            raise NotFound("商品不存在")
        if actor.id != row["seller_id"] and not actor.can_moderate():
            raise Forbidden("无权操作该商品")
        return row

    def get(self, product_id: int) -> Any:
        row = self.repository.get_product(product_id)
        if row is None:
            raise NotFound("商品不存在")
        return row

    def search(self, query: str = "", category: str = "",
               page: int = 1, page_size: int = 12) -> Page:
        page = max(1, int(page))
        page_size = max(1, min(50, int(page_size)))
        rows, total = self.repository.list_products(
            query=str(query or "").strip()[:100], category=str(category or "").strip()[:40],
            offset=(page - 1) * page_size, limit=page_size,
        )
        return Page(list(rows), total, page, page_size)

    def mine(self, actor: User) -> list[Any]:
        actor.ensure_active()
        return self.repository.list_seller_products(actor.id)

    def pending(self, actor: User) -> list[Any]:
        actor.ensure_active()
        if not actor.can_moderate():
            raise Forbidden("仅管理员可以查看待审核商品")
        return self.repository.list_pending_products()


class ReservationService:
    def __init__(self, repository: Repository, audit: AuditService):
        self.repository = repository
        self.audit = audit

    def reserve(self, actor: User, product_id: int, request_key: str | None = None) -> int:
        actor.ensure_active()
        if actor.role != Role.BUYER:
            raise Forbidden("只有买家可以预约商品")
        key = str(request_key or secrets.token_urlsafe(18))[:100]
        if not key:
            raise ValidationError("预约请求标识不能为空")
        try:
            with self.repository.transaction():
                previous = self.repository.find_request(actor.id, key)
                if previous:
                    return int(previous["id"])
                product = self.repository.get_product(product_id)
                if product is None:
                    raise NotFound("商品不存在")
                if product["seller_id"] == actor.id:
                    raise Conflict("不能预约自己的商品")
                if product["status"] != "published":
                    raise Conflict("该商品目前不可预约")
                now = utc_now()
                reservation_id = self.repository.add_reservation(
                    actor.id, product_id, key, now
                )
                self.repository.save_product(
                    product_id, product["title"], product["description"],
                    product["category"], product["price"], "reserved",
                    product["version"] + 1, now,
                )
                self.audit.record(actor, "reserve", "product", product_id,
                                  "published", "reserved")
                return reservation_id
        except sqlite3.IntegrityError:
            raise Conflict("商品已被其他买家预约") from None

    def cancel(self, actor: User, reservation_id: int) -> None:
        actor.ensure_active()
        with self.repository.transaction():
            row = self.repository.get_reservation(reservation_id)
            if row is None:
                raise NotFound("预约不存在")
            if actor.id != row["buyer_id"]:
                raise Forbidden("只有预约买家可以取消")
            if row["status"] != "active":
                raise Conflict("只有有效预约可以取消")
            now = utc_now()
            self.repository.save_reservation(reservation_id, "cancelled", now)
            product = self.repository.get_product(row["product_id"])
            self.repository.save_product(
                row["product_id"], product["title"], product["description"],
                product["category"], product["price"], "published",
                product["version"] + 1, now,
            )
            self.audit.record(actor, "cancel_reservation", "reservation",
                              reservation_id, "active", "cancelled")

    def confirm_trade(self, actor: User, reservation_id: int) -> None:
        actor.ensure_active()
        with self.repository.transaction():
            row = self.repository.get_reservation(reservation_id)
            if row is None:
                raise NotFound("预约不存在")
            if actor.id != row["seller_id"] and not actor.can_moderate():
                raise Forbidden("只有卖家可以确认交易")
            if row["status"] != "active":
                raise Conflict("该预约不能进入交易")
            now = utc_now()
            self.repository.save_reservation(reservation_id, "trading", now)
            product = self.repository.get_product(row["product_id"])
            self.repository.save_product(
                row["product_id"], product["title"], product["description"],
                product["category"], product["price"], "trading",
                product["version"] + 1, now,
            )
            self.audit.record(actor, "confirm_trade", "reservation",
                              reservation_id, "active", "trading")

    def confirm_complete(self, actor: User, reservation_id: int) -> None:
        actor.ensure_active()
        with self.repository.transaction():
            row = self.repository.get_reservation(reservation_id)
            if row is None:
                raise NotFound("预约不存在")
            if actor.id != row["buyer_id"]:
                raise Forbidden("只有买家可以确认完成")
            if row["status"] != "trading":
                raise Conflict("交易尚未进入交易中状态")
            now = utc_now()
            self.repository.save_reservation(reservation_id, "completed", now)
            self.repository.add_trade(reservation_id, now)
            product = self.repository.get_product(row["product_id"])
            self.repository.save_product(
                row["product_id"], product["title"], product["description"],
                product["category"], product["price"], "completed",
                product["version"] + 1, now,
            )
            self.audit.record(actor, "complete_trade", "reservation",
                              reservation_id, "trading", "completed")

    def mine(self, actor: User) -> list[Any]:
        actor.ensure_active()
        return self.repository.list_reservations_for_user(actor.id, actor.role)


class ReviewService:
    def __init__(self, repository: Repository, audit: AuditService,
                 products: ProductService):
        self.repository = repository
        self.audit = audit
        self.products = products

    def report(self, actor: User, product_id: int, reason: str) -> int:
        actor.ensure_active()
        clean_reason = str(reason or "").strip()
        if not 5 <= len(clean_reason) <= 500:
            raise ValidationError("举报原因需为 5 到 500 个字符")
        self.products.get(product_id)
        report_id = self.repository.add_report(actor.id, product_id, clean_reason, utc_now())
        self.audit.record(actor, "report", "report", report_id)
        return report_id

    def handle(self, actor: User, report_id: int, accepted: bool) -> None:
        actor.ensure_active()
        if not actor.can_moderate():
            raise Forbidden("仅管理员可以处理举报")
        row = self.repository.get_report(report_id)
        if row is None:
            raise NotFound("举报不存在")
        if row["status"] != "open":
            raise Conflict("该举报已处理")
        status = ReportStatus.ACCEPTED.value if accepted else ReportStatus.REJECTED.value
        now = utc_now()
        with self.repository.transaction():
            self.repository.save_report(report_id, status, actor.id, now)
            if accepted:
                product = self.repository.get_product(row["product_id"])
                if product and product["status"] in ("published", "reserved"):
                    self.products.take_offline(actor, product["id"])
            self.audit.record(actor, "handle_report", "report", report_id,
                              "open", status)

    def pending(self, actor: User) -> list[Any]:
        actor.ensure_active()
        if not actor.can_moderate():
            raise Forbidden("仅管理员可以查看举报")
        return self.repository.list_reports()


class StatisticsService:
    def __init__(self, repository: Repository):
        self.repository = repository

    def dashboard(self, actor: User) -> dict[str, Any]:
        actor.ensure_active()
        if not actor.can_moderate():
            raise Forbidden("仅管理员可以查看全站统计")
        return self.repository.statistics()


class Application:
    """Composition root shared by the web layer and command line entry point."""

    def __init__(self, database: str):
        self.repository = Repository(database)
        self.repository.seed_demo_data(utc_now())
        self.audit = AuditService(self.repository)
        self.auth = AuthService(self.repository, self.audit)
        self.products = ProductService(self.repository, self.audit)
        self.reservations = ReservationService(self.repository, self.audit)
        self.review = ReviewService(self.repository, self.audit, self.products)
        self.statistics = StatisticsService(self.repository)

    def close(self) -> None:
        self.repository.close()
