"""Domain entities and validation rules for the campus market."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from enum import StrEnum
from typing import Any


class DomainError(Exception):
    """A rule violation safe to show to an end user."""


class NotFound(DomainError):
    """Requested entity does not exist."""


class Forbidden(DomainError):
    """The current user cannot perform the operation."""


class Conflict(DomainError):
    """The requested state transition conflicts with current state."""


class ValidationError(DomainError):
    """Input does not meet domain requirements."""


class Role(StrEnum):
    BUYER = "buyer"
    SELLER = "seller"
    ADMIN = "admin"


class AccountStatus(StrEnum):
    ACTIVE = "active"
    DISABLED = "disabled"


class ProductStatus(StrEnum):
    DRAFT = "draft"
    PENDING = "pending"
    CHANGES = "changes"
    PUBLISHED = "published"
    RESERVED = "reserved"
    TRADING = "trading"
    COMPLETED = "completed"
    OFFLINE = "offline"


class ReservationStatus(StrEnum):
    ACTIVE = "active"
    CANCELLED = "cancelled"
    TRADING = "trading"
    COMPLETED = "completed"


class ReportStatus(StrEnum):
    OPEN = "open"
    ACCEPTED = "accepted"
    REJECTED = "rejected"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def parse_money(value: Any) -> Decimal:
    try:
        amount = Decimal(str(value)).quantize(Decimal("0.01"))
    except (InvalidOperation, ValueError):
        raise ValidationError("价格必须是有效数字") from None
    if amount < 0 or amount > Decimal("9999999.99"):
        raise ValidationError("价格超出允许范围")
    return amount


def required_text(value: Any, label: str, limit: int) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValidationError(f"{label}不能为空")
    if len(text) > limit:
        raise ValidationError(f"{label}不能超过 {limit} 个字符")
    return text


@dataclass(slots=True)
class User:
    id: int
    name: str
    role: Role
    status: AccountStatus = AccountStatus.ACTIVE
    created_at: str = field(default_factory=utc_now)

    def ensure_active(self) -> None:
        if self.status != AccountStatus.ACTIVE:
            raise Forbidden("账号已停用")

    def can_sell(self) -> bool:
        return self.role in (Role.SELLER, Role.ADMIN)

    def can_moderate(self) -> bool:
        return self.role == Role.ADMIN


@dataclass(slots=True)
class Product:
    id: int
    seller_id: int
    title: str
    description: str
    category: str
    price: Decimal
    status: ProductStatus
    version: int = 1
    created_at: str = field(default_factory=utc_now)
    updated_at: str = field(default_factory=utc_now)

    @classmethod
    def validate_fields(cls, title: Any, description: Any,
                        category: Any, price: Any) -> tuple[str, str, str, Decimal]:
        return (
            required_text(title, "商品名称", 80),
            required_text(description, "商品描述", 2000),
            required_text(category, "分类", 40),
            parse_money(price),
        )

    def can_edit(self, actor: User) -> bool:
        return actor.role == Role.ADMIN or actor.id == self.seller_id

    def submit_for_review(self) -> None:
        if self.status not in (ProductStatus.DRAFT, ProductStatus.CHANGES):
            raise Conflict("当前商品状态不能提交审核")
        self.status = ProductStatus.PENDING
        self.version += 1
        self.updated_at = utc_now()

    def review(self, approved: bool) -> None:
        if self.status != ProductStatus.PENDING:
            raise Conflict("该商品当前不在待审核状态")
        self.status = ProductStatus.PUBLISHED if approved else ProductStatus.CHANGES
        self.version += 1
        self.updated_at = utc_now()

    def take_offline(self) -> None:
        if self.status not in (ProductStatus.PUBLISHED, ProductStatus.RESERVED):
            raise Conflict("当前状态不能下架")
        self.status = ProductStatus.OFFLINE
        self.version += 1
        self.updated_at = utc_now()


@dataclass(slots=True)
class Reservation:
    id: int
    buyer_id: int
    product_id: int
    status: ReservationStatus
    request_key: str
    created_at: str = field(default_factory=utc_now)
    updated_at: str = field(default_factory=utc_now)

    def cancel(self) -> None:
        if self.status != ReservationStatus.ACTIVE:
            raise Conflict("只有有效预约可以取消")
        self.status = ReservationStatus.CANCELLED
        self.updated_at = utc_now()

    def confirm_trade(self) -> None:
        if self.status != ReservationStatus.ACTIVE:
            raise Conflict("只有有效预约可以确认交易")
        self.status = ReservationStatus.TRADING
        self.updated_at = utc_now()

    def confirm_complete(self) -> None:
        if self.status != ReservationStatus.TRADING:
            raise Conflict("交易尚未进入交易中状态")
        self.status = ReservationStatus.COMPLETED
        self.updated_at = utc_now()


@dataclass(slots=True)
class Trade:
    id: int
    reservation_id: int
    completed_at: str = field(default_factory=utc_now)


@dataclass(slots=True)
class Report:
    id: int
    reporter_id: int
    product_id: int
    reason: str
    status: ReportStatus = ReportStatus.OPEN
    created_at: str = field(default_factory=utc_now)
    handled_by: int | None = None
    handled_at: str | None = None

    def handle(self, actor: User, accept: bool) -> None:
        if not actor.can_moderate():
            raise Forbidden("仅管理员可以处理举报")
        if self.status != ReportStatus.OPEN:
            raise Conflict("该举报已处理")
        self.status = ReportStatus.ACCEPTED if accept else ReportStatus.REJECTED
        self.handled_by = actor.id
        self.handled_at = utc_now()


@dataclass(slots=True)
class AuditLog:
    id: int
    operator_id: int | None
    action: str
    target_type: str
    target_id: int | None
    before_status: str | None
    after_status: str | None
    result: str
    created_at: str = field(default_factory=utc_now)


@dataclass(slots=True)
class Page:
    items: list[Any]
    total: int
    page: int
    page_size: int

    @property
    def pages(self) -> int:
        return max(1, (self.total + self.page_size - 1) // self.page_size)
