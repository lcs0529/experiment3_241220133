"""Small server-rendered web interface using only Python's standard library."""
from __future__ import annotations

import html
import secrets
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, quote, urlparse

from domain import DomainError, Forbidden, Role
from services import Application


STYLE = """
*{box-sizing:border-box}body{margin:0;background:#f3f5f8;color:#182230;
font:15px/1.6 system-ui,'Microsoft YaHei',sans-serif}header{background:#153a52;color:white;
padding:18px max(24px,calc((100% - 1120px)/2));display:flex;justify-content:space-between;
align-items:center}header a{color:white;margin-right:18px;text-decoration:none}main{max-width:1120px;
margin:28px auto;padding:0 20px}.card{background:white;border:1px solid #e2e8ee;border-radius:12px;
padding:20px;margin:14px 0;box-shadow:0 3px 12px #17334a0b}.grid{display:grid;
grid-template-columns:repeat(auto-fit,minmax(245px,1fr));gap:14px}.muted{color:#617284}
input,textarea,select{width:100%;padding:10px;border:1px solid #bdc9d3;border-radius:7px;
margin:5px 0 12px;font:inherit}textarea{min-height:100px}button,.button{background:#176b87;
border:0;border-radius:7px;color:white;padding:9px 15px;font:inherit;cursor:pointer;
text-decoration:none;display:inline-block}.secondary{background:#627587}table{width:100%;border-collapse:collapse}
td,th{text-align:left;padding:9px;border-bottom:1px solid #e3e8ec}.notice{background:#e8f6ed;
padding:12px;border-radius:8px}.error{background:#fff0ed}.tag{font-size:12px;background:#e7eef3;
padding:3px 8px;border-radius:10px}.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
"""


def esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def money(value: Any) -> str:
    return f"¥{float(value):.2f}"


def page(title: str, body: str, user: Any = None, message: str = "",
         error: bool = False) -> bytes:
    nav = ['<a href="/">首页</a>']
    if user:
        nav.extend(['<a href="/mine">我的商品/预约</a>', '<a href="/product/new">发布商品</a>'])
        if user.role == Role.ADMIN:
            nav.extend(['<a href="/admin">管理中心</a>', '<a href="/stats">统计</a>',
                        '<a href="/logs">操作日志</a>'])
        nav.append(f'<span>{esc(user.name)}（{esc(user.role.value)}）</span>')
        nav.append('<a href="/logout">退出</a>')
    else:
        nav.extend(['<a href="/login">登录</a>', '<a href="/register">注册</a>'])
    notice = f'<p class="notice {"error" if error else ""}">{esc(message)}</p>' if message else ""
    document = (
        '<!doctype html><html lang="zh-CN"><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<title>{esc(title)} - 校园二手交易</title><style>{STYLE}</style>'
        '<header><strong>校园二手交易系统</strong><nav>' + "".join(nav) +
        '</nav></header><main>' + notice + body + '</main></html>'
    )
    return document.encode("utf-8")


def product_card(row: Any, user: Any = None) -> str:
    details = f'<h3><a href="/product/{row["id"]}">{esc(row["title"])}</a></h3>'
    details += f'<p>{esc(row["description"][:180])}</p>'
    details += (f'<p><strong>{money(row["price"])}</strong>　'
                f'<span class="tag">{esc(row["category"])}</span></p>')
    details += f'<p class="muted">卖家：{esc(row["seller_name"])}</p>'
    if user and user.role == Role.BUYER and row["status"] == "published":
        details += f'<form method="post" action="/product/{row["id"]}/reserve">'
        details += '<button>预约商品</button></form>'
    if user:
        details += f'<form method="post" action="/product/{row["id"]}/report">'
        details += '<input name="reason" minlength="5" maxlength="500" placeholder="举报原因（5-500字）">'
        details += '<button class="secondary">提交举报</button></form>'
    return f'<article class="card">{details}</article>'


class MarketHandler(BaseHTTPRequestHandler):
    app: Application
    sessions: dict[str, int] = {}

    def log_message(self, fmt: str, *args: Any) -> None:
        print(f"[{self.log_date_time_string()}] {self.address_string()} {fmt % args}")

    def _cookie(self) -> str | None:
        jar = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        morsel = jar.get("market_session")
        return morsel.value if morsel else None

    def current_user(self) -> Any:
        token = self._cookie()
        user_id = self.sessions.get(token or "")
        return self.app.auth.get_user(user_id) if user_id else None

    def _send(self, content: bytes, status: int = 200,
              content_type: str = "text/html; charset=utf-8",
              headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline'")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(content)

    def _redirect(self, location: str = "/", message: str = "") -> None:
        headers = {"Location": location}
        if message:
            headers["X-Flash-Message"] = quote(message)
        self._send(b"", 303, headers=headers)

    def _body(self) -> dict[str, str]:
        try:
            length = min(int(self.headers.get("Content-Length", "0")), 100_000)
        except ValueError:
            length = 0
        raw = self.rfile.read(length).decode("utf-8", "replace")
        return {key: values[-1] for key, values in parse_qs(raw).items()}

    def _require_user(self) -> Any:
        user = self.current_user()
        if not user:
            raise Forbidden("请先登录")
        user.ensure_active()
        return user

    def _require_role(self, role: Role) -> Any:
        user = self._require_user()
        if user.role not in (role, Role.ADMIN):
            raise Forbidden("当前账号无权访问")
        return user

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        route = parsed.path.rstrip("/") or "/"
        query = parse_qs(parsed.query)
        user = self.current_user()
        try:
            if route == "/":
                self._home(query, user)
            elif route == "/login":
                self._auth_form("登录", "/login")
            elif route == "/register":
                self._register_form()
            elif route == "/logout":
                token = self._cookie()
                if token:
                    self.sessions.pop(token, None)
                self._send(b"", 303, headers={"Location": "/", "Set-Cookie":
                           "market_session=; Max-Age=0; HttpOnly; SameSite=Lax; Path=/"})
            elif route == "/mine":
                self._mine(self._require_user())
            elif route == "/product/new":
                self._new_product(self._require_role(Role.SELLER))
            elif route.startswith("/product/"):
                self._product_detail(int(route.split("/")[2]), user)
            elif route == "/admin":
                self._admin(self._require_role(Role.ADMIN))
            elif route == "/stats":
                self._stats(self._require_role(Role.ADMIN))
            elif route == "/logs":
                self._logs(self._require_role(Role.ADMIN))
            else:
                self._not_found()
        except (ValueError, IndexError):
            self._not_found()
        except DomainError as exc:
            self._show_error(str(exc), user)

    def do_POST(self) -> None:
        route = urlparse(self.path).path.rstrip("/")
        data = self._body()
        user = self.current_user()
        try:
            if route == "/login":
                account = self.app.auth.login(data.get("name", ""), data.get("password", ""))
                token = secrets.token_urlsafe(32)
                self.sessions[token] = account.id
                self._send(b"", 303, headers={
                    "Location": "/", "Set-Cookie":
                    f"market_session={token}; HttpOnly; SameSite=Lax; Path=/",
                })
            elif route == "/register":
                self.app.auth.register(data.get("name", ""), data.get("password", ""),
                                       data.get("role", "buyer"))
                self._send(page("注册", '<h1>注册成功</h1><a href="/login">去登录</a>'))
            elif route.startswith("/product/") and route.endswith("/reserve"):
                actor = self._require_role(Role.BUYER)
                product_id = int(route.split("/")[2])
                self.app.reservations.reserve(actor, product_id, data.get("request_key"))
                self._redirect("/mine")
            elif route.startswith("/product/") and route.endswith("/report"):
                actor = self._require_user()
                product_id = int(route.split("/")[2])
                self.app.review.report(actor, product_id, data.get("reason", ""))
                self._redirect(f"/product/{product_id}")
            elif route == "/product/new":
                actor = self._require_role(Role.SELLER)
                product_id = self.app.products.create(
                    actor, data.get("title", ""), data.get("description", ""),
                    data.get("category", ""), data.get("price", ""),
                )
                self._redirect(f"/product/{product_id}")
            elif route.startswith("/product/") and route.endswith("/submit"):
                self.app.products.submit(self._require_role(Role.SELLER), int(route.split("/")[2]))
                self._redirect("/mine")
            elif route.startswith("/product/") and route.endswith("/offline"):
                self.app.products.take_offline(self._require_user(), int(route.split("/")[2]))
                self._redirect("/mine")
            elif route.startswith("/reservation/"):
                self._reservation_action(route, self._require_user())
            elif route.startswith("/review/"):
                self._review_action(route, self._require_role(Role.ADMIN))
            else:
                self._not_found()
        except (ValueError, IndexError):
            self._not_found()
        except DomainError as exc:
            self._show_error(str(exc), user)

    def _home(self, query: dict[str, list[str]], user: Any) -> None:
        term = query.get("q", [""])[0]
        category = query.get("category", [""])[0]
        result = self.app.products.search(term, category)
        form = ('<form method="get" class="card"><div class="row"><div style="flex:2">'
                '<label>关键词</label><input name="q" value="' + esc(term) + '"></div>'
                '<div style="flex:1"><label>分类</label><input name="category" value="' +
                esc(category) + '"></div><button>搜索商品</button></div></form>')
        cards = "".join(product_card(row, user) for row in result.items)
        if not cards:
            cards = '<p class="card muted">没有找到符合条件的在售商品。</p>'
        pagination = (f'<p class="muted">共 {result.total} 件商品 · 第 {result.page}/'
                      f'{result.pages} 页</p>')
        self._send(page("商品查询", '<h1>发现校园好物</h1>' + form + pagination +
                         '<section class="grid">' + cards + '</section>', user))

    def _auth_form(self, title: str, action: str) -> None:
        body = (f'<h1>{title}</h1><form method="post" action="{action}" class="card">'
                '<label>用户名</label><input name="name" required minlength="3" maxlength="32">'
                '<label>密码</label><input name="password" type="password" required>'
                '<button>登录</button></form>')
        self._send(page(title, body))

    def _register_form(self) -> None:
        body = ('<h1>创建账号</h1><form method="post" class="card">'
                '<label>用户名</label><input name="name" required minlength="3" maxlength="32">'
                '<label>密码（至少8位）</label><input name="password" type="password" required minlength="8">'
                '<label>身份</label><select name="role"><option value="buyer">买家</option>'
                '<option value="seller">卖家</option></select><button>注册</button></form>')
        self._send(page("注册", body))

    def _new_product(self, user: Any) -> None:
        body = ('<h1>发布商品</h1><form method="post" class="card">'
                '<label>商品名称</label><input name="title" maxlength="80" required>'
                '<label>描述</label><textarea name="description" maxlength="2000" required></textarea>'
                '<label>分类</label><input name="category" maxlength="40" required>'
                '<label>价格</label><input name="price" type="number" min="0" step="0.01" required>'
                '<button>保存草稿</button></form><p class="muted">发布后请在商品页提交审核。</p>')
        self._send(page("发布商品", body, user))

    def _product_detail(self, product_id: int, user: Any) -> None:
        row = self.app.products.get(product_id)
        body = (f'<h1>{esc(row["title"])}</h1><article class="card">'
                f'<p><strong>{money(row["price"])}</strong>　状态：'
                f'<span class="tag">{esc(row["status"])}</span></p>'
                f'<p>分类：{esc(row["category"])}</p><p>{esc(row["description"])}</p>'
                f'<p class="muted">卖家：{esc(row["seller_name"])}</p>')
        if user and row["seller_id"] == user.id and row["status"] in ("draft", "changes"):
            body += f'<form method="post" action="/product/{product_id}/submit"><button>提交审核</button></form>'
        if user and user.role == Role.ADMIN and row["status"] == "pending":
            body += f'<form method="post" action="/review/product/{product_id}/approve"><button>审核通过</button></form>'
            body += f'<form method="post" action="/review/product/{product_id}/reject"><button class="secondary">退回修改</button></form>'
        if user and row["seller_id"] == user.id and row["status"] in ("published", "reserved"):
            body += f'<form method="post" action="/product/{product_id}/offline"><button class="secondary">下架商品</button></form>'
        body += '</article>'
        self._send(page("商品详情", body, user))

    def _mine(self, user: Any) -> None:
        body = '<h1>我的商品 / 预约</h1>'
        if user.can_sell():
            products = self.app.products.mine(user)
            body += '<h2>我发布的商品</h2><div class="card"><table><tr><th>商品</th><th>价格</th><th>状态</th><th>操作</th></tr>'
            for row in products:
                body += (f'<tr><td><a href="/product/{row["id"]}">{esc(row["title"])}</a></td>'
                         f'<td>{money(row["price"])}</td><td>{esc(row["status"])}</td>'
                         '<td>')
                if row["status"] in ("draft", "changes"):
                    body += f'<form method="post" action="/product/{row["id"]}/submit"><button>提交审核</button></form>'
                body += '</td></tr>'
            body += '</table></div>'
        reservations = self.app.reservations.mine(user)
        body += '<h2>预约记录</h2><div class="card"><table><tr><th>商品</th><th>买家</th><th>状态</th><th>操作</th></tr>'
        for row in reservations:
            body += (f'<tr><td><a href="/product/{row["product_id"]}">{esc(row["title"])}</a></td>'
                     f'<td>{esc(row["buyer_name"])}</td><td>{esc(row["status"])}</td><td>')
            if user.role in (Role.SELLER, Role.ADMIN) and row["status"] == "active":
                body += f'<form method="post" action="/reservation/{row["id"]}/trade"><button>确认交易</button></form>'
            if user.role == Role.BUYER and row["status"] == "active":
                body += f'<form method="post" action="/reservation/{row["id"]}/cancel"><button class="secondary">取消预约</button></form>'
            if user.role == Role.BUYER and row["status"] == "trading":
                body += f'<form method="post" action="/reservation/{row["id"]}/complete"><button>确认完成</button></form>'
            body += '</td></tr>'
        body += '</table></div>'
        self._send(page("我的记录", body, user))

    def _reservation_action(self, route: str, actor: Any) -> None:
        _, _, id_text, action = route.split("/")
        reservation_id = int(id_text)
        if action == "cancel":
            self.app.reservations.cancel(actor, reservation_id)
        elif action == "trade":
            self.app.reservations.confirm_trade(actor, reservation_id)
        elif action == "complete":
            self.app.reservations.confirm_complete(actor, reservation_id)
        else:
            self._not_found()
            return
        self._redirect("/mine")

    def _admin(self, user: Any) -> None:
        pending_products = self.app.products.pending(user)
        reports = self.app.review.pending(user)
        body = '<h1>管理中心</h1><h2>待审核商品</h2><section class="grid">'
        for row in pending_products:
            body += product_card(row, user)
        if not pending_products:
            body += '<p class="card muted">暂无待审核商品。</p>'
        body += '</section><h2>待处理举报</h2><section class="grid">'
        for row in reports:
            body += (f'<article class="card"><h3>{esc(row["title"])}</h3>'
                     f'<p>{esc(row["reason"])}</p><p>举报人：{esc(row["reporter_name"])}</p>'
                     f'<form method="post" action="/review/report/{row["id"]}/accept">'
                     '<button>接受并下架</button></form>'
                     f'<form method="post" action="/review/report/{row["id"]}/reject">'
                     '<button class="secondary">驳回举报</button></form></article>')
        if not reports:
            body += '<p class="card muted">暂无待处理举报。</p>'
        body += '</section>'
        self._send(page("管理中心", body, user))

    def _review_action(self, route: str, actor: Any) -> None:
        pieces = route.strip("/").split("/")
        kind, item_id, action = pieces[1], int(pieces[2]), pieces[3]
        accepted = action in ("approve", "accept")
        if kind == "product":
            self.app.products.review(actor, item_id, accepted)
        elif kind == "report":
            self.app.review.handle(actor, item_id, accepted)
        else:
            self._not_found()
            return
        self._redirect("/admin")

    def _stats(self, user: Any) -> None:
        data = self.app.statistics.dashboard(user)
        body = '<h1>全站统计</h1><section class="grid">'
        body += '<article class="card"><h2>商品状态</h2><table>'
        for row in data["products"]:
            body += f'<tr><td>{esc(row["status"])}</td><td>{row["total"]}</td></tr>'
        body += '</table></article><article class="card"><h2>预约状态</h2><table>'
        for row in data["reservations"]:
            body += f'<tr><td>{esc(row["status"])}</td><td>{row["total"]}</td></tr>'
        body += '</table></article><article class="card"><h2>商品分类</h2><table>'
        for row in data["categories"]:
            body += f'<tr><td>{esc(row["category"])}</td><td>{row["total"]}</td></tr>'
        body += '</table></article></section>'
        self._send(page("统计", body, user))

    def _logs(self, user: Any) -> None:
        rows = self.app.audit.recent(user)
        body = '<h1>操作日志</h1><div class="card"><table><tr><th>时间</th><th>操作者</th><th>操作</th><th>目标</th><th>状态</th><th>结果</th></tr>'
        for row in rows:
            body += (f'<tr><td>{esc(row["created_at"])}</td><td>{esc(row["operator_name"])}</td>'
                     f'<td>{esc(row["action"])}</td><td>{esc(row["target_type"])} #{row["target_id"]}</td>'
                     f'<td>{esc(row["before_status"])} → {esc(row["after_status"])}</td>'
                     f'<td>{esc(row["result"])}</td></tr>')
        body += '</table></div>'
        self._send(page("操作日志", body, user))

    def _show_error(self, message: str, user: Any = None) -> None:
        self._send(page("操作未完成", '<h1>操作未完成</h1><p>请检查输入或当前状态后重试。</p>',
                         user, message, True), 400)

    def _not_found(self) -> None:
        self._send(page("页面不存在", '<h1>页面不存在</h1><a href="/">返回首页</a>'), 404)


def create_server(app: Application, host: str = "127.0.0.1",
                  port: int = 8000) -> ThreadingHTTPServer:
    handler = type("BoundMarketHandler", (MarketHandler,), {"app": app, "sessions": {}})
    return ThreadingHTTPServer((host, port), handler)
