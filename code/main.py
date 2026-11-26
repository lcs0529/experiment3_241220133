"""Run the campus second-hand trading application."""
from __future__ import annotations

import argparse
from pathlib import Path

from services import Application
from web import create_server


def arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="校园二手交易系统")
    parser.add_argument("--host", default="127.0.0.1", help="监听地址")
    parser.add_argument("--port", type=int, default=8000, help="监听端口")
    parser.add_argument("--db", default="campus_market.db", help="SQLite 数据库路径")
    return parser.parse_args()


def main() -> None:
    options = arguments()
    database = Path(options.db).expanduser()
    database.parent.mkdir(parents=True, exist_ok=True)
    app = Application(str(database))
    server = create_server(app, options.host, options.port)
    print(f"校园二手交易系统已启动：http://{options.host}:{options.port}")
    print("演示账号：seller/seller123、buyer/buyer123、admin/admin123")
    print("按 Ctrl+C 停止服务")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n正在停止服务…")
    finally:
        server.server_close()
        app.close()


if __name__ == "__main__":
    main()
