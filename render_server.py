
import os
import hmac

from starlette.responses import JSONResponse
from mcp.server.transport_security import TransportSecuritySettings
from minimax_mcp.server import mcp

TOKEN = os.environ.get("MCP_ACCESS_TOKEN")

if not TOKEN:
    raise RuntimeError("MCP_ACCESS_TOKEN is required")

mcp_app = mcp.streamable_http_app(
    transport_security=TransportSecuritySettings(
        enable_dns_rebinding_protection=False
    )
)


class BearerAuth:
    def __init__(self, app, token):
        self.app = app
        self.token = token

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope.get("path", "").startswith("/mcp"):
            headers = dict(scope.get("headers", []))
            authorization = headers.get(
                b"authorization", b""
            ).decode("latin-1")

            expected = f"Bearer {self.token}"

            if not hmac.compare_digest(authorization, expected):
                response = JSONResponse(
                    {"error": "Unauthorized"},
                    status_code=401
                )
                await response(scope, receive, send)
                return

        await self.app(scope, receive, send)


app = BearerAuth(mcp_app, TOKEN)
