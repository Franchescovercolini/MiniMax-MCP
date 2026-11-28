
import os
import hmac

import uvicorn
from starlette.responses import JSONResponse
from mcp.server.transport_security import TransportSecuritySettings
from minimax_mcp.server import mcp

TOKEN = os.environ["MCP_ACCESS_TOKEN"]

security = TransportSecuritySettings(
    enable_dns_rebinding_protection=False
)

mcp_app = mcp.streamable_http_app(
    transport_security=security,
    host="0.0.0.0",
)


class BearerAuth:
    def __init__(self, app, token):
        self.app = app
        self.token = token

    async def __call__(self, scope, receive, send):
        if (
            scope["type"] == "http"
            and scope.get("path", "").startswith("/mcp")
        ):
            headers = dict(scope.get("headers", []))
            authorization = headers.get(
                b"authorization", b""
            ).decode("latin-1")

            expected = f"Bearer {self.token}"

            if not hmac.compare_digest(
                authorization, expected
            ):
                response = JSONResponse(
                    {"error": "Unauthorized"},
                    status_code=401,
                )
                await response(scope, receive, send)
                return

        await self.app(scope, receive, send)


app = BearerAuth(mcp_app, TOKEN)


if __name__ == "__main__":
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=int(os.environ.get("PORT", "10000")),
    )
