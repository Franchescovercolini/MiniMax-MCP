import os
import hmac

import uvicorn
from starlette.responses import JSONResponse
from mcp.server.transport_security import TransportSecuritySettings
from minimax_mcp.server import mcp


# Token privado de acceso
TOKEN = os.environ.get("MCP_ACCESS_TOKEN")

if not TOKEN:
    raise RuntimeError("MCP_ACCESS_TOKEN is required")


# Crear el servidor MCP mediante Streamable HTTP
mcp_app = mcp.streamable_http_app(
    streamable_http_path="/mcp",
    transport_security=TransportSecuritySettings(
        enable_dns_rebinding_protection=False
    ),
    host="0.0.0.0",
)


# Protección mediante Bearer Token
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


# Aplicar autenticación
app = BearerAuth(mcp_app, TOKEN)


# Iniciar servidor para Render
if __name__ == "__main__":
    port = int(os.environ.get("PORT", "10000"))

    uvicorn.run(
        app,
        host="0.0.0.0",
        port=port,
                )
    
