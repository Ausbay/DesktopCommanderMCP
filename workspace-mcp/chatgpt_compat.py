"""Compatibility layer for the owner-only Workspace MCP OAuth service.
Preserve the existing SDK resource and owner authentication. The fixed public
ChatGPT client uses PKCE S256 and RFC 9207 issuer identification.
"""
import json
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

ISSUER = "https://workspace-mcp.sharezip.com.au/"
RESOURCE = ISSUER + "mcp"
CALLBACK = "https://chatgpt.com/connector_platform_oauth_redirect"
CLIENT_ID = "sharezip-chatgpt"
PUBLIC_CLIENT = {
    "client_id": CLIENT_ID,
    "client_name": "ShareZip Workspace MCP for ChatGPT",
    "redirect_uris": [CALLBACK],
    "token_endpoint_auth_method": "none",
    "grant_types": ["authorization_code", "refresh_token"],
    "response_types": ["code"],
    "scope": "workspace:files workspace:execute",
}
AUTH_META = "/.well-known/oauth-authorization-server"
PROTECTED = "/.well-known/oauth-protected-resource"

def callback_with_issuer(location):
    p = urlsplit(location)
    if urlunsplit((p.scheme, p.netloc, p.path, "", "")) != CALLBACK or p.fragment:
        return location
    q = [(k,v) for k,v in parse_qsl(p.query, keep_blank_values=True) if k != "iss"]
    q.append(("iss", ISSUER))
    return urlunsplit((p.scheme,p.netloc,p.path,urlencode(q),""))

class ChatGPTCompatibility:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        path = scope.get("path", "")
        # Both advertised resource-metadata paths are valid. The SDK owns
        # the resource-specific path; preserve its actual metadata.
        if path == PROTECTED:
            scope = dict(scope, path=PROTECTED + "/mcp", raw_path=(PROTECTED+"/mcp").encode())
        if path == AUTH_META and scope.get("method") == "GET":
            start, pieces = None, []
            async def capture(message):
                nonlocal start
                if message["type"] == "http.response.start":
                    start = message
                elif message["type"] == "http.response.body":
                    pieces.append(message.get("body",b""))
                    if not message.get("more_body",False):
                        body=b"".join(pieces)
                        if start["status"] == 200:
                            metadata=json.loads(body)
                            if metadata.get("issuer") != ISSUER:
                                raise RuntimeError("Unexpected OAuth issuer")
                            methods=metadata.setdefault("token_endpoint_auth_methods_supported",[])
                            if "none" not in methods:
                                methods.append("none")
                            metadata["authorization_response_iss_parameter_supported"]=True
                            metadata["scopes_supported"]=sorted(set(metadata.get("scopes_supported") or []) | {"workspace:files","workspace:execute"})
                            body=json.dumps(metadata,separators=(",",":")).encode()
                            start["headers"]=[(k,v) for k,v in start["headers"] if k.lower() not in (b"content-length",b"cache-control")]
                            start["headers"] += [(b"content-length",str(len(body)).encode()),(b"cache-control",b"no-store")]
                        await send(start)
                        await send({"type":"http.response.body","body":body})
            return await self.app(scope,receive,capture)
        async def wrapped_send(message):
            if path in ("/authorize","/owner/consent") and message["type"]=="http.response.start" and 300<=message["status"]<400:
                message=dict(message)
                message["headers"]=[(k,callback_with_issuer(v.decode("latin1")).encode("latin1") if k.lower()==b"location" else v) for k,v in message["headers"]]
            await send(message)
        return await self.app(scope,receive,wrapped_send)
