"""Owner-gated OAuth authorization provider for Universal Execution MCP.

Native MCP SDK 1.30.0 provider, with short-lived single-use authorization codes,
PKCE S256 (SDK enforces verifier at /token), no dynamic registration by default.
"""
import base64
import hashlib
import hmac
import html
import json
import secrets
import time
from collections import defaultdict, deque
from pathlib import Path
from urllib.parse import urlencode, urlsplit, urlunsplit, parse_qsl

from mcp.server.auth.provider import (
    OAuthAuthorizationServerProvider, AuthorizationCode, RefreshToken,
    AccessToken, AuthorizationParams, TokenError,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from starlette.requests import Request
from starlette.responses import HTMLResponse, PlainTextResponse, RedirectResponse

LIFETIME_CODE = 120
LIFETIME_TOKEN = 900
LIFETIME_REFRESH = 8 * 3600
OWNER_TOKEN_PATH = Path('/home/rohan/ShareZip/WorkspaceMCP/token')
CLIENT_CONFIG = Path('/home/rohan/ShareZip/WorkspaceMCP/oauth_clients.json')


def redirect_with_params(url, **parameters):
    p = urlsplit(str(url))
    q = list(parse_qsl(p.query, keep_blank_values=True)) + list(parameters.items())
    return urlunsplit((p.scheme, p.netloc, p.path, urlencode(q), p.fragment))


def challenge_for(verifier):
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode('ascii')).digest()).decode('ascii').rstrip('=')


class OwnerOAuthProvider(OAuthAuthorizationServerProvider[AuthorizationCode, RefreshToken, AccessToken]):
    def __init__(self, clients=None, clock=time.time):
        self.clients = dict(clients or {})
        self.clock = clock
        self.pending = {}
        self.codes = {}
        self.access = {}
        self.refresh = {}
        self.attempts = defaultdict(deque)

    @classmethod
    def configured(cls):
        if not CLIENT_CONFIG.exists():
            return cls()
        if CLIENT_CONFIG.stat().st_mode & 0o077:
            raise RuntimeError('OAuth client configuration must not be group/world accessible')
        data = json.loads(CLIENT_CONFIG.read_text())
        clients = {}
        for c in data['clients']:
            client = OAuthClientInformationFull.model_validate(c)
            if not client.client_id or not client.redirect_uris:
                raise ValueError('OAuth client needs ID and redirect URI')
            if client.token_endpoint_auth_method not in ('none', None):
                raise ValueError('Only public PKCE clients supported')
            if any(str(uri).startswith('http://') and not str(uri).startswith(('http://localhost:', 'http://127.0.0.1:')) for uri in client.redirect_uris):
                raise ValueError('Plain HTTP redirect allowed only for loopback')
            clients[client.client_id] = client
        return cls(clients)

    async def get_client(self, client_id):
        return self.clients.get(client_id)

    async def register_client(self, client_info):
        # Explicit local allowlisting is required. Never enable arbitrary registration.
        if not client_info.client_id or client_info.client_id not in self.clients:
            raise TokenError('unauthorized_client', 'Client must be allowlisted by owner')
        if self.clients[client_info.client_id].model_dump() != client_info.model_dump():
            raise TokenError('invalid_client')

    async def authorize(self, client, params):
        if client.client_id not in self.clients or self.clients[client.client_id] != client:
            raise TokenError('unauthorized_client')
        cc = params.code_challenge
        if not cc or not 43 <= len(cc) <= 128 or any(c not in 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_' for c in cc):
            raise TokenError('invalid_request', 'Valid S256 code challenge required')
        self._purge()
        request_id = secrets.token_urlsafe(32)
        self.pending[request_id] = (self.clock() + LIFETIME_CODE, client.client_id, params)
        return '/owner/consent?' + urlencode({'request': request_id})

    def _purge(self):
        now = self.clock()
        for store in (self.pending, self.codes, self.access, self.refresh):
            for key, value in list(store.items()):
                expiry = value[0] if isinstance(value, tuple) else value.expires_at
                if expiry is not None and expiry <= now:
                    store.pop(key, None)

    async def load_authorization_code(self, client, authorization_code):
        self._purge()
        code = self.codes.get(authorization_code)
        if code and code.client_id == client.client_id:
            return code
        return None

    async def exchange_authorization_code(self, client, authorization_code):
        existing = self.codes.pop(authorization_code.code, None)
        if existing is None or existing.client_id != client.client_id or existing.expires_at <= self.clock():
            raise TokenError('invalid_grant', 'Code expired or already used')
        return self._issue(client.client_id, existing.scopes)

    def _issue(self, client_id, scopes):
        now = int(self.clock())
        access = secrets.token_urlsafe(48)
        refresh = secrets.token_urlsafe(48)
        self.access[access] = AccessToken(token=access, client_id=client_id, scopes=scopes, expires_at=now + LIFETIME_TOKEN, subject='owner')
        self.refresh[refresh] = RefreshToken(token=refresh, client_id=client_id, scopes=scopes, expires_at=now + LIFETIME_REFRESH, subject='owner')
        return OAuthToken(access_token=access, refresh_token=refresh, expires_in=LIFETIME_TOKEN, scope=' '.join(scopes))

    async def load_access_token(self, token):
        if hmac.compare_digest(token, OWNER_TOKEN_PATH.read_text().strip()):
            return AccessToken(token=token, client_id='existing-local-owner', scopes=[], subject='owner', expires_at=None)
        self._purge()
        result = self.access.get(token)
        return result if result and result.expires_at > self.clock() else None

    async def load_refresh_token(self, client, refresh_token):
        self._purge()
        result = self.refresh.get(refresh_token)
        return result if result and result.client_id == client.client_id else None

    async def exchange_refresh_token(self, client, refresh_token, scopes):
        existing = self.refresh.pop(refresh_token.token, None)
        if existing is None or existing.client_id != client.client_id or existing.expires_at <= self.clock():
            raise TokenError('invalid_grant')
        if not set(scopes).issubset(set(existing.scopes)):
            raise TokenError('invalid_scope')
        return self._issue(client.client_id, scopes or existing.scopes)

    async def revoke_token(self, token):
        self.access.pop(token.token, None)
        self.refresh.pop(token.token, None)

    async def consent(self, request: Request):
        rid = request.query_params.get('request', '') if request.method == 'GET' else ''
        if request.method == 'POST':
            data = await request.form()
            rid = str(data.get('request', ''))
        self._purge()
        pending = self.pending.get(rid)
        headers = {'Cache-Control': 'no-store', 'Content-Security-Policy': "default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'", 'X-Frame-Options': 'DENY'}
        if not pending:
            return PlainTextResponse('Expired or invalid authorization request', status_code=400, headers=headers)
        expiry, client_id, params = pending
        if request.method == 'GET':
            safe = html.escape
            form = ('<!doctype html><title>ShareZip owner authorization</title><h1>Authorize '+safe(client_id)+'</h1>'
                    '<p>Access to the restricted ShareZip workspace.</p>'
                    + ('<p>Requested permissions: '+safe(' '.join(params.scopes or []))+'</p><p>Command permission allows isolated workspace execution, not host administration or network access.</p>' if client_id == 'sharezip-chatgpt' else '') +
                    '<form method="post" action="/owner/consent">'
                    '<input type="hidden" name="request" value="'+safe(rid)+'">'
                    '<label>Owner access token <input type="password" name="owner_secret" required autocomplete="off"></label>'
                    '<button type="submit">Authorize</button></form>')
            return HTMLResponse(form, headers=headers)
        ip = request.client.host if request.client else 'local'
        attempts = self.attempts[ip]
        now = self.clock()
        while attempts and attempts[0] < now - 60:
            attempts.popleft()
        if len(attempts) >= 5:
            return PlainTextResponse('Too many authorization attempts', status_code=429, headers=headers)
        attempts.append(now)
        supplied = str(data.get('owner_secret', ''))
        expected = OWNER_TOKEN_PATH.read_text().strip()
        if not hmac.compare_digest(supplied, expected):
            return PlainTextResponse('Owner authentication failed', status_code=403, headers=headers)
        self.pending.pop(rid, None)
        code_string = secrets.token_urlsafe(48)
        self.codes[code_string] = AuthorizationCode(code=code_string, scopes=params.scopes or [],
            expires_at=now + LIFETIME_CODE, client_id=client_id, code_challenge=params.code_challenge,
            redirect_uri=params.redirect_uri, redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
            resource=params.resource, subject='owner')
        query = {'code': code_string}
        if params.state is not None:
            query['state'] = params.state
        return RedirectResponse(redirect_with_params(params.redirect_uri, **query), status_code=302, headers=headers)
