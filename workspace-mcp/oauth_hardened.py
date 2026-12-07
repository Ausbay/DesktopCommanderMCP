"""Hardened localhost-only OAuth grant store and owner gate for MCP SDK 1.30.0.

Encrypted, atomic persistence on disk, audience-bound access tokens, rotating
refresh tokens with token-family revocation. Not a remotely deployed service.
"""
import hashlib
import hmac
import json
import os
import secrets
import stat
import time
from pathlib import Path

from cryptography.fernet import Fernet
from mcp.server.auth.provider import AccessToken, AuthorizationCode, RefreshToken, TokenError
from mcp.shared.auth import OAuthToken
from oauth_provider import OwnerOAuthProvider

BASE = Path('/home/rohan/ShareZip/WorkspaceMCP')
RESOURCE = 'https://workspace-mcp.sharezip.com.au/mcp'
KEYFILE = BASE / 'oauth_grants.key'
DATAFILE = BASE / 'oauth_grants.enc'
PASSWORD_HASH = BASE / 'owner_oauth_password.json'
LIFETIME_TOKEN = 900
LIFETIME_REFRESH = 28800


def _private_read(path):
    if path.is_symlink():
        raise RuntimeError('Refusing symlink in private OAuth store')
    s = path.stat()
    if not stat.S_ISREG(s.st_mode) or (s.st_mode & 0o077):
        raise RuntimeError('OAuth credential storage must be regular and mode 0600')
    return path.read_bytes()


def _atomic_private_write(path, data):
    if path.exists():
        _private_read(path)
    temp = path.with_name(path.name + '.' + secrets.token_hex(12) + '.tmp')
    fd = os.open(temp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
    finally:
        if temp.exists():
            temp.unlink()


def setup_private_store():
    BASE.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not KEYFILE.exists():
        _atomic_private_write(KEYFILE, Fernet.generate_key())
    if not PASSWORD_HASH.exists():
        raise RuntimeError('Separate owner password has not been provisioned')
    _private_read(PASSWORD_HASH)
    return Fernet(_private_read(KEYFILE))


def check_owner_password(supplied):
    if not supplied:
        return False
    record = json.loads(_private_read(PASSWORD_HASH))
    salt = bytes.fromhex(record['salt'])
    digest = hashlib.scrypt(supplied.encode('utf8'), salt=salt, n=2**14, r=8, p=1)
    return hmac.compare_digest(digest.hex(), record['hash'])


class SecureOwnerOAuthProvider(OwnerOAuthProvider):
    def __init__(self, clients=None, clock=time.time):
        super().__init__(clients=clients, clock=clock)
        self.cipher = setup_private_store()
        self.families = {}  # refresh token -> associated access token
        self.reverse = {}  # access token -> associated refresh token
        self._restore()

    @classmethod
    def configured(cls):
        base = super().configured()
        return cls(base.clients)

    def _restore(self):
        if not DATAFILE.exists():
            return
        payload = json.loads(self.cipher.decrypt(_private_read(DATAFILE)).decode('utf8'))
        from mcp.server.auth.provider import AuthorizationParams
        self.pending = {
            k:(float(v[0]),str(v[1]),AuthorizationParams.model_validate_json(v[2]))
            for k,v in payload.get('pending',{}).items()
        }
        self.codes = {k:AuthorizationCode.model_validate_json(v) for k,v in payload.get('codes',{}).items()}
        self.access = {k:AccessToken.model_validate_json(v) for k,v in payload.get('access',{}).items()}
        self.refresh = {k:RefreshToken.model_validate_json(v) for k,v in payload.get('refresh',{}).items()}
        self.families = payload.get('families',{})
        self.reverse = payload.get('reverse',{})
        self._purge()

    def _save(self):
        data = {
            'pending': {k:[v[0],v[1],v[2].model_dump_json()] for k,v in self.pending.items()},
            'codes': {k:v.model_dump_json() for k,v in self.codes.items()},
            'access': {k:v.model_dump_json() for k,v in self.access.items()},
            'refresh': {k:v.model_dump_json() for k,v in self.refresh.items()},
            'families':self.families, 'reverse':self.reverse,
        }
        _atomic_private_write(DATAFILE, self.cipher.encrypt(json.dumps(data).encode('utf8')))

    def _purge(self):
        before = (len(self.pending),len(self.codes),len(self.access),len(self.refresh))
        super()._purge()
        for refresh, access in list(self.families.items()):
            if refresh not in self.refresh or access not in self.access:
                self.families.pop(refresh, None)
                self.reverse.pop(access, None)
        after = (len(self.pending),len(self.codes),len(self.access),len(self.refresh))
        if before != after:
            self._save()

    async def authorize(self, client, params):
        if params.resource is not None and params.resource != RESOURCE:
            raise TokenError('invalid_request','Wrong resource audience')
        result = await super().authorize(client,params)
        self._save()
        return result

    async def consent(self, request):
        # Original owner consent checks legacy bearer. Perform the same flow
        # using a distinct scrypt-derived owner password, never the bearer.
        from starlette.responses import PlainTextResponse
        if request.method == 'POST':
            from collections import deque
            data = await request.form()
            address = request.client.host if request.client else 'loopback'
            attempts = self.attempts[address]
            now = self.clock()
            while attempts and attempts[0] < now - 60:
                attempts.popleft()
            if len(attempts) >= 5:
                return PlainTextResponse('Authorization rate limited',status_code=429,headers={'Cache-Control':'no-store'})
            attempts.append(now)
            supplied = str(data.get('owner_secret',''))
            if not check_owner_password(supplied):
                return PlainTextResponse('Owner authentication failed',status_code=403,
                    headers={'Cache-Control':'no-store'})
            # Parent handles all authorization code + redirect logic.
            # An isolated request object is not needed: temporarily expose a
            # secret equivalence only inside a guarded owner-auth helper.
            # Instead, implement consent issuance here explicitly.
            from starlette.responses import RedirectResponse
            from oauth_provider import redirect_with_params, LIFETIME_CODE
            request_id = str(data.get('request',''))
            self._purge()
            pending = self.pending.pop(request_id,None)
            if pending is None:
                return PlainTextResponse('Expired authorization request',status_code=400)
            expires, client_id, params = pending
            if expires <= self.clock():
                return PlainTextResponse('Expired authorization request',status_code=400)
            now = self.clock()
            code = secrets.token_urlsafe(48)
            self.codes[code] = AuthorizationCode(
                code=code, scopes=params.scopes or [], expires_at=now+LIFETIME_CODE,
                client_id=client_id, code_challenge=params.code_challenge,
                redirect_uri=params.redirect_uri, redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
                resource=RESOURCE, subject='owner')
            self._save()
            query={'code':code}
            if params.state is not None:
                query['state']=params.state
            return RedirectResponse(redirect_with_params(params.redirect_uri,**query),
                status_code=302,headers={'Cache-Control':'no-store'})
        return await super().consent(request)

    def _issue(self, client_id, scopes, resource=RESOURCE):
        now=int(self.clock())
        access=secrets.token_urlsafe(48)
        refresh=secrets.token_urlsafe(48)
        self.access[access]=AccessToken(token=access,client_id=client_id,scopes=scopes,
            expires_at=now+LIFETIME_TOKEN,resource=resource,subject='owner')
        self.refresh[refresh]=RefreshToken(token=refresh,client_id=client_id,scopes=scopes,
            expires_at=now+LIFETIME_REFRESH,resource=resource,subject='owner')
        self.families[refresh]=access
        self.reverse[access]=refresh
        self._save()
        return OAuthToken(access_token=access,refresh_token=refresh,expires_in=LIFETIME_TOKEN,scope=' '.join(scopes))

    async def exchange_authorization_code(self, client, authorization_code):
        code=self.codes.pop(authorization_code.code,None)
        if code is None or code.expires_at<=self.clock() or code.client_id!=client.client_id:
            raise TokenError('invalid_grant','Code expired or already used')
        return self._issue(client.client_id,code.scopes,code.resource or RESOURCE)

    async def load_access_token(self, token):
        from oauth_provider import OWNER_TOKEN_PATH
        if hmac.compare_digest(token, _private_read(OWNER_TOKEN_PATH).decode('utf8').strip()):
            return AccessToken(token=token,client_id='existing-local-owner',scopes=[],
                expires_at=None,resource=RESOURCE,subject='owner')
        self._purge()
        return self.access.get(token)

    async def exchange_refresh_token(self, client, refresh_token, scopes):
        old=self.refresh.pop(refresh_token.token,None)
        if old is None or old.client_id!=client.client_id or old.expires_at<=self.clock():
            raise TokenError('invalid_grant','Refresh token already used or expired')
        self._drop_family(refresh_token.token)
        if not set(scopes).issubset(set(old.scopes)):
            self._save()
            raise TokenError('invalid_scope')
        return self._issue(client.client_id,scopes or old.scopes,old.resource or RESOURCE)

    def _drop_family(self, token):
        if token in self.families:
            associated=self.families.pop(token)
            self.reverse.pop(associated,None)
            self.access.pop(associated,None)
            self.refresh.pop(token,None)
        elif token in self.reverse:
            linked=self.reverse.pop(token)
            self.families.pop(linked,None)
            self.access.pop(token,None)
            self.refresh.pop(linked,None)
        else:
            self.access.pop(token,None)
            self.refresh.pop(token,None)

    async def revoke_token(self, token):
        self._drop_family(token.token)
        self._save()
