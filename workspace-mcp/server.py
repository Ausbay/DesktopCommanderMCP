import os, stat, secrets, re
from pathlib import Path
from mcp.server.fastmcp import FastMCP
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.transport_security import TransportSecuritySettings
from oauth_hardened import SecureOwnerOAuthProvider
from chatgpt_compat import ChatGPTCompatibility
from workspace_terminal import workspace_command

ROOT=Path('/home/rohan/ShareZip/WorkspaceMCP/workspace')
MAX_FILE=262144
VALID=re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$')
def parts(path):
    if not isinstance(path,str) or not path or len(path)>1024 or path.startswith('/'):
        raise ValueError('Invalid relative workspace path')
    segments=path.split('/')
    if len(segments)>8 or any(not VALID.fullmatch(s) or s in ('.','..') for s in segments):
        raise ValueError('Traversal or invalid workspace path')
    return segments
def open_parent(path):
    segments=parts(path)
    fd=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        for component in segments[:-1]:
            child=os.open(component,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
            os.close(fd)
            fd=child
        return fd,segments[-1]
    except BaseException:
        os.close(fd); raise
def checked_file(fd,name):
    f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
    info=os.fstat(f)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_size>MAX_FILE:
        os.close(f); raise ValueError('Not a permitted regular file')
    return f
provider=SecureOwnerOAuthProvider.configured()
mcp=FastMCP('ShareZip Workspace',host='127.0.0.1',port=18769,stateless_http=True,json_response=True,
    auth_server_provider=provider,
    transport_security=TransportSecuritySettings(allowed_hosts=['workspace-mcp.sharezip.com.au','127.0.0.1:18769','localhost:18769'],allowed_origins=['https://workspace-mcp.sharezip.com.au']),
    auth=AuthSettings(issuer_url='https://workspace-mcp.sharezip.com.au',resource_server_url='https://workspace-mcp.sharezip.com.au/mcp',
        client_registration_options=ClientRegistrationOptions(enabled=False),
        revocation_options=RevocationOptions(enabled=True),validate_token_resource=True))
@mcp.tool()
def directory_list(path:str='')->dict:
    """List entries strictly inside the approved workspace."""
    if path:
        parent,name=open_parent(path)
        try: target=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent)
        finally: os.close(parent)
    else: target=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        entries=[]
        for name in os.listdir(target):
            if name.startswith('.'): continue
            info=os.stat(name,dir_fd=target,follow_symlinks=False)
            if stat.S_ISREG(info.st_mode) and info.st_nlink==1: kind='file'
            elif stat.S_ISDIR(info.st_mode): kind='directory'
            else: continue
            entries.append({'name':name,'type':kind,'size':info.st_size if kind=='file' else None})
            if len(entries)>1000: raise ValueError('Directory entry limit exceeded')
        return {'path':path,'entries':sorted(entries,key=lambda e:e['name'])}
    finally: os.close(target)
@mcp.tool()
def file_read(path:str)->dict:
    """Read an existing regular UTF-8 workspace file, maximum 256 KiB."""
    parent,name=open_parent(path)
    try:
        fd=checked_file(parent,name)
        with os.fdopen(fd,'rb') as stream: content=stream.read(MAX_FILE+1)
        if len(content)>MAX_FILE: raise ValueError('File too large')
        return {'path':path,'content':content.decode('utf-8')}
    finally: os.close(parent)
@mcp.tool()
def file_create(path:str,content:str)->dict:
    """Create a new workspace file without overwriting an existing entry."""
    data=content.encode('utf-8')
    if len(data)>MAX_FILE: raise ValueError('File too large')
    parent,name=open_parent(path)
    try:
        fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=parent)
        with os.fdopen(fd,'wb') as stream: stream.write(data);stream.flush();os.fsync(stream.fileno())
        return {'created':path,'bytes':len(data)}
    finally: os.close(parent)
@mcp.tool()
def file_edit(path:str,content:str)->dict:
    """Atomically replace an existing regular workspace file, never follow symlinks."""
    data=content.encode('utf-8')
    if len(data)>MAX_FILE: raise ValueError('File too large')
    parent,name=open_parent(path);tmp='.tmp-'+secrets.token_hex(16)
    try:
        fd=checked_file(parent,name); os.close(fd)
        fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=parent)
        with os.fdopen(fd,'wb') as stream: stream.write(data);stream.flush();os.fsync(stream.fileno())
        # Refuse changes to the destination if it was swapped with a symlink meanwhile.
        fd=checked_file(parent,name);os.close(fd)
        os.replace(tmp,name,src_dir_fd=parent,dst_dir_fd=parent)
        os.fsync(parent)
        return {'edited':path,'bytes':len(data)}
    finally:
        try:os.unlink(tmp,dir_fd=parent)
        except FileNotFoundError:pass
        os.close(parent)
mcp.tool()(workspace_command)
mcp.custom_route('/owner/consent',methods=['GET','POST'])(provider.consent)
app=ChatGPTCompatibility(mcp.streamable_http_app())
if __name__=='__main__':
    import uvicorn
    uvicorn.run(app,host='127.0.0.1',port=18769)
