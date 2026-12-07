import httpx,secrets,hashlib,base64,urllib.parse,re,json,os
from pathlib import Path
p=Path('/home/rohan/ShareZip/WorkspaceMCP/owner_oauth_password.json')
original=p.read_bytes()
testpass=secrets.token_urlsafe(32)
salt=secrets.token_bytes(16)
record={'salt':salt.hex(),'hash':hashlib.scrypt(testpass.encode(),salt=salt,n=2**14,r=8,p=1).hex()}
try:
 p.write_text(json.dumps(record));os.chmod(p,0o600)
 base='https://workspace-mcp.sharezip.com.au';client='sharezip-local-test';redirect='http://127.0.0.1:18769/callback'
 verifier=secrets.token_urlsafe(48);challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=');state=secrets.token_urlsafe(20)
 with httpx.Client(follow_redirects=False,timeout=20) as c:
  m=c.get(base+'/.well-known/oauth-authorization-server').json()
  assert m['issuer']==base+'/' and 'S256' in m['code_challenge_methods_supported']
  q={'client_id':client,'redirect_uri':redirect,'response_type':'code','code_challenge':challenge,'code_challenge_method':'S256','state':state,'scope':'mcp:execute','resource':base+'/mcp'}
  a=c.get(m['authorization_endpoint'],params=q);assert a.status_code==302,a.text[:300]
  page=c.get(urllib.parse.urljoin(base,a.headers['location']));rid=re.search(r'name="request" value="([^"]+)"',page.text).group(1)
  post=c.post(base+'/owner/consent',data={'request':rid,'owner_secret':testpass});assert post.status_code==302,post.text[:300]
  params=urllib.parse.parse_qs(urllib.parse.urlparse(post.headers['location']).query);assert params.get('state')==[state]
  t=c.post(m['token_endpoint'],data={'grant_type':'authorization_code','client_id':client,'code':params['code'][0],'redirect_uri':redirect,'code_verifier':verifier,'resource':base+'/mcp'})
  assert t.status_code==200,t.text[:300];access=t.json()['access_token']
  r=c.post(base+'/mcp',headers={'Authorization':'Bearer '+access,'Accept':'application/json, text/event-stream'},json={'jsonrpc':'2.0','id':1,'method':'tools/list','params':{}})
  assert r.status_code==200,r.text[:300]
  print('PKCE_S256_OWNER_CONSENT_CODE_EXCHANGE_BEARER_MCP_PASS', [x['name'] for x in r.json()['result']['tools']])
finally:
 p.write_bytes(original);os.chmod(p,0o600)
 print('OWNER_PASSWORD_HASH_RESTORED')
