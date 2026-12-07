import httpx,secrets
from pathlib import Path
base='https://workspace-mcp.sharezip.com.au/mcp'
token=Path('/home/rohan/ShareZip/WorkspaceMCP/token').read_text().strip()
h={'Authorization':'Bearer '+token,'Accept':'application/json, text/event-stream'}
with httpx.Client(timeout=20) as c:
 def call(i,n,a):
  r=c.post(base,headers=h,json={'jsonrpc':'2.0','id':i,'method':'tools/call','params':{'name':n,'arguments':a}})
  print(n,'HTTP',r.status_code);assert r.status_code==200,r.text[:300];return r.json()
 name='remote-proof-'+secrets.token_hex(5)+'.txt'
 call(1,'file_create',{'path':name,'content':'remote-create-proof'})
 assert 'remote-create-proof' in str(call(2,'file_read',{'path':name}))
 call(3,'file_edit',{'path':name,'content':'remote-edit-proof'})
 assert 'remote-edit-proof' in str(call(4,'file_read',{'path':name}))
 Path('/home/rohan/ShareZip/WorkspaceMCP/workspace/'+name).unlink()
 print('REMOTE_HTTPS_CREATE_READ_EDIT_READ_PASS')
