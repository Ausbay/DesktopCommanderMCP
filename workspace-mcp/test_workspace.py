import sys,os,secrets
from pathlib import Path
sys.path.insert(0,'/home/rohan/ShareZip/WorkspaceMCP')
from server import directory_list,file_read,file_create,file_edit,ROOT
name='disposable-'+secrets.token_hex(5)+'.txt'
link='disposable-link-'+secrets.token_hex(5)
outside=Path('/tmp/sharezip-mcp-outside-'+secrets.token_hex(5))
outside.write_text('outside-unchanged')
try:
    assert file_create(name,'initial')['created']==name
    assert file_read(name)['content']=='initial'
    assert file_edit(name,'updated')['edited']==name
    assert file_read(name)['content']=='updated'
    assert any(x['name']==name for x in directory_list()['entries'])
    print('PASS list/read/create/edit')
    for bad in ['../'+name,'/etc/passwd','foo/../../etc/passwd', '.']:
        try:file_read(bad);raise AssertionError('Traversal allowed '+bad)
        except (ValueError,FileNotFoundError,NotADirectoryError):pass
    print('PASS traversal denials')
    (ROOT/link).symlink_to(outside)
    for tool in (file_read,):
        try:tool(link);raise AssertionError('Symlink read allowed')
        except (OSError,ValueError):pass
    try:file_edit(link,'change');raise AssertionError('Symlink edit allowed')
    except (OSError,ValueError):pass
    assert outside.read_text()=='outside-unchanged'
    print('PASS symlink denials/outside unchanged')
    try:file_create(name,'overwrite');raise AssertionError('Overwrite allowed')
    except FileExistsError:pass
    print('PASS create is exclusive')
finally:
    (ROOT/name).unlink(missing_ok=True);(ROOT/link).unlink(missing_ok=True);outside.unlink(missing_ok=True)
