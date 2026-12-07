"""Owner-authorized, bounded execution inside the isolated ShareZip workspace.
No host shell, network, home-directory access or privilege escalation.
"""
import os
import re
import signal
import selectors
import subprocess
import time
from pathlib import Path
from mcp.server.auth.middleware.auth_context import get_access_token
from chatgpt_compat import CLIENT_ID, RESOURCE

ROOT=Path("/home/rohan/ShareZip/WorkspaceMCP/workspace")
MAX_OUTPUT=65536
MAX_SECONDS=20
MAX_ARGS=64

def sandbox_execute(argv:list[str], timeout_seconds:int=15)->dict:
    if not isinstance(argv,list) or not 1<=len(argv)<=MAX_ARGS:
        raise ValueError("Provide 1 to 64 command arguments")
    if not all(isinstance(a,str) and "\x00" not in a for a in argv):
        raise ValueError("Invalid command argument")
    if sum(len(a.encode("utf-8")) for a in argv)>8192:
        raise ValueError("Argument size limit exceeded")
    if not re.fullmatch(r"[A-Za-z0-9_.+-]{1,80}",argv[0]) or argv[0] in (".",".."):
        raise ValueError("Use a command name from the sandbox PATH")
    if type(timeout_seconds) is not int or not 1<=timeout_seconds<=MAX_SECONDS:
        raise ValueError("Timeout must be between 1 and 20 seconds")
    if ROOT.is_symlink() or not ROOT.is_dir():
        raise RuntimeError("Approved workspace unavailable")
    cmd=["/usr/bin/prlimit","--as=1073741824","--cpu=20","--fsize=16777216","--nofile=128","--",
         "/usr/bin/bwrap","--unshare-all","--die-with-parent","--new-session",
         "--ro-bind","/usr","/usr","--symlink","usr/bin","/bin",
         "--symlink","usr/lib","/lib","--symlink","usr/lib64","/lib64",
         "--proc","/proc","--dev","/dev","--tmpfs","/tmp","--dir","/home",
         "--bind",str(ROOT),"/workspace","--chdir","/workspace",
         "--clearenv","--setenv","PATH","/usr/bin:/bin","--setenv","HOME","/tmp",
         "--setenv","LANG","C.UTF-8","--",*argv]
    started=time.monotonic()
    proc=subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                          start_new_session=True,env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8"})
    output=bytearray();reason=None
    try:
        with selectors.DefaultSelector() as sel:
            sel.register(proc.stdout,selectors.EVENT_READ)
            while sel.get_map():
                remaining=timeout_seconds-(time.monotonic()-started)
                if remaining<=0:
                    reason="timeout";break
                for key,_ in sel.select(min(remaining,0.25)):
                    chunk=os.read(key.fd,min(8192,MAX_OUTPUT+1-len(output)))
                    if not chunk:
                        sel.unregister(key.fileobj);break
                    output.extend(chunk)
                    if len(output)>MAX_OUTPUT:
                        reason="output_limit";break
                if reason:break
        if not reason:
            try:proc.wait(timeout=max(0.1,timeout_seconds-(time.monotonic()-started)))
            except subprocess.TimeoutExpired:reason="timeout"
    finally:
        if proc.poll() is None:
            try:os.killpg(proc.pid,signal.SIGKILL)
            except ProcessLookupError:pass
        proc.wait(timeout=3)
        proc.stdout.close()
    return {"exit_code":proc.returncode,"status":reason or ("completed" if proc.returncode==0 else "failed"),
            "output":bytes(output[:MAX_OUTPUT]).decode("utf-8","replace"),
            "duration_seconds":round(time.monotonic()-started,3),
            "workspace":"/workspace","network":False}

def workspace_command(argv:list[str],timeout_seconds:int=15)->dict:
    """Run a bounded command in the isolated writable ShareZip workspace. Requires the separately approved workspace:execute OAuth scope. No host home, system administration or network access."""
    token=get_access_token()
    if not token or token.client_id!=CLIENT_ID or str(getattr(token,"resource",None))!=RESOURCE or "workspace:execute" not in token.scopes:
        raise PermissionError("Owner authorization for workspace:execute required")
    return sandbox_execute(argv,timeout_seconds)
