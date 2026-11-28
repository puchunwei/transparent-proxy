#!/usr/bin/python3
"""Legacy installer for the config.json layout and transparent-proxy launcher.

Use install.sh for new deployments. The legacy and public installers share a
library directory and maintain separate manifests. See docs/migration.md.
"""
import argparse
import hashlib
import json
import os
import pathlib
import shutil
import sys
import tempfile
sys.dont_write_bytecode=True
from tproxy.config import Error,load
from tproxy.runtime import execute,atomic
from tproxy.service import MARKER,NAMES,units

ROOT=pathlib.Path(__file__).resolve().parent
LIB=pathlib.Path('/usr/local/lib/transparent-proxy')
BIN=pathlib.Path('/usr/local/bin/transparent-proxy')
MANIFEST=LIB/'installation.json'


def digest(path):return hashlib.sha256(path.read_bytes()).hexdigest()


def check_parent(path):
    for p in [path.parent]+list(path.parent.parents):
        if p.is_symlink():raise Error('Refusing symlinked install parent: '+str(p))
        if p.exists():
            st=p.stat()
            if st.st_uid!=0 or st.st_mode & 0o022:raise Error('Install parent must be root-controlled: '+str(p))


def verify_manifest():
    if not MANIFEST.exists():return None
    if MANIFEST.is_symlink() or MANIFEST.stat().st_uid!=0:raise Error('Untrusted installation manifest')
    d=json.loads(MANIFEST.read_text())
    if d.get('manager')!='linux-transparent-proxy-v1':raise Error('Foreign installation manifest')
    allowed={str(BIN),*[str(pathlib.Path('/etc/systemd/system')/(n+'.service')) for n in NAMES]}
    for file,expected in d.get('files',{}).items():
        p=pathlib.Path(file)
        if not (str(p) in allowed or (p.parent==LIB and p.suffix=='.py') or (p.parent==LIB/'tproxy' and p.suffix=='.py')):raise Error('Manifest contains an unexpected path')
        if p.is_symlink() or not p.is_file() or digest(p)!=expected:raise Error('Installed file differs; preserve/review it before upgrade: '+str(p))
    return d


def inactive():
    for n in NAMES:
        r=execute(['systemctl','is-active','--quiet',n+'.service'],check=False)
        if r.returncode==0:raise Error('Stop existing service before install/uninstall: '+n)


def plan(config_path,config):
    files={}
    for p in [ROOT/'cli.py',*sorted((ROOT/'tproxy').glob('*.py'))]:
        files[LIB/p.relative_to(ROOT)]=p.read_bytes()
    files[BIN]=('#!'+config['python_binary']+'\nimport os,sys\nos.execv('+repr(config['python_binary'])+', ['+repr(config['python_binary'])+', "-B", '+repr(str(LIB/'cli.py'))+', "--config", '+repr(str(config_path))+', *sys.argv[1:]])\n').encode()
    for name,body in units(config_path,config).items():files[pathlib.Path('/etc/systemd/system')/(name+'.service')]=body.encode()
    return files


def replace(path,data,mode):
    path.parent.mkdir(parents=True,exist_ok=True,mode=0o755)
    fd,name=tempfile.mkstemp(prefix='.'+path.name+'-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as stream:stream.write(data);stream.flush();os.fsync(stream.fileno());os.fchmod(stream.fileno(),mode)
        os.replace(name,path)
    finally:
        if os.path.exists(name):os.unlink(name)


def install(config_path,dry_run):
    config=load(config_path);files=plan(config_path,config)
    # A legacy deployment may use the same service names with a different manager.
    # Refuse it before overwriting any launcher or code, even when it is stopped.
    manifest=verify_manifest()
    for path in files:
        check_parent(path)
        if path.is_symlink():raise Error('Refusing existing symlink: '+str(path))
        if path.exists() and (not manifest or str(path) not in manifest['files']):raise Error('Refusing unmanaged existing file: '+str(path))
    if dry_run:return {'dry_run':True,'files':[str(p) for p in files],'starts_services':False,'copies_credentials':False}
    inactive()
    backup={p:(p.read_bytes(),p.stat().st_mode & 0o777) if p.exists() else None for p in files}
    old_manifest=MANIFEST.read_bytes() if MANIFEST.exists() else None
    try:
        for path,data in files.items():replace(path,data,0o755 if path==BIN else 0o644)
        atomic(MANIFEST,{'manager':'linux-transparent-proxy-v1','config':str(config_path),'files':{str(p):digest(p) for p in files}})
        execute(['systemctl','daemon-reload'])
    except BaseException:
        for path,old in backup.items():
            if old:replace(path,*old)
            elif path.exists():path.unlink()
        if old_manifest:replace(MANIFEST,old_manifest,0o600)
        elif MANIFEST.exists():MANIFEST.unlink()
        execute(['systemctl','daemon-reload'],check=False)
        raise
    return {'installed':True,'network_changed':False,'next':'doctor, isolated acceptance, trial, remote check, commit'}


def uninstall(dry_run):
    d=verify_manifest()
    if not d:raise Error('No managed installation')
    if dry_run:return {'dry_run':True,'remove_files':list(d['files']),'preserves':['configuration','runtime evidence','existing Xray']}
    inactive()
    from tproxy.runtime import Runtime
    rt=Runtime(load(d['config']),d['config'])
    with rt.lock():
        rt.cleanup()
        from tproxy.observe import cleanup
        cleanup(rt)
    execute(['systemctl','disable','transparent-proxy.service'],check=False)
    for name in d['files']:pathlib.Path(name).unlink()
    MANIFEST.unlink()
    for p in [LIB/'tproxy',LIB]:
        try:p.rmdir()
        except OSError:pass
    execute(['systemctl','daemon-reload'])
    return {'uninstalled':True,'config_and_evidence_retained':True}

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=['install','uninstall']);p.add_argument('--config',default='/etc/transparent-proxy/config.json');p.add_argument('--dry-run',action='store_true');a=p.parse_args()
    try:
        if os.geteuid()!=0:raise Error('Run installer with sudo; it never escalates itself')
        if os.uname().sysname!='Linux':raise Error('Linux only')
        result=install(pathlib.Path(a.config),a.dry_run) if a.action=='install' else uninstall(a.dry_run)
        print(json.dumps(result,indent=2))
    except (Error,OSError,ValueError) as e:
        print(json.dumps({'error':str(e) if isinstance(e,Error) else 'Install operation failed ('+type(e).__name__+')'}),file=sys.stderr);sys.exit(1)
