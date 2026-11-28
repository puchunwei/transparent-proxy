#!/usr/bin/env python3
"""Root-only durable opt-in reconciler. Does not start services or alter networking.

A new PID1/netns lifecycle may create a new committed startup authorization. A
same-runtime transaction is never renewed: expiry/revocation remains final. A
missing/malformed desired record or unbound legacy activation fails closed.
"""
import argparse
import json
import os
from pathlib import Path
import sys
import time
import uuid
import activation
from manager import GuardError

DEFAULT_LIFECYCLE = Path('/etc/transparent-proxy/lifecycle.json')


def load_lifecycle(path, owner=0):
    path=Path(path)
    activation.validate_path(path, owner)
    fd=os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, encoding='utf-8') as stream:
        activation.validate_leaf(os.fstat(stream.fileno()))
        value=json.loads(stream.read(8193), object_pairs_hook=activation.unique_keys)
    if (not isinstance(value,dict) or set(value)!={'version','enabled'} or
            type(value['version']) is not int or value['version']!=1 or type(value['enabled']) is not bool):
        raise GuardError('lifecycle-format')
    return value


def optional_state(path, owner):
    try:return activation.load_state(path,owner)
    except FileNotFoundError:return None


def set_enabled(lifecycle, state, enabled, owner=0):
    if type(enabled) is not bool:raise GuardError('arguments')
    # Lock ordering is lifecycle then activation everywhere; publication of off
    # precedes revoke, so any interrupted off remains disabled for recovery.
    with activation.write_lock(lifecycle,owner), activation.write_lock(state,owner):
        try:load_lifecycle(lifecycle,owner)
        except FileNotFoundError:pass
        value=optional_state(state,owner)
        activation.atomic_state(lifecycle,{'version':1,'enabled':enabled},owner)
        if not enabled and value is not None:
            value['phase']='revoked'
            activation.atomic_state(state,value,owner)
    return {'enabled':enabled}


def prepare(lifecycle, state, owner=0):
    with activation.write_lock(lifecycle,owner), activation.write_lock(state,owner):
        try:desired=load_lifecycle(lifecycle,owner)
        except FileNotFoundError:raise GuardError('lifecycle-missing') from None
        if not desired['enabled']:raise GuardError('disabled')
        identity=activation.runtime_identity()
        previous=optional_state(state,owner)
        if previous is not None:
            if 'runtime_identity' not in previous:raise GuardError('legacy-unbound')
            if previous['runtime_identity']==identity:
                activation.require_active(previous)
                return previous
        # This is a durable startup authorization, not a resumed rollout lease.
        value={'transaction':'boot-'+uuid.uuid4().hex,'boot_id':identity['boot_id'],
               'runtime_identity':identity,'phase':'committed',
               'deadline_monotonic':max(time.monotonic(),1.0)}
        activation.atomic_state(state,value,owner)
        return value


def status(lifecycle, state, owner=0):
    desired=load_lifecycle(lifecycle,owner)
    value=optional_state(state,owner)
    active=False
    if desired['enabled'] and value:
        try:activation.require_active(value);active=True
        except GuardError:pass
    return {'enabled':desired['enabled'],'active':active,
            'phase':value['phase'] if value else None,
            'transaction':value['transaction'] if value else None}


def main(argv=None):
    parser=activation.Parser(description=__doc__)
    parser.add_argument('action',choices=['prepare','status','set-enabled'])
    parser.add_argument('--lifecycle',type=Path,default=DEFAULT_LIFECYCLE)
    parser.add_argument('--state',type=Path,default=activation.DEFAULT_STATE)
    parser.add_argument('--enabled',choices=['true','false'])
    parser.add_argument('--allow-root-owner-uid',type=int,choices=[0,505],default=0)
    try:
        args=parser.parse_args(argv)
        if (args.action=='set-enabled') != (args.enabled is not None):raise GuardError('arguments')
        if args.action=='set-enabled':result=set_enabled(args.lifecycle,args.state,args.enabled=='true',args.allow_root_owner_uid)
        else:result=globals()[args.action](args.lifecycle,args.state,args.allow_root_owner_uid)
        print(json.dumps(result,sort_keys=True))
        return 0
    except (GuardError,OSError,ValueError,UnicodeError,OverflowError,RecursionError):
        print('bootstrap: denied',file=sys.stderr);return 1

if __name__=='__main__':raise SystemExit(main())
