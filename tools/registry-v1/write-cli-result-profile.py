#!/usr/bin/env python3
"""Serialize the result profile for the matching CLI build: nothing is published."""
import argparse,json,sys
from pathlib import Path
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--profile',choices=('core','install-plan'),required=True)
a=p.parse_args()
path=Path(__file__).resolve().parent/'schema'/'cli-result-v1.schema.json'
data=json.loads(path.read_bytes())
install=[v for v in data['oneOf'] if v['properties']['command'].get('const')=='install']
if len(install)!=2 or {v['properties']['status'].get('const') for v in install}!={'ok','error'}:
 raise SystemExit('Result schema has unexpected install branches.')
if a.profile=='core':data['oneOf']=[v for v in data['oneOf'] if v not in install]
sys.stdout.buffer.write((json.dumps(data,indent=2)+'\n').encode('ascii'))
