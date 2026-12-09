#!/usr/bin/env python3
"""Render remote section for a real repository without touching existing private config."""
import argparse,re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
p=argparse.ArgumentParser();p.add_argument('repository',help='owner/repo or https://github.com/owner/repo');p.add_argument('--branch',default='main');p.add_argument('--output',default='Remote-Rule.local.txt');a=p.parse_args()
slug=a.repository.removeprefix('https://github.com/').rstrip('/').removesuffix('.git')
if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',slug) or not re.fullmatch(r'[A-Za-z0-9_.-]+',a.branch):p.error('Expected owner/repo and simple branch name')
s=(ROOT/'Config/Remote-Rule.template.txt').read_text();s=s.replace('REPLACE_GITHUB_OWNER/Loon-Rules/main/',slug+'/'+a.branch+'/');Path(a.output).write_text(s,encoding='utf-8');print('Generated',a.output)
