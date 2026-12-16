#!/usr/bin/env python3
import json, os, subprocess

with open(os.path.expanduser("~/.gemini/vault/credentials.json"), "r", encoding="utf-8") as f:
    w = json.load(f)["agencia_africa"]

REMOTE_DIR = "/domains/agenciaafrica.com.br/public_html"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
r = subprocess.run([
    "curl", "-sS", "-u", f"{w['user']}:{w['pass']}",
    "-F", "action=upload",
    "-F", f"path={REMOTE_DIR}",
    "-F", f"file1=@{ROOT}/public_html/index.html",
    "-F", f"file2=@{ROOT}/public_html/api.php",
    f"{w['url']}/CMD_API_FILE_MANAGER",
], text=True, capture_output=True)
print("deploy rc:", r.returncode, r.stdout[:200])
