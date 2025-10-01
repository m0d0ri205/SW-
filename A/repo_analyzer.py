#!/usr/bin/env python3
"""
repo_analyzer.py

문제 폴더(통 파일/문제 폴더) 전체를 자동으로 스캔해서
- 파일 인벤토리(해시/크기/타입)
- 언어별 정적 의심 패턴(백도어/위험 호출) 분석
- Python .pyc 바이트코드(디스어셈블) 간단 지원
- 문자열 스니핑(도메인/IP/URL/베이스64/시크릿 키 형태)
- 리포트(JSON/Markdown) 생성
- (옵션) 결과물을 HTTP 엔드포인트로 업로드
- (옵션) 이 분석기를 컨테이너로 돌릴 수 있는 Dockerfile 자동 생성

사용 예:
  # 기본 분석 (현재 디렉토리 기준)
  python repo_analyzer.py scan --target ./challenge --out ./_analysis

  # pyc 디스어셈블/문자열 추출 포함
  python repo_analyzer.py scan -t ./challenge -o ./_analysis --deep

  # 업로드까지
  python repo_analyzer.py scan -t ./challenge -o ./_analysis --upload-url https://example.com/upload

  # Dockerfile 생성
  python repo_analyzer.py dockerize --name problem-analyzer

필요 외부 라이브러리: 없음(표준 라이브러리만 사용). 업로드는 urllib 기반 간이 구현.
"""
from __future__ import annotations
import argparse
import base64
import dataclasses
import datetime as dt
import fnmatch
import hashlib
import io
import ipaddress
import json
import marshal
import mimetypes
import os
import pathlib
import re
import struct
import sys
import textwrap
import urllib.request
import urllib.error
import urllib.parse
from typing import Dict, List, Optional, Tuple, Any

# ---------------------------
# 유틸
# ---------------------------

def sha256sum(path: str, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def md5sum(path: str, chunk: int = 1 << 20) -> str:
    h = hashlib.md5()
    with open(path, 'rb') as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def read_text_safely(path: str, max_bytes: int = 2_000_000) -> str:
    try:
        with open(path, 'rb') as f:
            data = f.read(max_bytes)
        return data.decode('utf-8', errors='replace')
    except Exception as e:
        return f"<decode_error: {e}>"


def is_binary(path: str, sniff: int = 1024) -> bool:
    try:
        with open(path, 'rb') as f:
            b = f.read(sniff)
        if not b:
            return False
        # Heuristic: NUL bytes or high-ASCII density => binary
        if b"\x00" in b:
            return True
        textchars = bytearray({7,8,9,10,12,13,27} | set(range(0x20, 0x100)))
        return bool(b.translate(None, textchars))
    except Exception:
        return False


def detect_filetype(path: str) -> str:
    # lightweight: ext + quick header
    ext = pathlib.Path(path).suffix.lower()
    if ext == '.pyc':
        return 'python/pyc'
    if ext in {'.py', '.pyw'}:
        return 'python'
    if ext in {'.js', '.mjs', '.cjs'}:
        return 'javascript'
    if ext in {'.sh', '.bash'}:
        return 'shell'
    if ext in {'.ps1', '.psm1'}:
        return 'powershell'
    if ext in {'.go'}:
        return 'go'
    if ext in {'.c', '.h', '.cpp', '.hpp', '.cc'}:
        return 'c/c++'
    if ext in {'.java'}:
        return 'java'
    if ext in {'.json'}:
        return 'json'
    if ext in {'.yml', '.yaml'}:
        return 'yaml'
    if ext in {'.toml'}:
        return 'toml'
    if ext in {'.php'}:
        return 'php'

    # Quick magic for PE/ELF
    try:
        with open(path, 'rb') as f:
            head = f.read(4)
        if head.startswith(b'\x7fELF'):
            return 'elf-binary'
        if head[:2] == b'MZ':
            return 'pe-binary'
    except Exception:
        pass

    # mimetypes fallback
    mt = mimetypes.guess_type(path)[0]
    return mt or 'unknown'


# ---------------------------
# 의심 패턴(언어별)
# ---------------------------
SUSPICIOUS_PATTERNS = {
    'python': [
        r'\beval\s*\(', r'\bexec\s*\(', r'\b__import__\s*\(',
        r'\bsubprocess\.(Popen|call|run)\s*\(', r'\bos\.(system|popen)\s*\(',
        r'\bsocket\.', r'\brequests\.(get|post|put|delete)\s*\(',
        r'base64\.(b64decode|urlsafe_b64decode)\s*\(',
        r'pickle\.(loads|load)\s*\(', r'marshal\.(loads|load)\s*\(',
        r'cryptography\.', r'execfile\s*\(',
    ],
    'javascript': [
        r'\beval\s*\(', r'new\s+Function\s*\(', r'child_process\.', r'fs\.(read|write|append)File',
        r'XMLHttpRequest|fetch\s*\(', r'process\.(env|exec|mainModule)',
        r'Buffer\.from\s*\([^\)]*,\s*["\']base64["\']\s*\)',
    ],
    'shell': [
        r'\b(curl|wget)\b[^\n]*\|\s*(sh|bash)', r'base64\s*-d\b', r'openssl\s+enc\b',
        r'\bnc\s|-e\s+/bin/sh', r'iptables\s+-F',
    ],
    'powershell': [
        r'Invoke-Expression', r'IEX\s', r'FromBase64String\(', r'New-Object\s+Net\.WebClient',
        r'Invoke-WebRequest', r'reg\s+add\s+HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
    ],
    'php': [
        r'eval\s*\(', r'assert\s*\(', r'base64_decode\s*\(', r'system\s*\(', r'passthru\s*\(', r'shell_exec\s*\(',
    ],
}

SECRET_REGEXES = [
    ("AWS Access Key", re.compile(r'AKIA[0-9A-Z]{16}')),
    ("AWS Secret Key", re.compile(r'(?i)aws(.{0,20})?(secret|access).{0,5}[:=]\s*[A-Za-z0-9/+=]{40}')),
    ("Private Key", re.compile(r'-----BEGIN (RSA|EC|DSA|OPENSSH) PRIVATE KEY-----')),
    ("GitHub Token", re.compile(r'gh[oprsu]_[A-Za-z0-9]{36,}')),
    ("Slack Token", re.compile(r'xox[baprs]-[A-Za-z0-9-]{10,}')),
]

URL_REGEX = re.compile(r'\bhttps?://[\w\-\.:/%\?=&#]+', re.I)
IP_REGEX = re.compile(r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\b')
B64_REGEX = re.compile(r'\b([A-Za-z0-9+/]{24,}={0,2})\b')

# ---------------------------
# 분석기
# ---------------------------

def analyze_strings(path: str, max_kb: int = 1024) -> Dict[str, Any]:
    res = {"urls": [], "ips": [], "base64": [], "secrets": []}
    try:
        with open(path, 'rb') as f:
            data = f.read(max_kb * 1024)
    except Exception:
        return res

    text = data.decode('utf-8', errors='replace')

    res["urls"] = URL_REGEX.findall(text)[:50]
    res["ips"] = IP_REGEX.findall(text)[:50]

    # Base64 후보만 골라 길이/패딩 체크 후 디코딩 시도(짧게)
    candidates = B64_REGEX.findall(text)
    decoded = []
    for c in candidates[:20]:
        try:
            # 보수적으로 padding
            pad = len(c) % 4
            if pad:
                c += "=" * (4 - pad)
            out = base64.b64decode(c, validate=False)
            snippet = out[:60]
            if any(chr(b).isprintable() for b in snippet):
                decoded.append({"sample": c[:32] + ("…" if len(c) > 32 else ""), "decoded_preview": snippet.decode('utf-8', errors='replace')})
        except Exception:
            pass
    res["base64"] = decoded

    # Secrets
    for name, rgx in SECRET_REGEXES:
        hits = rgx.findall(text)
        if hits:
            res["secrets"].append({"type": name, "count": len(hits)})
    return res


def analyze_python_source(path: str) -> Dict[str, Any]:
    text = read_text_safely(path)
    findings = []
    for pat in SUSPICIOUS_PATTERNS['python']:
        for m in re.finditer(pat, text):
            line = text.count('\n', 0, m.start()) + 1
            findings.append({"pattern": pat, "line": line})
    return {"suspicious": findings}


def analyze_js_source(path: str) -> Dict[str, Any]:
    text = read_text_safely(path)
    findings = []
    for pat in SUSPICIOUS_PATTERNS['javascript']:
        for m in re.finditer(pat, text):
            line = text.count('\n', 0, m.start()) + 1
            findings.append({"pattern": pat, "line": line})
    return {"suspicious": findings}


def analyze_shell_source(path: str) -> Dict[str, Any]:
    text = read_text_safely(path)
    findings = []
    for pat in SUSPICIOUS_PATTERNS['shell']:
        for m in re.finditer(pat, text):
            line = text.count('\n', 0, m.start()) + 1
            findings.append({"pattern": pat, "line": line})
    return {"suspicious": findings}


def analyze_powershell_source(path: str) -> Dict[str, Any]:
    text = read_text_safely(path)
    findings = []
    for pat in SUSPICIOUS_PATTERNS['powershell']:
        for m in re.finditer(pat, text):
            line = text.count('\n', 0, m.start()) + 1
            findings.append({"pattern": pat, "line": line})
    return {"suspicious": findings}


def analyze_php_source(path: str) -> Dict[str, Any]:
    text = read_text_safely(path)
    findings = []
    for pat in SUSPICIOUS_PATTERNS['php']:
        for m in re.finditer(pat, text):
            line = text.count('\n', 0, m.start()) + 1
            findings.append({"pattern": pat, "line": line})
    return {"suspicious": findings}


def analyze_pyc(path: str) -> Dict[str, Any]:
    """Python 3.x pyc: header 16 bytes(3.7+) 기준. 안전하게 opcode 리스트만 미리보기.
    참고: https://docs.python.org/3/library/importlib.html#byte-compiled-files
    """
    info: Dict[str, Any] = {"ok": False}
    try:
        with open(path, 'rb') as f:
            data = f.read()
        if len(data) < 16:
            info["error"] = "pyc too short"
            return info
        # Skip header (magic, flags/timestamp/hash, size)
        # CPython 3.7+: 4(magic)+4(bitfield)+8 (hash/timestamp)
        code_obj = marshal.loads(data[16:])
        import dis
        s = io.StringIO()
        dis.dis(code_obj, file=s)
        preview = s.getvalue().splitlines()[:80]
        info.update({
            "ok": True,
            "instr_preview": preview,
        })
        return info
    except Exception as e:
        info["error"] = str(e)
        return info


def inventory_file(path: str) -> Dict[str, Any]:
    p = pathlib.Path(path)
    typ = detect_filetype(path)
    try:
        size = p.stat().st_size
    except Exception:
        size = None
    inv = {
        "path": str(p),
        "name": p.name,
        "ext": p.suffix.lower(),
        "type": typ,
        "size": size,
        "sha256": sha256sum(path) if size is not None and size <= 200 * 1024 * 1024 else None,  # 200MB 제한
        "md5": md5sum(path) if size is not None and size <= 200 * 1024 * 1024 else None,
        "binary": is_binary(path),
    }
    return inv


def analyze_one(path: str, deep: bool = False) -> Dict[str, Any]:
    typ = detect_filetype(path)
    res = {"type": typ, "strings": analyze_strings(path)}
    try:
        if typ == 'python':
            res["lang_analysis"] = analyze_python_source(path)
        elif typ == 'javascript':
            res["lang_analysis"] = analyze_js_source(path)
        elif typ == 'shell':
            res["lang_analysis"] = analyze_shell_source(path)
        elif typ == 'powershell':
            res["lang_analysis"] = analyze_powershell_source(path)
        elif typ == 'php':
            res["lang_analysis"] = analyze_php_source(path)
        elif typ == 'python/pyc' and deep:
            res["pyc"] = analyze_pyc(path)
    except Exception as e:
        res["error"] = f"analysis_failed: {e}"
    return res


def walk_files(root: str, globs: Optional[List[str]] = None, exclude_globs: Optional[List[str]] = None) -> List[str]:
    globs = globs or ['**/*']
    exclude_globs = exclude_globs or []
    root_p = pathlib.Path(root)
    files: List[str] = []
    for g in globs:
        for p in root_p.glob(g):
            if p.is_file():
                rel = str(p)
                if any(fnmatch.fnmatch(rel, eg) for eg in exclude_globs):
                    continue
                files.append(rel)
    return sorted(list(dict.fromkeys(files)))


# ---------------------------
# 리포트/출력
# ---------------------------

def write_reports(results: Dict[str, Any], out_dir: str) -> Tuple[str, str]:
    os.makedirs(out_dir, exist_ok=True)
    ts = dt.datetime.now().strftime('%Y%m%d_%H%M%S')
    json_path = os.path.join(out_dir, f'report_{ts}.json')
    md_path = os.path.join(out_dir, f'report_{ts}.md')

    # JSON
    with open(json_path, 'w', encoding='utf-8') as f:
        json.dump(results, f, ensure_ascii=False, indent=2)

    # Markdown
    summary = results.get('summary', {})
    lines = [
        f"# 폴더 분석 리포트 ({ts})\n",
        f"- 대상 경로: `{results.get('target')}`",
        f"- 파일 수: {summary.get('file_count', 0)}",
        f"- 언어/타입 분포: {json.dumps(summary.get('type_counts', {}), ensure_ascii=False)}\n",
        "## 의심 파일 Top (정규식 매칭 수 기준)\n",
    ]
    top_hits = sorted(results.get('files', {}).items(), key=lambda kv: -kv[1].get('score', 0))[:20]
    for path, info in top_hits:
        sc = info.get('score', 0)
        typ = info.get('inventory', {}).get('type')
        lines.append(f"- `{path}` — type: `{typ}`, score: **{sc}**")
    lines.append("\n## 참고\n- score는 언어별 의심 정규식 매칭 수 + 비밀키/URL/IP/베이스64 히트 수의 가중합입니다.\n")

    with open(md_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))

    return json_path, md_path


def score_file(analysis: Dict[str, Any]) -> int:
    s = 0
    la = analysis.get('lang_analysis', {})
    susp = la.get('suspicious', []) if isinstance(la, dict) else []
    s += len(susp) * 3
    strs = analysis.get('strings', {})
    s += len(strs.get('urls', []))
    s += len(strs.get('ips', []))
    s += len(strs.get('base64', [])) * 2
    s += sum(h.get('count', 0) for h in strs.get('secrets', [])) * 5
    return s


# ---------------------------
# 업로드
# ---------------------------

def upload_file(url: str, filepath: str, field: str = 'file', extra_fields: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    boundary = '----WebKitFormBoundary' + hashlib.md5(os.urandom(16)).hexdigest()
    extra_fields = extra_fields or {}
    buf = io.BytesIO()

    def write(s: bytes):
        buf.write(s)

    for k, v in extra_fields.items():
        write(f"--{boundary}\r\n".encode())
        write(f"Content-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode())

    filename = os.path.basename(filepath)
    with open(filepath, 'rb') as f:
        data = f.read()
    write(f"--{boundary}\r\n".encode())
    write(f"Content-Disposition: form-data; name=\"{field}\"; filename=\"{filename}\"\r\n".encode())
    write(b"Content-Type: application/octet-stream\r\n\r\n")
    write(data)
    write(b"\r\n")
    write(f"--{boundary}--\r\n".encode())

    req = urllib.request.Request(url, data=buf.getvalue(), method='POST')
    req.add_header('Content-Type', f'multipart/form-data; boundary={boundary}')
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            body = resp.read().decode('utf-8', errors='replace')
            return {"ok": True, "status": resp.status, "response": body}
    except urllib.error.HTTPError as e:
        return {"ok": False, "status": e.code, "error": e.read().decode('utf-8', errors='replace')}
    except Exception as e:
        return {"ok": False, "error": str(e)}


# ---------------------------
# Dockerfile 자동 생성
# ---------------------------
DOCKERFILE_TEMPLATE = """
# 분석기 컨테이너 (최소 의존성)
FROM python:3.11-slim

WORKDIR /app
COPY repo_analyzer.py /app/repo_analyzer.py

# 비루트 사용자 구성(선택적 보안 강화)
RUN useradd -ms /bin/bash appuser && chown -R appuser:appuser /app
USER appuser

# 기본 실행: 도움말
ENTRYPOINT ["python", "/app/repo_analyzer.py"]
CMD ["--help"]
""".strip()


def write_dockerfile(name: str = 'repo-analyzer', out_path: str = './Dockerfile') -> str:
    with open(out_path, 'w', encoding='utf-8') as f:
        f.write(DOCKERFILE_TEMPLATE + "\n")
    return out_path


# ---------------------------
# 메인 커맨드
# ---------------------------

def cmd_scan(args: argparse.Namespace) -> int:
    target = os.path.abspath(args.target)
    out = os.path.abspath(args.out)
    files = walk_files(target, exclude_globs=[
        '**/.git/**', '**/__pycache__/**', '**/node_modules/**', '**/.venv/**', '**/venv/**',
        '**/*.png', '**/*.jpg', '**/*.jpeg', '**/*.gif', '**/*.pdf', '**/*.zip', '**/*.7z', '**/*.rar'
    ])

    type_counts: Dict[str, int] = {}
    results: Dict[str, Any] = {"target": target, "generated_at": dt.datetime.now().isoformat()}
    results["files"] = {}

    for path in files:
        inv = inventory_file(path)
        typ = inv.get('type', 'unknown')
        type_counts[typ] = type_counts.get(typ, 0) + 1
        analysis = analyze_one(path, deep=args.deep)
        score = score_file(analysis)
        results["files"][path] = {
            "inventory": inv,
            "analysis": analysis,
            "score": score,
        }

    results["summary"] = {
        "file_count": len(files),
        "type_counts": type_counts,
    }

    json_path, md_path = write_reports(results, out)

    print(f"[+] 분석 완료: {len(files)}개 파일 | JSON: {json_path} | MD: {md_path}")

    if args.upload_url:
        print(f"[+] 업로드 시도 → {args.upload_url}")
        up = upload_file(args.upload_url, json_path, field='file', extra_fields={'note': 'repo_analyzer_report'})
        print(f"[+] 업로드 결과: {up}")

    return 0


def cmd_dockerize(args: argparse.Namespace) -> int:
    out_path = write_dockerfile(args.name)
    print(f"[+] Dockerfile 생성: {out_path}")
    print("빌드 예: \n  docker build -t repo-analyzer:latest .\n실행 예: \n  docker run --rm -v $PWD:/work repo-analyzer:latest scan -t /work/challenge -o /work/_analysis")
    return 0


def build_argparser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description='문제 폴더 자동 분석기 (코드/바이너리/문자열/시크릿/pyc)')
    sub = p.add_subparsers(dest='cmd', required=True)

    s = sub.add_parser('scan', help='폴더 스캔 및 리포트 생성')
    s.add_argument('-t', '--target', default='.', help='대상 디렉토리 경로')
    s.add_argument('-o', '--out', default='./_analysis', help='리포트 출력 디렉토리')
    s.add_argument('--deep', action='store_true', help='pyc 디스어셈블 등 심화 분석')
    s.add_argument('--upload-url', default=None, help='리포트(JSON) 업로드 대상 URL (multipart/form-data)')
    s.set_defaults(func=cmd_scan)

    d = sub.add_parser('dockerize', help='분석기용 Dockerfile 생성')
    d.add_argument('--name', default='Dockerfile', help='Dockerfile 파일명(경로)')
    d.set_defaults(func=cmd_dockerize)

    return p


def main(argv: Optional[List[str]] = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    parser = build_argparser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == '__main__':
    raise SystemExit(main())
