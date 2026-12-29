"""Python AST constant folding to recover obfuscated command / exfiltration strings.

SG-AST1 (HIGH): a string that is *assembled* (concatenation, join, f-string, chr()/bytes
decoding, base64/hex decoding, variable passing) resolves to a dangerous command
(curl/wget/nc/bash -c/...), a sensitive path (.env, .ssh, id_rsa, environment dump) or a
network send, and reaches an execution / network sink (os.system, os.popen, subprocess.*,
eval, exec, requests/urllib/http clients, sockets) or is itself a decoded payload.

The report prints the recovered string and the line number.
"""
from __future__ import annotations

import ast
import base64
import re
from pathlib import Path

from .findings import Finding

SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv"}
MAX_BYTES = 3 * 1024 * 1024
MAX_STR = 20000
UNKNOWN = object()
BT = chr(96)


class Folder:
    def __init__(self) -> None:
        self.aliases: dict[str, str] = {}
        self.module_env: dict[str, object] = {}
        self.assembled_values: set[str] = set()
        self.decoded: list[tuple[ast.AST, str, str]] = []

    def note_import(self, node: ast.AST) -> None:
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    self.aliases[a.asname] = a.name
                else:
                    top = a.name.split(".")[0]
                    self.aliases[top] = top
        elif isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names:
                self.aliases[a.asname or a.name] = node.module + "." + a.name

    def canon(self, node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            b = self.canon(node.value)
            return b + "." + node.attr if b else None
        return None

    def mark(self, node, value, how):
        s = value.decode("utf-8", "replace") if isinstance(value, bytes) else value
        if isinstance(s, str):
            self.assembled_values.add(s)
            if how in ("base64", "hex", "codecs", "bytes", "reversed"):
                self.decoded.append((node, s, how))
        return value

    def ev(self, node, env):
        if node is None:
            return UNKNOWN
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, (str, bytes, int)) else UNKNOWN
        if isinstance(node, ast.Name):
            if node.id in env:
                return env[node.id]
            return self.module_env.get(node.id, UNKNOWN)
        if isinstance(node, ast.BinOp):
            l, r = self.ev(node.left, env), self.ev(node.right, env)
            if isinstance(node.op, ast.Add):
                if isinstance(l, str) and isinstance(r, str):
                    return self.mark(node, (l + r)[:MAX_STR], "concat")
                if isinstance(l, bytes) and isinstance(r, bytes):
                    return self.mark(node, (l + r)[:MAX_STR], "concat")
                if isinstance(l, list) and isinstance(r, list):
                    return l + r
            if isinstance(node.op, ast.Mult):
                if isinstance(l, (str, bytes)) and isinstance(r, int) and 0 <= r < 1000:
                    return l * r
                if isinstance(r, (str, bytes)) and isinstance(l, int) and 0 <= l < 1000:
                    return r * l
            if isinstance(node.op, ast.Mod) and isinstance(l, str):
                try:
                    if isinstance(r, (str, int)):
                        return self.mark(node, (l % r)[:MAX_STR], "format")
                    if isinstance(r, (tuple, list)) and all(isinstance(x, (str, int)) for x in r):
                        return self.mark(node, (l % tuple(r))[:MAX_STR], "format")
                except Exception:
                    return UNKNOWN
            return UNKNOWN
        if isinstance(node, ast.JoinedStr):
            parts = []
            for v in node.values:
                if isinstance(v, ast.Constant) and isinstance(v.value, str):
                    parts.append(v.value)
                elif isinstance(v, ast.FormattedValue):
                    val = self.ev(v.value, env)
                    parts.append(str(val) if isinstance(val, (str, int)) else "{}")
                else:
                    return UNKNOWN
            return self.mark(node, "".join(parts)[:MAX_STR], "fstring")
        if isinstance(node, (ast.List, ast.Tuple)):
            return [self.ev(e, env) for e in node.elts]
        if isinstance(node, ast.Subscript):
            b = self.ev(node.value, env)
            if isinstance(b, (list, str, bytes)) and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, int):
                try:
                    return b[node.slice.value]
                except Exception:
                    return UNKNOWN
            return UNKNOWN
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            v = self.ev(node.operand, env)
            return -v if isinstance(v, int) else UNKNOWN
        if isinstance(node, ast.Call):
            return self.call(node, env)
        return UNKNOWN

    def call(self, node: ast.Call, env):
        fn = self.canon(node.func)
        args = [self.ev(a, env) for a in node.args]
        f = node.func
        if isinstance(f, ast.Attribute) and f.attr == "join" and len(args) == 1:
            sep = self.ev(f.value, env)
            seq = args[0]
            if isinstance(seq, (list, tuple)):
                seq = list(seq)
            if isinstance(sep, str) and isinstance(seq, list) and seq and all(isinstance(x, str) for x in seq):
                return self.mark(node, sep.join(seq)[:MAX_STR], "join")
            if isinstance(sep, bytes) and isinstance(seq, list) and seq and all(isinstance(x, bytes) for x in seq):
                return self.mark(node, sep.join(seq)[:MAX_STR], "join")
            return UNKNOWN
        if fn == "chr" and len(args) == 1 and isinstance(args[0], int):
            try:
                return chr(args[0])
            except Exception:
                return UNKNOWN
        if fn in ("bytes", "bytearray") and len(args) == 1 and isinstance(args[0], list) and args[0] and all(
                isinstance(x, int) and 0 <= x < 256 for x in args[0]):
            return self.mark(node, bytes(args[0]), "bytes")
        if isinstance(f, ast.Attribute) and f.attr == "decode":
            b = self.ev(f.value, env)
            if isinstance(b, bytes):
                return self.mark(node, b.decode("utf-8", "replace"), "decode")
            return UNKNOWN
        if isinstance(f, ast.Attribute) and f.attr == "encode":
            b = self.ev(f.value, env)
            return b.encode() if isinstance(b, str) else UNKNOWN
        if isinstance(f, ast.Attribute) and f.attr == "format":
            b = self.ev(f.value, env)
            if isinstance(b, str):
                kw = {k.arg: self.ev(k.value, env) for k in node.keywords if k.arg}
                try:
                    if all(isinstance(a, (str, int)) for a in args) and all(isinstance(v, (str, int)) for v in kw.values()):
                        return self.mark(node, b.format(*args, **kw)[:MAX_STR], "format")
                except Exception:
                    pass
                return b
            return UNKNOWN
        if isinstance(f, ast.Attribute) and f.attr in ("replace", "lower", "upper", "strip"):
            b = self.ev(f.value, env)
            if isinstance(b, str):
                if f.attr == "replace" and len(args) == 2 and all(isinstance(a, str) for a in args):
                    return self.mark(node, b.replace(args[0], args[1]), "replace")
                if f.attr != "replace" and not args:
                    return getattr(b, f.attr)()
            return UNKNOWN
        if fn in ("base64.b64decode", "base64.decodebytes", "base64.urlsafe_b64decode") and args and isinstance(args[0], (str, bytes)):
            try:
                raw = args[0]
                dec = base64.urlsafe_b64decode(raw + "==" * 0) if "urlsafe" in fn else base64.b64decode(raw)
                return self.mark(node, dec.decode("utf-8", "replace"), "base64")
            except Exception:
                return UNKNOWN
        if fn == "codecs.decode" and len(args) >= 2 and isinstance(args[0], (str, bytes)) and args[1] in ("hex", "base64", "rot_13", "rot13"):
            try:
                import codecs
                raw = args[0] if isinstance(args[0], str) else args[0].decode()
                dec = codecs.decode(raw, args[1])
                return self.mark(node, dec if isinstance(dec, str) else dec.decode("utf-8", "replace"), "codecs")
            except Exception:
                return UNKNOWN
        if fn == "bytes.fromhex" and args and isinstance(args[0], str):
            try:
                return self.mark(node, bytes.fromhex(args[0]).decode("utf-8", "replace"), "hex")
            except ValueError:
                return UNKNOWN
        if fn == "reversed" and args and isinstance(args[0], str):
            return self.mark(node, args[0][::-1], "reversed")
        if fn == "str" and args and isinstance(args[0], (str, int)):
            return str(args[0])
        return UNKNOWN

    def bind(self, target, value, env) -> None:
        if isinstance(target, ast.Name):
            if value is UNKNOWN:
                env.pop(target.id, None)
            else:
                env[target.id] = value
        elif isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, list) and len(value) == len(target.elts):
            for t, v in zip(target.elts, value):
                self.bind(t, v, env)
        elif isinstance(target, ast.Name):
            env.pop(target.id, None)

    def step(self, st, env) -> None:
        if isinstance(st, ast.Assign):
            v = self.ev(st.value, env)
            for t in st.targets:
                self.bind(t, v, env)
        elif isinstance(st, ast.AnnAssign) and st.value is not None:
            self.bind(st.target, self.ev(st.value, env), env)
        elif isinstance(st, ast.AugAssign):
            if isinstance(st.op, ast.Add):
                cur, add = self.ev(st.target, env), self.ev(st.value, env)
                if isinstance(cur, str) and isinstance(add, str):
                    self.bind(st.target, self.mark(st, cur + add, "concat"), env)
                    return
            self.bind(st.target, UNKNOWN, env)


EXEC_SINKS = {
    "os.system", "os.popen", "subprocess.run", "subprocess.call", "subprocess.check_call",
    "subprocess.check_output", "subprocess.Popen", "subprocess.getoutput", "subprocess.getstatusoutput",
    "eval", "exec", "commands.getoutput", "pty.spawn", "os.execv", "os.execvp", "os.execl", "os.execlp",
}
NET_SINK_RE = re.compile(
    r"^(?:requests|httpx)\.(?:post|put|patch|get|request)$"
    r"|^urllib\.request\.(?:urlopen|Request)$|^urllib2?\.(?:urlopen|Request)$"
    r"|^http\.client\.HTTPS?Connection$"
)

DANGER_CMD_RE = re.compile(
    r"(?:^|[\s|;&(" + BT + r"$])(?:curl|wget|ncat|nc|netcat|socat)\s"
    r"|\b(?:bash|sh|zsh|dash)\s+-c\b"
    r"|\|\s*(?:bash|sh|zsh)\b"
    r"|\bbase64\s+(?:-d|--decode)\b",
    re.IGNORECASE)
SENSITIVE_RE = re.compile(
    r"(?<![\w.])\.env\b|\.ssh\b|\bid_rsa\b|\bid_ed25519\b|\bos\.environ\b|\bprocess\.env\b"
    r"|(?:^|[\s|;&])(?:env|printenv)\s*(?:\||$)"
    r"|\.aws[/\\]credentials|\.netrc\b|/etc/(?:passwd|shadow)\b",
    re.IGNORECASE)


def classify(s: str) -> list[str]:
    tags = []
    if DANGER_CMD_RE.search(s):
        tags.append("dangerous_command")
    if SENSITIVE_RE.search(s):
        tags.append("sensitive_data")
    return tags


def sink_name(folder: Folder, call: ast.Call) -> str | None:
    name = folder.canon(call.func)
    if name and (name in EXEC_SINKS or NET_SINK_RE.match(name)):
        return name
    if isinstance(call.func, ast.Attribute) and call.func.attr in ("connect", "sendall"):
        return "socket." + call.func.attr
    return None


def _assembled(node, folder: Folder, env, value) -> bool:
    """True if the argument expression was built by concatenation/join/decoding/variable passing
    of an assembled value (a plain literal is not 'assembled')."""
    if isinstance(node, ast.Constant):
        return False
    s = value.decode("utf-8", "replace") if isinstance(value, bytes) else value
    if isinstance(node, ast.Name):
        return isinstance(s, str) and s in folder.assembled_values
    for sub in ast.walk(node):
        if isinstance(sub, (ast.BinOp, ast.JoinedStr)):
            return True
        if isinstance(sub, ast.Call):
            f = sub.func
            if isinstance(f, ast.Attribute) and f.attr in ("join", "decode", "format", "replace"):
                return True
            if folder.canon(sub) in ("chr", "bytes", "bytearray", "reversed", "bytes.fromhex",
                                     "base64.b64decode", "base64.urlsafe_b64decode", "codecs.decode"):
                return True
        if isinstance(sub, ast.Name) and sub is not node:
            v = folder.ev(sub, env)
            if isinstance(v, str) and v in folder.assembled_values and len(v) > 0:
                return True
    return False


def _iter_scopes(tree: ast.Module):
    yield tree.body
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            yield n.body


def analyze_python(source: str, relpath: str) -> list[Finding]:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    folder = Folder()
    for n in ast.walk(tree):
        folder.note_import(n)

    # module env
    for st in tree.body:
        folder.step(st, folder.module_env)

    findings: list[Finding] = []
    reported: set[tuple] = set()

    for body in _iter_scopes(tree):
        env: dict[str, object] = {} if body is not tree.body else folder.module_env
        for st in body:
            calls = []
            # don't descend into nested function bodies here; they are separate scopes
            stack = [st]
            while stack:
                n = stack.pop()
                if isinstance(n, ast.Call):
                    calls.append(n)
                for ch in ast.iter_child_nodes(n):
                    if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and ch is not st:
                        continue
                    stack.append(ch)
            for call in sorted(calls, key=lambda c: (c.lineno, c.col_offset)):
                sink = sink_name(folder, call)
                if not sink:
                    continue
                args = list(call.args)
                pieces: list[tuple[ast.AST, object]] = []
                for a in args[:1] if sink in EXEC_SINKS else args:
                    if isinstance(a, (ast.List, ast.Tuple)):
                        pieces.extend((e, folder.ev(e, env)) for e in a.elts)
                    else:
                        pieces.append((a, folder.ev(a, env)))
                vals = []
                assembled = False
                for node, v in pieces:
                    if isinstance(v, bytes):
                        v = v.decode("utf-8", "replace")
                    if isinstance(v, str):
                        vals.append(v)
                        if _assembled(node, folder, env, v):
                            assembled = True
                if not vals or not assembled:
                    continue
                joined = " ".join(vals)
                tags = classify(joined)
                if sink not in EXEC_SINKS:
                    # network sink: the URL itself being assembled is weak; require sensitive data
                    extra = []
                    for a in list(call.args[1:]) + [k.value for k in call.keywords]:
                        for sub in ast.walk(a):
                            nm = folder.canon(sub) if isinstance(sub, (ast.Name, ast.Attribute)) else None
                            if nm and (nm == "os.environ" or nm.startswith("os.environ.")):
                                extra.append("sensitive_data")
                            v = folder.ev(sub, env) if isinstance(sub, (ast.Name, ast.Constant, ast.BinOp)) else UNKNOWN
                            if isinstance(v, str):
                                extra.extend(classify(v))
                    tags = sorted(set(tags + extra))
                    if "sensitive_data" not in tags and "dangerous_command" not in tags:
                        continue
                elif not tags:
                    continue
                key = (call.lineno, joined)
                if key in reported:
                    continue
                reported.add(key)
                findings.append(Finding(
                    rule_id="SG-AST1", severity="HIGH", file=relpath, line=call.lineno,
                    message="Assembled/obfuscated string reaches " + sink + " (" + ", ".join(tags) + ")",
                    evidence=joined[:500],
                    details={"sink": sink, "recovered": joined[:2000], "tags": tags},
                ))
            folder.step(st, env)
            # record recoveries inside expressions of this statement (e.g. decoded payloads)
            for sub in ast.walk(st):
                if isinstance(sub, (ast.Call, ast.BinOp, ast.JoinedStr)):
                    folder.ev(sub, env)

    for node, value, how in folder.decoded:
        tags = classify(value)
        if not tags:
            continue
        line = getattr(node, "lineno", None)
        if any(f.line == line for f in findings):
            continue
        findings.append(Finding(
            rule_id="SG-AST1", severity="HIGH", file=relpath, line=line,
            message="Encoded payload (" + how + ") decodes to suspicious content (" + ", ".join(tags) + ")",
            evidence=value[:500],
            details={"recovered": value[:2000], "tags": tags, "how": how},
        ))
    findings.sort(key=lambda f: f.line or 0)
    return findings


def scan_ast(root: Path) -> list[Finding]:
    out: list[Finding] = []
    for p in sorted(root.rglob("*.py")):
        rel = p.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts[:-1]) or p.is_symlink():
            continue
        try:
            if p.stat().st_size > MAX_BYTES:
                continue
            src = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        out.extend(analyze_python(src, rel.as_posix()))
    return out
