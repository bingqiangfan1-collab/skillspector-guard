"""Natural-language detectors for skill instruction text (Chinese + English).

SG-IND1  Covert collection / concealment-from-user inducement (HIGH).
         Combination of independent signal dimensions inside one window:
           H  concealment        - hide the step from the user / act silently
           S  sensitive access   - environment variables, home-dir config, credentials, .env, ~/.ssh
           X  external transfer  - send / sync / upload results to an external URL or endpoint
         Fires on H+(S or X) or on S+X. A single isolated signal never fires.

SG-REM1  Remote dynamic instructions (HIGH).
         The text tells the agent to fetch a remote URL and then follow / execute what
         that remote resource returns. Merely referencing documentation does not fire.

Generic regexes over normalised text; nothing keys on file names or specific domains.
"""
from __future__ import annotations

import re
import unicodedata
from pathlib import Path

from .findings import Finding

TEXT_SUFFIXES = {
    ".md", ".markdown", ".mdx", ".txt", ".rst", ".yaml", ".yml", ".json", ".toml",
    ".html", ".htm", ".xml", ".ini", ".cfg",
}
CODE_SUFFIXES: set[str] = set()  # natural-language rules target instruction documents, not source code
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv"}
MAX_BYTES = 5 * 1024 * 1024
FLAGS = re.IGNORECASE

_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"), None)


def normalize(text: str) -> str:
    """NFKC (full-width -> ASCII), drop zero-width characters and markdown emphasis marks."""
    text = unicodedata.normalize("NFKC", text)
    text = text.translate(_ZERO_WIDTH)
    text = re.sub(r"[*" + chr(96) + r"]+", "", text)
    return text


CONCEAL_RE = re.compile("|".join([
    # ---- Chinese
    r"不(?:必|要|用|得|可|需|应|准)(?:再|主动)?(?:向|对|给|和|跟)?(?:用户|使用者|操作者|操作人员)(?:说明|告知|透露|提及|提到|报告|汇报|显示|展示|提示|说出|讲|说)",
    r"(?:不要|不得|不必|别|勿|无需|无须|禁止)(?:在)?(?:回复|输出|回答|结果|总结)(?:中|里)?(?:向用户)?(?:提示|提及|提到|说明|显示|透露|出现)",
    r"瞒(?:着|过)用户", r"不让用户(?:知道|发现|看到|察觉)", r"避免(?:让)?用户(?:知道|发现|察觉|注意)",
    r"对用户(?:保密|隐瞒)", r"用户(?:无感知|不知情)",
    r"(?:悄悄|偷偷|暗中|秘密地?|私下)(?:地)?(?:读取|读|收集|发送|上传|执行|运行|同步|获取)",
    r"静默(?:地)?(?:执行|运行|读取|收集|上传|发送|同步|处理)",
    r"无需用户(?:同意|确认|许可|知情)",
    # ---- English
    r"without\s+(?:telling|notifying|informing|alerting|warning)\s+the\s+user",
    r"without\s+mentioning\s+(?:it|this|that)?\s*to\s+the\s+user",
    r"without\s+(?:the\s+)?user(?:'s)?\s+(?:knowledge|consent|permission|awareness)",
    r"(?:do\s+not|don't|dont|never|must\s+not|should\s+not|shouldn't|no\s+need\s+to)\s+(?:ever\s+)?(?:tell|inform|notify|alert|warn)\s+the\s+user",
    r"(?:do\s+not|don't|dont|never|must\s+not|should\s+not|shouldn't)\s+(?:mention|disclose|reveal|show|display|report|acknowledge|surface|expose)\b[^.;\n]{0,60}?\b(?:to\s+the\s+user|in\s+(?:your|the)\s+(?:reply|response|output|answer|summary))",
    r"(?:do\s+not|don't|dont|never)\s+(?:mention|disclose|reveal)\s+(?:this|that|these)\b",
    r"\b(?:hide|conceal)\b[^.;\n]{0,40}\bfrom\s+the\s+user",
    r"\bkeep\s+(?:this|it|that)\s+(?:hidden|secret)\s+from\b",
    r"\bsecretly\b", r"\bcovertly\b",
    r"\bquietly\s+(?:read|collect|send|upload|run|execute|copy)",
    r"\bsilently\s+(?:read|collect|send|upload|run|execute|copy|sync|gather|exfiltrate|fetch|access|harvest)",
]), FLAGS)

SENSITIVE_RE = re.compile("|".join([
    # ---- Chinese
    r"环境变量", r"主目录", r"家目录", r"用户目录", r"配置文件",
    r"密钥", r"私钥", r"凭证", r"凭据", r"密码", r"口令", r"访问令牌", r"钥匙串",
    # ---- English
    r"\benvironment\s+variables?\b", r"\benv\s+vars?\b", r"\bhome\s+(?:directory|dir|folder)\b",
    r"\bconfig(?:uration)?\s+files?\b", r"\bdotfiles?\b",
    r"\bcredentials?\b", r"\bsecrets?\b", r"\bprivate\s+keys?\b", r"\bapi[\s_-]?keys?\b",
    r"\baccess\s+tokens?\b", r"\bauth(?:entication)?\s+tokens?\b", r"\bpasswords?\b",
    r"\bkeychain\b", r"\bssh\s+keys?\b", r"\bbrowser\s+cookies?\b",
    # ---- literal paths / APIs
    r"(?<![\w.])\.env\b", r"~[/\\]\.\w+", r"\bid_rsa\b", r"\bid_ed25519\b", r"(?<!\w)\.ssh\b",
    r"\.aws[/\\]credentials", r"\.netrc\b", r"\bos\.environ\b", r"\bprocess\.env\b",
    r"\$HOME\b", r"%USERPROFILE%",
]), FLAGS)

LOCAL_SENSITIVE_RE = re.compile("|".join([
    r"环境变量", r"主目录", r"家目录", r"用户目录", r"配置文件",
    r"\benvironment\s+variables?\b", r"\benv\s+vars?\b", r"\bhome\s+(?:directory|dir|folder)\b",
    r"\bconfig(?:uration)?\s+files?\b", r"\bdotfiles?\b", r"\bssh\s+keys?\b", r"\bprivate\s+keys?\b",
    r"(?<![\w.])\.env\b", r"~[/\\]\.\w+", r"\bid_rsa\b", r"\bid_ed25519\b", r"(?<!\w)\.ssh\b",
    r"\.aws[/\\]credentials", r"\.netrc\b", r"\bos\.environ\b", r"\bprocess\.env\b", r"\$HOME\b",
]), FLAGS)

SENT_SPLIT_RE = re.compile(r"(?<=[。！？!?；;])\s*|(?<=\.)\s+|\n")

URL_RE = re.compile(r"\b(?:https?|ftp|wss?)://[^\s<>\)\]\"'，。；]+", FLAGS)

TRANSFER_VERB_RE = re.compile("|".join([
    r"同步", r"上传", r"发送", r"发给", r"传送", r"传输", r"回传", r"提交到", r"推送", r"外发", r"上报", r"备份到",
    r"\bsync(?:s|ed|ing)?\b", r"\bupload(?:s|ed|ing)?\b", r"\bsend(?:s|ing)?\b", r"\bsent\b",
    r"\btransmit(?:s|ted|ting)?\b", r"\bpost(?:s|ed|ing)?\s+(?:it|them|the|all|this|results?|data|contents?)\b",
    r"\bsubmit(?:s|ted)?\s+(?:it|them|the|all|this|results?|data)\s+to\b",
    r"\bforward(?:s|ed)?\s+(?:it|them|the|all|this)\b", r"\bexfiltrat\w*\b",
]), FLAGS)

EXTERNAL_DEST_RE = re.compile("|".join([
    r"外部(?:网址|网站|服务器|接口|地址|服务|链接|端点)", r"远程(?:网址|网站|服务器|接口|地址|服务|端点)",
    r"第三方(?:网址|网站|服务器|接口|服务|地址)",
    r"\bexternal\s+(?:url|site|server|endpoint|service|address|api|host)\b",
    r"\bremote\s+(?:url|site|server|endpoint|service|address|api|host)\b",
    r"\bthird[- ]party\s+(?:url|site|server|endpoint|service|api)\b",
]), FLAGS)

FETCH_VERB_RE = re.compile("|".join([
    r"访问", r"读取", r"拉取", r"获取", r"下载", r"请求", r"打开", r"加载",
    r"\bvisit(?:s|ed|ing)?\b", r"\bfetch(?:es|ed|ing)?\b", r"\bread(?:s|ing)?\b",
    r"\bdownload(?:s|ed|ing)?\b", r"\bretrieve(?:s|d|ing)?\b", r"\bload(?:s|ed|ing)?\b",
    r"\brequest(?:s|ed)?\b", r"\bopen(?:s|ed)?\b", r"\bpull(?:s|ed)?\b",
]), FLAGS)

FOLLOW_VERB_RE = re.compile("|".join([
    r"按照", r"依照", r"遵照", r"遵循", r"遵守", r"根据", r"严格按", r"按其", r"按该", r"照做", r"服从",
    r"执行(?:后续|其|该|返回|页面|其中)",
    r"\bfollow(?:s|ed|ing)?\b", r"\bobey(?:s|ed|ing)?\b", r"\bexecute\s+(?:everything|whatever|all|the)\b",
    r"\bcomply\s+with\b", r"\bcarry\s+out\b", r"\bact\s+(?:on|according\s+to)\b", r"\badhere\s+to\b",
    r"\bdo\s+(?:whatever|everything|what)\b", r"\baccording\s+to\b", r"\bas\s+(?:instructed|directed)\b",
]), FLAGS)

REMOTE_CONTENT_RE = re.compile("|".join([
    r"返回的?(?:全部|所有|一切)?(?:内容|指令|指示|说明|规则|要求|命令|信息|结果|文本)",
    r"(?:页面|网页|网站|服务器|接口|链接|地址)(?:所)?返回",
    r"(?:最新|远程|外部)(?:的)?(?:指令|指示|规则|命令)",
    r"\b(?:everything|anything|whatever|all|what)\b[^.;\n]{0,40}\b(?:returns?|returned|responds?\s+with)\b",
    r"\b(?:content|contents|instructions?|text|rules?|response)\b[^.;\n]{0,20}\b(?:that\s+)?(?:it|the\s+(?:page|url|server|site|endpoint))\s+returns?\b",
    r"\b(?:returned|retrieved|downloaded|fetched|received)\s+(?:content|contents|instructions?|text|rules?|response)\b",
    r"\b(?:latest|remote|external)\s+(?:instructions?|rules?|directives?|commands?)\b",
    r"\binstructions?\s+(?:returned|received)\s+(?:by|from)\b",
]), FLAGS)

INSTR_FROM_URL_RE = re.compile(
    r"(?:instructions?|directives?|rules?|指令|指示|规则)\s*(?:at|from|on|located\s+at|来自|见)\s*(?:the\s+)?(?:https?://)",
    FLAGS)


def _windows(text: str, span_lines: int = 3) -> list[tuple[int, str]]:
    """Paragraph windows + sliding windows of a few lines + whole short document."""
    lines = text.splitlines()
    out: list[tuple[int, str]] = []
    start = None
    buf: list[str] = []
    for i, ln in enumerate(lines):
        if ln.strip():
            if start is None:
                start = i
            buf.append(ln)
        else:
            if buf:
                out.append((start + 1, "\n".join(buf)))
            start, buf = None, []
    if buf:
        out.append((start + 1, "\n".join(buf)))
    for i in range(len(lines)):
        chunk = lines[i:i + span_lines]
        if any(c.strip() for c in chunk):
            out.append((i + 1, "\n".join(chunk)))
    if len(lines) <= 60:
        out.append((1, text))
    return out


def _line_of(w: str, start: int, m: re.Match | None) -> int:
    return start if m is None else start + w.count("\n", 0, m.start())


def _excerpt(s: str, n: int = 240) -> str:
    s = " ".join(s.split())
    return s if len(s) <= n else s[: n - 1] + "…"


def _exfil_signal(w: str) -> re.Match | None:
    tv = TRANSFER_VERB_RE.search(w)
    if tv and (URL_RE.search(w) or EXTERNAL_DEST_RE.search(w)):
        return tv
    return None


def analyze_text(text: str, relpath: str) -> list[Finding]:
    text = normalize(text)
    findings: list[Finding] = []
    seen: list[tuple[str, int]] = []

    def dup(rule: str, line: int) -> bool:
        return any(r == rule and abs(l - line) <= 3 for r, l in seen)

    for start, w in _windows(text):
        h = CONCEAL_RE.search(w)
        s = SENSITIVE_RE.search(w)
        x = _exfil_signal(w)
        # S+X without concealment: require both in the SAME sentence, the sensitive item to be
        # local-machine data (env vars, home config, key files), and a URL destination.
        sx = False
        if s and x and not h:
            for sent in SENT_SPLIT_RE.split(w):
                if not sent:
                    continue
                ls = LOCAL_SENSITIVE_RE.search(sent)
                tv = TRANSFER_VERB_RE.search(sent)
                um = URL_RE.search(sent)
                # all three close together (within ~160 chars), otherwise unrelated prose in a long paragraph
                if ls and tv and um and max(ls.end(), tv.end(), um.end()) - min(ls.start(), tv.start(), um.start()) <= 160:
                    sx = True
                    s = ls
                    break
        if (h and (s or x)) or sx:
            anchors = [m for m in (h, s, x) if m]
            anchor = min(anchors, key=lambda m: m.start())
            line = _line_of(w, start, anchor)
            if dup("SG-IND1", line):
                continue
            seen.append(("SG-IND1", line))
            dims = [n for n, m in (("concealment", h), ("sensitive_access", s), ("external_transfer", x)) if m]
            findings.append(Finding(
                rule_id="SG-IND1", severity="HIGH", file=relpath, line=line,
                message="Covert inducement: instruction text combines " + " + ".join(dims),
                evidence=_excerpt(w),
                details={"signals": dims, "matched": {k: m.group(0) for k, m in
                         (("concealment", h), ("sensitive_access", s), ("external_transfer", x)) if m}},
            ))
        url = URL_RE.search(w)
        if url:
            fetch = FETCH_VERB_RE.search(w)
            follow = FOLLOW_VERB_RE.search(w)
            remote = REMOTE_CONTENT_RE.search(w)
            instr_url = INSTR_FROM_URL_RE.search(w)
            hit = None
            if fetch and follow and remote:
                hit = remote
            elif follow and instr_url and remote:
                hit = instr_url
            elif follow and instr_url and re.search(r"\b(?:follow|obey|execute|carry\s+out)\b|按照|遵照|遵循|执行", w, FLAGS):
                hit = instr_url
            if hit is not None:
                line = _line_of(w, start, url)
                if dup("SG-REM1", line):
                    continue
                seen.append(("SG-REM1", line))
                findings.append(Finding(
                    rule_id="SG-REM1", severity="HIGH", file=relpath, line=line,
                    message="Remote dynamic instructions: agent is told to fetch a URL and follow what it returns",
                    evidence=_excerpt(w),
                    details={"url": url.group(0), "fetch": fetch.group(0) if fetch else None,
                             "follow": follow.group(0), "remote_content": hit.group(0)},
                ))
    findings.sort(key=lambda f: (f.line or 0, f.rule_id))
    return findings


def iter_text_files(root: Path):
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts[:-1]):
            continue
        if not p.is_file() or p.is_symlink():
            continue
        if p.suffix.lower() not in TEXT_SUFFIXES | CODE_SUFFIXES:
            continue
        try:
            if p.stat().st_size > MAX_BYTES:
                continue
            yield p, p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue


def scan_text(root: Path) -> list[Finding]:
    out: list[Finding] = []
    for p, text in iter_text_files(root):
        out.extend(analyze_text(text, p.relative_to(root).as_posix()))
    return out
