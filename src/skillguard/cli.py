"""skillguard command line interface."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, allowlist as al
from .policy import FAIL_LEVELS, decide
from .reporter import render_json, render_markdown, render_terminal
from .rules_ast import scan_ast
from .rules_text import scan_text
from .runner import RunnerError, run_skillspector


def scan_directory(target: Path, fail_on: str = "HIGH", use_llm: bool = False,
                   allowlist_path: Path | None = None, use_allowlist: bool = True) -> dict:
    target = target.resolve()
    if not target.is_dir():
        raise RunnerError(f"not a directory: {target}")
    native = run_skillspector(target, use_llm=use_llm)
    own = scan_text(target) + scan_ast(target)
    findings = [f.to_dict() for f in native.findings] + [f.to_dict() for f in own]
    apath = allowlist_path or al.default_allowlist_path()
    status = al.check(target, apath) if use_allowlist else {"status": "none"}
    decision = decide([f["severity"] for f in findings], fail_on, status["status"])
    al_out = {"status": status["status"], "path": str(apath)}
    if "entry" in status:
        e = status["entry"]
        al_out["entry"] = {k: e.get(k) for k in ("id", "path", "skill_name", "root_hash", "note", "added_at")}
    if "diff" in status:
        al_out["diff"] = status["diff"]
    if "root_hash" in status:
        al_out["current_root_hash"] = status["root_hash"]
    return {
        "skillguard_version": __version__,
        "target": str(target),
        "llm": use_llm,
        "fail_on": fail_on.upper(),
        "skillspector": {
            "version": native.version, "score": native.score, "severity": native.severity,
            "recommendation": native.recommendation, "exit_code": native.exit_code,
            "completeness": native.completeness,
        },
        "allowlist": al_out,
        "findings": findings,
        "verdict": decision.verdict,
        "gate_verdict": decision.gate_verdict,
        "exit_code": decision.exit_code,
        "reason": decision.reason,
    }


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="skillguard",
                                description="Enhanced local security gate for AI agent skills (on top of SkillSpector).")
    p.add_argument("--version", action="version", version=f"skillguard {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan a skill directory")
    s.add_argument("directory")
    s.add_argument("--fail-on", default="HIGH", choices=[x for x in FAIL_LEVELS] + [x.lower() for x in FAIL_LEVELS])
    s.add_argument("--json", action="store_true", help="print JSON report to stdout")
    s.add_argument("--report-md", metavar="PATH", help="also write a Markdown report")
    s.add_argument("--output", "-o", metavar="PATH", help="write the primary output to a file")
    g = s.add_mutually_exclusive_group()
    g.add_argument("--llm", action="store_true", help="let SkillSpector run its LLM analysis")
    g.add_argument("--no-llm", action="store_true", help="static only (default)")
    s.add_argument("--allowlist", metavar="PATH", help="allowlist file (default ~/.config/skillguard/allowlist.json)")
    s.add_argument("--no-allowlist", action="store_true", help="ignore the allowlist")

    a = sub.add_parser("allowlist", help="manage the hash allowlist")
    asub = a.add_subparsers(dest="acmd", required=True)
    for name in ("add", "verify"):
        x = asub.add_parser(name)
        x.add_argument("directory")
        x.add_argument("--allowlist", metavar="PATH")
        if name == "add":
            x.add_argument("--note", default="")
    ls = asub.add_parser("list")
    ls.add_argument("--allowlist", metavar="PATH")
    rm = asub.add_parser("remove")
    rm.add_argument("identifier", help="entry id, path, root hash or directory name")
    rm.add_argument("--allowlist", metavar="PATH")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "scan":
        apath = Path(args.allowlist).expanduser() if args.allowlist else None
        try:
            rep = scan_directory(Path(args.directory), args.fail_on.upper(), args.llm, apath, not args.no_allowlist)
        except RunnerError as exc:
            print(f"skillguard: error: {exc}", file=sys.stderr)
            return 2
        text = render_json(rep) if args.json else render_terminal(rep)
        if args.output:
            Path(args.output).write_text(text + "\n", encoding="utf-8")
        else:
            print(text)
        if args.report_md:
            Path(args.report_md).write_text(render_markdown(rep), encoding="utf-8")
        return rep["exit_code"]

    apath = Path(args.allowlist).expanduser() if getattr(args, "allowlist", None) else al.default_allowlist_path()
    if args.acmd == "add":
        try:
            e = al.add(Path(args.directory), apath, args.note)
        except NotADirectoryError as exc:
            print(f"skillguard: not a directory: {exc}", file=sys.stderr)
            return 2
        print(f"allowlisted {e['path']}  id={e['id']}  files={e['file_count']}  root={e['root_hash']}")
        return 0
    if args.acmd == "list":
        data = al.load(apath)
        print(f"allowlist: {apath}  ({len(data['entries'])} entries)")
        for e in data["entries"]:
            print(f"  {e['id']}  {e['path']}  files={e['file_count']}  added={e['added_at']}  note={e.get('note') or '-'}")
        return 0
    if args.acmd == "remove":
        n = al.remove(apath, args.identifier)
        print(f"removed {n} entr{'y' if n == 1 else 'ies'}")
        return 0 if n else 1
    if args.acmd == "verify":
        st = al.check(Path(args.directory), apath)
        if st["status"] == "verified":
            print("ALLOWLISTED (VERIFIED)")
            return 0
        if st["status"] == "mismatch":
            print("ALLOWLIST MISMATCH (TAMPERED/UPDATED)", st.get("diff"))
            return 1
        print("NOT ALLOWLISTED")
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
