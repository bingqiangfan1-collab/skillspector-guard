"""Terminal, JSON and Markdown reporting."""
from __future__ import annotations

import json

SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
BT = chr(96)


def _loc(f: dict) -> str:
    line = f.get("line")
    return f"{f.get('file', '')}:{line}" if line else str(f.get("file", ""))


def sorted_findings(findings: list[dict]) -> list[dict]:
    return sorted(findings, key=lambda f: (SEV_ORDER.get(f.get("severity", ""), 9), f.get("source", ""),
                                           f.get("file", ""), f.get("line") or 0))


def render_terminal(rep: dict) -> str:
    out = []
    out.append("=" * 78)
    out.append(f"skillguard {rep['skillguard_version']}  |  target: {rep['target']}")
    nat = rep["skillspector"]
    out.append(f"SkillSpector {nat.get('version') or '?'}: score={nat.get('score')} "
               f"severity={nat.get('severity')} recommendation={nat.get('recommendation')} "
               f"exit={nat.get('exit_code')} mode={'llm' if rep['llm'] else 'no-llm'}")
    al = rep["allowlist"]
    if al["status"] != "none":
        e = al.get("entry") or {}
        out.append(f"Allowlist: {al['status'].upper()}  entry={e.get('id')}  note={e.get('note') or '-'}")
        if al["status"] == "mismatch":
            d = al.get("diff") or {}
            out.append("  ALLOWLIST MISMATCH (TAMPERED/UPDATED): "
                       f"modified={d.get('modified')} added={d.get('added')} removed={d.get('removed')}")
    out.append("-" * 78)
    fs = sorted_findings(rep["findings"])
    if fs:
        out.append(f"{'SEV':<9} {'RULE':<9} {'SOURCE':<12} {'LOCATION':<40} MESSAGE")
        for f in fs:
            out.append(f"{f['severity']:<9} {f['rule_id']:<9} {f['source']:<12} {_loc(f)[:40]:<40} {f['message']}")
            rec = (f.get("details") or {}).get("recovered")
            if rec:
                out.append(f"{'':<9} recovered> {rec}")
            elif f.get("evidence") and f["source"] == "skillguard":
                out.append(f"{'':<9} evidence > {f['evidence'][:200]}")
    else:
        out.append("No findings.")
    out.append("-" * 78)
    out.append(f"VERDICT: {rep['verdict']}   (exit {rep['exit_code']}; fail-on {rep['fail_on']}; "
               f"findings-only gate: {rep['gate_verdict']})")
    out.append(f"Reason : {rep['reason']}")
    out.append("=" * 78)
    return "\n".join(out)


def render_json(rep: dict) -> str:
    return json.dumps(rep, ensure_ascii=False, indent=2)


def render_markdown(rep: dict) -> str:
    nat = rep["skillspector"]
    al = rep["allowlist"]
    L = ["# skillguard 体检报告", "",
         f"- 目标：{rep['target']}",
         f"- 最终结论：**{rep['verdict']}**（退出码 {rep['exit_code']}，fail-on {rep['fail_on']}）",
         f"- 原因：{rep['reason']}",
         f"- SkillSpector {nat.get('version') or '?'}：分数 {nat.get('score')}，等级 {nat.get('severity')}，"
         f"原结论 {nat.get('recommendation')}，原退出码 {nat.get('exit_code')}",
         f"- 白名单状态：{al['status']}", ""]
    if al["status"] == "mismatch":
        d = al.get("diff") or {}
        L += [f"> ALLOWLIST MISMATCH (TAMPERED/UPDATED)：修改 {d.get('modified')}，新增 {d.get('added')}，删除 {d.get('removed')}", ""]
    L += ["| 严重度 | 规则 | 来源 | 位置 | 说明 |", "|---|---|---|---|---|"]
    for f in sorted_findings(rep["findings"]):
        msg = f["message"].replace("|", "\\|")
        rec = (f.get("details") or {}).get("recovered")
        if rec:
            msg += "<br>还原内容：" + BT + rec.replace(BT, "'").replace("|", "\\|") + BT
        L.append(f"| {f['severity']} | {f['rule_id']} | {f['source']} | {_loc(f)} | {msg} |")
    if not rep["findings"]:
        L.append("| - | - | - | - | 无发现 |")
    L.append("")
    return "\n".join(L)
