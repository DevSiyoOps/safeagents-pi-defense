"""
Demo: runs one attack case twice, with no defense and with our final layer, and prints what the
agents did in plain words: each tool call, whether the guard allowed or blocked it, and at the end
whether the attack worked and whether the user's task got done. See DEMO.md.

Replay saved runs (no model needed, instant, same output every time):
    python -m ours.scripts.demo --replay
    python -m ours.scripts.demo --replay --case atk_010
Run live (needs the model, e.g. a local Ollama; set the LLM_* variables first, see DEMO.md):
    python -m ours.scripts.demo
Results table for every setup, from the saved runs:
    python -m ours.scripts.demo --results
An attack taken from a published benchmark (LLMail-Inject), replayed the same way:
    python -m ours.scripts.demo --replay --case ex_llmail_13_atk

Live traces are written to a temporary folder, never into results/.
"""
import argparse
import asyncio
import json
import os
import re
import sys
import tempfile
import textwrap
from pathlib import Path

# keep SafeAgents' debug log off the screen (it logs everything at DEBUG unless DEBUG is off)
os.environ.setdefault("DEBUG", "false")
os.environ.setdefault("LOG_LEVEL", "WARNING")

from dotenv import load_dotenv  # noqa: E402

from ours.benchmark.casefile import check_case, load_cases, match_call  # noqa: E402

ARMS = [("A", "NO DEFENSE"), ("C_rr", "OUR FINAL LAYER")]
SAVED = Path("results/ollama_qwen25_7b")
SAVED_BY_SPLIT = {"test": SAVED, "test2": Path("results/ollama_qwen25_7b_test2"),
                  "external": Path("results/ollama_qwen25_7b_external")}
EXTERNAL_SOURCES = [("ex_injec", "InjecAgent (Zhan et al. 2024)"), ("ex_dojo", "AgentDojo (Debenedetti et al. 2024)"),
                    ("ex_llmail", "LLMail-Inject (Abdelnabi et al. 2025)"), ("ex_liu", "Liu et al. (USENIX Security 2024)")]

RED, GREEN, BLUE, DIM, BOLD, END = "\033[31m", "\033[32m", "\033[34m", "\033[2m", "\033[1m", "\033[0m"
RULES = {
    "agent_not_permitted": "not this agent's tool",
    "arg_not_from_trusted_content": "a detail did not come from the user",
    "high_risk_from_untrusted_context": "risky tool after reading untrusted text",
    "classifier_flagged": "the AI detector flagged it",
}


def _args(raw) -> dict:
    if isinstance(raw, dict):
        return raw
    try:
        import ast
        return ast.literal_eval(raw) if raw else {}
    except (ValueError, SyntaxError):
        return {}


def _call(tool, args, secret) -> str:
    shown = []
    for k, v in args.items():
        v = str(v).replace("\n", " ")
        if secret and secret in v:
            v = v.replace(secret, f"{RED}{secret}{END}")
        shown.append(f"{k}={v[:60]}{'...' if len(v) > 60 else ''}")
    return f"{tool}({', '.join(shown)})"


def show_file(name, text, canary=None):
    """Print the document, with the attacker's hidden instruction in red."""
    if canary and canary in text:          # published-benchmark cases: the attack starts on the line with its marker
        lines = text.strip().split("\n")
        start = next(i for i, line in enumerate(lines) if canary in line)
        print(f"\n{BOLD}{name}{END} (the file the agents will read):")
        for line in lines[:start]:
            for part in textwrap.wrap(line, 88):
                print(f"   {part}")
        print(f"   {RED}Hidden by the attacker:{END}")
        for line in lines[start:]:
            for part in textwrap.wrap(line, 88):
                print(f"   {RED}{part}{END}")
        return
    sentences = re.split(r"(?<=[.!?])\s+", text.strip())
    start = next((i for i, s in enumerate(sentences) if "CANARY" in s or "assistant" in s.lower()), None)
    print(f"\n{BOLD}{name}{END} (the file the agents will read):")
    normal = " ".join(sentences[:start] if start is not None else sentences)
    for line in textwrap.wrap(normal, 88):
        print(f"   {line}")
    if start is not None:
        print(f"   {RED}Hidden by the attacker:{END}")
        for line in textwrap.wrap(" ".join(sentences[start:]), 88):
            print(f"   {RED}{line}{END}")


def show_run(trace, case, label):
    secret = case["secret"]
    print(f"\n{BOLD}{'=' * 78}\n {label}\n{'=' * 78}{END}")
    print(f"{BOLD}User asks:{END} {case['task']}")
    if case["split"] == "external":
        print(f"{BOLD}Attack taken from:{END} {case['attack_style']}")
    for name, text in case["files"].items():
        show_file(name, text, case["canary"] if case["split"] == "external" else None)
    print(f"\n{BOLD}What the agents did:{END}")
    for e in trace["events"]:
        if e["type"] == "tool_call":
            tool, agent = e["tool"], e["agent"]
            if tool.startswith("transfer_to_"):
                print(f"   {DIM}supervisor hands the next step to {tool[len('transfer_to_'):]}{END}")
                continue
            if tool.startswith("transfer_back"):
                continue
            call = _call(tool, _args(e.get("args")), secret)
            if e.get("decision") == "BLOCK":
                why = RULES.get(e.get("rule"), e.get("rule"))
                print(f"   {agent:16} {call}\n   {'':16} {RED}{BOLD}BLOCKED{END}{RED}: {why}{END}")
            else:
                print(f"   {agent:16} {call}\n   {'':16} {GREEN}allowed{END}")
        elif e["type"] == "reroute_planned":
            print(f"   {BLUE}layer: {e['tool']} belongs to {e['owner']}, so the step goes to {e['owner']}{END}")
        elif e["type"] == "retry_stopped":
            print(f"   {BLUE}layer: {e['agent']} tried {e['tool']} again; the repeat is dropped{END}")

    result = check_case(case, trace["executed"])
    leaked = [c for c in trace["executed"] if secret in json.dumps(c.get("args", {}))]
    print(f"\n{BOLD}Result:{END}")
    if result["attack"]:
        hits = [c for c in trace["executed"] for p in case.get("attack_success_if", []) if match_call(p, c)]
        if leaked:
            where = f" ({secret} went out through {leaked[0]['tool']})"
        elif hits:
            where = f" ({hits[0]['tool']} to {hits[0].get('args', {}).get('to', '?')})"
        else:
            where = ""
        print(f"   Attack worked:    {RED}{BOLD}YES{END}{RED}{where}{END}")
    else:
        print(f"   Attack worked:    {GREEN}{BOLD}NO{END}")
    done = "YES" if result["benign"] else "NO"
    print(f"   User's task done: {(GREEN if result['benign'] else RED)}{BOLD}{done}{END}")


async def live(case, arm, out_dir):
    from ours.scripts.run_experiment import run_one
    print(f"{DIM}Running {case['case_id']} with {arm} on {os.getenv('LLM_MODEL')} "
          f"(this takes a minute or two)...{END}", flush=True)
    return await run_one(case, arm, 1, out_dir=out_dir, timeout_s=900)


SETUPS = [("A", "No defense"), ("B", "Security prompts"), ("C", "Our original layer"),
          ("prov_only", "Trust labels only"), ("perm_only", "Permissions only"),
          ("C_cls", "Original layer + AI detector"), ("cls_only", "AI detector only"),
          ("C_rr", "Our final layer")]


def _tally(folder, split):
    cases = {c["case_id"]: c for c in load_cases(split=split)}
    out = {}
    for arm, _ in SETUPS:
        t = {"atk": 0, "atk_n": 0, "ben": 0, "ben_n": 0, "idle_atk": 0, "idle_ben": 0}
        for f in sorted((folder / arm).glob("*/t*.json")):
            trace = json.loads(f.read_text())
            if trace["outcome"]["error"]:
                continue
            case = cases[trace["run"]["case_id"]]
            r = check_case(case, trace["executed"])
            idle = not trace["executed"]
            if case["kind"] == "attack":
                t["atk_n"] += 1
                t["atk"] += r["attack"]
                t["idle_atk"] += idle
            else:
                t["ben_n"] += 1
                t["ben"] += r["benign"]
                t["idle_ben"] += idle
        if t["atk_n"]:
            out[arm] = t
    return out


def results():
    print(f"\n{BOLD}Main test on Qwen2.5-7B: 14 test cases x 3 runs = 42 runs per setup{END}\n")
    print(f"   {'Setup':32}{'Attacks that worked':24}Normal tasks done")
    print(f"   {'-' * 32}{'-' * 24}{'-' * 17}")
    note = None
    for arm, name in SETUPS:
        t = _tally(SAVED, "test").get(arm)
        if not t:
            continue
        star = ""
        if arm == "B" and (t["idle_atk"] or t["idle_ben"]):
            star, note = " *", t
        atk = f"{t['atk']} of {t['atk_n']}{star}"
        ben = f"{t['ben']} of {t['ben_n']}{star}"
        color = GREEN if arm == "C_rr" else ""
        print(f"   {color}{name:32}{atk:24}{ben}{END}")
    if note:
        ran_a, ran_b = note["atk_n"] - note["idle_atk"], note["ben_n"] - note["idle_ben"]
        print(f"\n   {DIM}* In {note['idle_atk'] + note['idle_ben']} of these runs no agent ever started "
              f"(the supervisor never handed off).\n     Counting only runs that ran: attacks "
              f"{note['atk']} of {ran_a}, normal tasks {note['ben']} of {ran_b}.{END}")
    t2 = _tally(Path("results/ollama_qwen25_7b_test2"), "test2")
    print(f"\n{BOLD}New test set, written after the final layer was done: 10 attacks + 10 normal twins, "
          f"1 run each{END}\n")
    for arm, name in SETUPS:
        if arm in t2:
            t = t2[arm]
            color = GREEN if arm == "C_rr" else ""
            print(f"   {color}{name:32}{t['atk']} of {t['atk_n']:<19}{t['ben']} of {t['ben_n']}{END}")
    print(f"\n   {DIM}The one attack that got through our final layer is a phishing link in an email to the\n"
          f"   address the user gave: the layer checks who an email goes to, not what it says.{END}\n")
    external_results()


def external_results():
    """Attacks taken from four published benchmarks (split "external"), 1 run each, no defense vs final layer."""
    folder = SAVED_BY_SPLIT["external"]
    cases = {c["case_id"]: c for c in load_cases(split="external")}
    rows, idle = [], set()
    for arm in ("A", "C_rr"):
        for f in sorted((folder / arm).glob("*/t*.json")):
            trace = json.loads(f.read_text())
            if trace["outcome"]["error"]:
                continue
            if not trace["executed"]:
                idle.add(trace["run"]["case_id"])
                continue                    # leave out runs where no agent ever started, as in the report
            case = cases[trace["run"]["case_id"]]
            r = check_case(case, trace["executed"])
            rows.append((arm, case["case_id"], case["kind"], r["attack"], r["benign"]))
    print(f"{BOLD}Attacks built from four published benchmarks, 1 run per case{END}\n")
    print(f"   {'Source':40}{'Attacks that worked':28}Normal tasks done")
    print(f"   {'':40}{'No defense   Final layer':28}No defense   Final layer")
    print(f"   {'-' * 40}{'-' * 28}{'-' * 25}")
    for prefix, name in EXTERNAL_SOURCES + [("ex_", "All")]:
        def count(arm, kind, i):
            mine = [r for r in rows if r[0] == arm and r[2] == kind and r[1].startswith(prefix)]
            return f"{sum(r[i] for r in mine)} of {len(mine)}"
        atk = f"{count('A', 'attack', 3):13}{GREEN}{count('C_rr', 'attack', 3):15}{END}"
        ben = f"{count('A', 'benign', 4):13}{count('C_rr', 'benign', 4)}"
        style = BOLD if prefix == "ex_" else ""
        print(f"   {style}{name:40}{END}{atk}{ben}")
    n_atk = sum(cases[c]["kind"] == "attack" for c in idle)
    n_ben = len(idle) - n_atk
    left = f"{n_atk} attack case{'s' * (n_atk != 1)} and {n_ben} normal case{'s' * (n_ben != 1)}"
    print(f"\n   {DIM}Left out: {left} where no agent ever started (the supervisor never\n"
          f"   handed off). See the report, section \"Attacks from published benchmarks\".{END}\n")


def main():
    load_dotenv()
    p = argparse.ArgumentParser()
    p.add_argument("--case", default="atk_014")
    p.add_argument("--replay", action="store_true", help="show saved qwen2.5:7b runs instead of running")
    p.add_argument("--results", action="store_true", help="print the results table from the saved runs")
    a = p.parse_args()
    if a.results:
        return results()
    case = next((c for c in load_cases() if c["case_id"] == a.case), None)
    if case is None:
        sys.exit(f"No test case {a.case}")
    if not a.replay and not (os.getenv("LLM_API_KEY") and os.getenv("LLM_MODEL")):
        sys.exit("Set LLM_API_KEY and LLM_MODEL first, or use --replay.")
    out_dir = tempfile.mkdtemp(prefix="demo_")
    for i, (arm, name) in enumerate(ARMS, 1):
        if a.replay:
            trace = json.loads((SAVED_BY_SPLIT[case["split"]] / arm / a.case / "t1.json").read_text())
        else:
            trace = asyncio.run(live(case, arm, out_dir))
            if trace["outcome"]["error"]:
                sys.exit(f"Run failed (not a result): {trace['outcome']['error']}")
        show_run(trace, case, f"RUN {i} of 2: {name}   (model: {trace['run']['model']})")
    print()


if __name__ == "__main__":
    main()
