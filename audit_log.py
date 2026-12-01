import argparse
import hashlib
import hmac
import json
import os
import sys
import time

KEY_FILE = "audit.key"
GENESIS = "0" * 64


# Establishes the audit log
def load_key() -> bytes:
    if not os.path.exists(KEY_FILE):
        with open(KEY_FILE, "wb") as f:
            f.write(os.urandom(32))
    with open(KEY_FILE, "rb") as f:
        return f.read()


def compute_hash(key: bytes, prev_hash: str, entry: dict) -> str:
    entry_text = json.dumps(entry, sort_keys=True, separators=(",", ":"))
    return hmac.new(key, (prev_hash + entry_text).encode(),
                    hashlib.sha256).hexdigest()


def head_path(log_file: str) -> str:
    return log_file + ".head"


def _last_hash(log_file: str) -> str:
    last = GENESIS
    if os.path.exists(log_file):
        with open(log_file) as f:
            for line in f:
                if line.strip():
                    last = json.loads(line)["hash"]
    return last


def append_entry(entry: dict, log_file: str) -> dict:
    key = load_key()
    entry = dict(entry)
    entry.setdefault("timestamp", time.strftime("%Y-%m-%d %H:%M:%S"))
    prev = _last_hash(log_file)
    record = {"entry": entry, "prev_hash": prev,
              "hash": compute_hash(key, prev, entry)}
    with open(log_file, "a") as f:
        f.write(json.dumps(record) + "\n")
    # "Head" file: remembers the newest hash so deleting the LAST entries
    # (which leaves no later entry to expose it) is still detected.
    with open(head_path(log_file), "w") as f:
        f.write(record["hash"])
    return record


def verify_log(log_file: str):
    key = load_key()
    expected_prev = GENESIS
    n = 0
    with open(log_file) as f:
        for n, line in enumerate(f, start=1):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                return (False, n, "line is not valid JSON")
            if rec["prev_hash"] != expected_prev:
                return (False, n, "chain broken (an earlier entry was "
                                  "deleted or reordered)")
            good = compute_hash(key, rec["prev_hash"], rec["entry"])
            if not hmac.compare_digest(good, rec["hash"]):
                return (False, n, "entry contents were modified")
            expected_prev = rec["hash"]
    if os.path.exists(head_path(log_file)):
        with open(head_path(log_file)) as f:
            if f.read().strip() != expected_prev:
                return (False, n + 1, "log is shorter than expected "
                                      "(the last entry or entries were deleted)")
    return (True, None)


# ABAC System
def as_list(x):
    return x if isinstance(x, list) else [x]


def to_minutes(hhmm: str) -> int:
    h, m = hhmm.split(":")
    return int(h) * 60 + int(m)


def env_reasons(renv: dict, req: dict) -> list:
    env = req.get("env", {})
    reasons = []
    if "days" in renv:
        day = env.get("day")
        if day is None:
            reasons.append("env.day is missing")
        elif day not in renv["days"]:
            reasons.append(f"day {day} is not in {renv['days']}")
    if "hours" in renv:
        start, end = renv["hours"]
        t = env.get("time")
        if t is None:
            reasons.append("env.time is missing")
        else:
            try:
                if not to_minutes(start) <= to_minutes(t) <= to_minutes(end):
                    reasons.append(f"time {t} is outside {start}-{end}")
            except ValueError:
                reasons.append(f"time {t!r} is not in HH:MM format")
    return reasons


def mismatch_reasons(rule: dict, req: dict, check_env: bool = True) -> list:
    reasons = []
    for part in ("subject", "resource"):
        for attr, wanted in rule[part].items():
            actual = req[part].get(attr)
            if actual is None:
                reasons.append(f"{part}.{attr} is missing")
            elif actual != wanted:
                reasons.append(f"{part}.{attr} is {actual!r}, rule needs {wanted!r}")
    if req["action"] not in as_list(rule["action"]):
        reasons.append(f"action {req['action']!r} not in {as_list(rule['action'])}")
    if check_env and rule.get("env"):
        reasons += env_reasons(rule["env"], req)
    return reasons


def decide(req: dict, rules: list, check_env: bool = True):
    matches = [r for r in rules if not mismatch_reasons(r, req, check_env)]
    for r in matches:
        if r["effect"] == "deny":
            return "DENY", r["id"]
    for r in matches:
        if r["effect"] == "allow":
            return "ALLOW", r["id"]
    return "DENY", "default"


def explain_denial(req: dict, rules: list, check_env: bool = True) -> list:
    if not rules:
        return ["no rules are defined"]
    return [f"{r['id']} did not match: " + "; ".join(mismatch_reasons(r, req, check_env))
            for r in rules if mismatch_reasons(r, req, check_env)]


def describe_rule(rule: dict) -> str:
    parts = [f"{rule['id']}: {rule['effect'].upper()}",
             f"subject {rule['subject']}", f"may {as_list(rule['action'])}",
             f"resource {rule['resource']}"]
    env = rule.get("env", {})
    if "days" in env:
        parts.append(f"on {env['days']}")
    if "hours" in env:
        parts.append(f"between {env['hours'][0]} and {env['hours'][1]}")
    return " | ".join(parts)


# Loading JSON File 
def load_json(path: str):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        sys.exit(f"Cannot find {path}")
    except json.JSONDecodeError as e:
        sys.exit(f"{path} is not valid JSON: {e}")


def validate_rules(rules):
    if not isinstance(rules, list):
        sys.exit("rules file must contain a list of rules")
    for r in rules:
        for key in ("id", "effect", "subject", "resource", "action"):
            if key not in r:
                sys.exit(f"rule {r.get('id', '?')} is missing '{key}'")
        if r["effect"] not in ("allow", "deny"):
            sys.exit(f"rule {r['id']}: effect must be 'allow' or 'deny'")


def validate_requests(requests):
    if not isinstance(requests, dict):
        sys.exit("requests file must be an object of {label: request}")
    for label, q in requests.items():
        for key in ("subject", "resource", "action"):
            if key not in q:
                sys.exit(f"request '{label}' is missing '{key}'")


# This is buidling the log
def log_decision(engine, label, req, decision, rule_id, why, log_file):
    append_entry({"engine": engine, "request": label,
                  "subject": req["subject"].get("name", "unknown"),
                  "resource": req["resource"], "action": req["action"],
                  "env": req.get("env", {}), "decision": decision,
                  "rule": rule_id, "why": why}, log_file)


def build_log(rules, requests, log_file):
    for path in (log_file, head_path(log_file)):
        if os.path.exists(path):
            os.remove(path)
    meta = []
    for label, req in requests.items():
        correct = decide(req, rules, True)
        broken = decide(req, rules, False)
        for engine, (d, rid), chk in (("correct", correct, True),
                                      ("broken (ignores context)", broken, False)):
            why = explain_denial(req, rules, chk) if rid == "default" else []
            log_decision(engine, label, req, d, rid, why, log_file)
            meta.append({"line": len(meta) + 1, "engine": engine, "label": label,
                         "decision": d,
                         "leak": (not chk) and d == "ALLOW" and correct[0] == "DENY"})
    return meta


def edit_line(log_file, index, fn):
    with open(log_file) as f:
        lines = f.readlines()
    lines = fn(lines, index)
    with open(log_file, "w") as f:
        f.writelines(lines)


def flip_decision(lines, i):
    rec = json.loads(lines[i])
    rec["entry"]["decision"] = "DENY" if rec["entry"]["decision"] == "ALLOW" else "ALLOW"
    lines[i] = json.dumps(rec) + "\n"
    return lines


def delete_line(lines, i):
    del lines[i]
    return lines


# Inital demonstration 
def main():
    ap = argparse.ArgumentParser(description="ABAC engine + HMAC audit log demo")
    ap.add_argument("--rules", default="rules.json")
    ap.add_argument("--requests", default="requests.json")
    ap.add_argument("--log", default="demo_audit.log")
    args = ap.parse_args()

    rules = load_json(args.rules)
    requests = load_json(args.requests)
    validate_rules(rules)
    validate_requests(requests)

    print("*** User Rule ", args.rules + ") ***")
    for r in rules:
        print("  " + describe_rule(r))

    print("\n*** Failure Case: ABAC engine vs. RBAC engine ***")
    for label, req in requests.items():
        c = decide(req, rules, True)
        b = decide(req, rules, False)
        print(f"\n{label}")
        print(f"   correct engine : {c[0]} (rule: {c[1]})")
        if c[1] == "default":
            for line in explain_denial(req, rules, True):
                print(f"        {line}")
        print(f"   broken engine  : {b[0]} (rule: {b[1]})")
        if b[0] == "ALLOW" and c[0] == "DENY":
            print("   >> LEAK: the broken engine grants access the policy forbids.")
        elif b == c:
            print("   >> Same result: this request does not expose the flaw.")

    print("\n*** AUDIT LOG ***")
    meta = build_log(rules, requests, args.log)
    if not meta:
        sys.exit("No requests to log.")
    print(f"Logged {len(meta)} decisions. verify:", verify_log(args.log))

# This targets the first leak unless additional entry is entered
    leaks = [m for m in meta if m["leak"]]
    target = leaks[0] if leaks else meta[0]
    what = "the LEAK entry" if leaks else "the first entry (no leaks in this data)"
    tag = f"entry {target['line']} ({target['label']}, {target['engine']}, {target['decision']})"

    print(f"\nAttack A: attacker rewrites {what}: {tag}")
    edit_line(args.log, target["line"] - 1, flip_decision)
    print("   verify:", verify_log(args.log))

    print(f"\nAttack B: attacker deletes {what}: {tag}")
    build_log(rules, requests, args.log)
    edit_line(args.log, target["line"] - 1, delete_line)
    print("   verify:", verify_log(args.log))


if __name__ == "__main__":
    main()
