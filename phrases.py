import re

CWES = {
    "CWE-77": "that lets them run commands",
    "CWE-78": "that lets them run commands",
    "CWE-88": "that lets them run commands",
    "CWE-94": "that lets them run their own code",
    "CWE-95": "that lets them run their own code",
    "CWE-917": "that lets them run their own code",
    "CWE-502": "that lets them run their own code",
    "CWE-1336": "that lets them run their own code",
    "CWE-798": "hard-coded passwords",
    "CWE-259": "hard-coded passwords",
    "CWE-321": "hard-coded keys",
    "CWE-287": "a login bypass",
    "CWE-288": "a login bypass",
    "CWE-290": "a login bypass",
    "CWE-306": "a missing login check",
    "CWE-1390": "weak login checks",
    "CWE-521": "weak passwords",
    "CWE-284": "missing access checks",
    "CWE-285": "missing access checks",
    "CWE-639": "missing access checks",
    "CWE-862": "missing access checks",
    "CWE-863": "broken access checks",
    "CWE-269": "that gives them admin rights",
    "CWE-264": "that gives them admin rights",
    "CWE-276": "unsafe default permissions",
    "CWE-1188": "unsafe default settings",
    "CWE-434": "that lets them upload harmful files",
    "CWE-89": "that opens up the database",
    "CWE-22": "that exposes files on the server",
    "CWE-23": "that exposes files on the server",
    "CWE-36": "that exposes files on the server",
    "CWE-73": "that exposes files on the server",
    "CWE-59": "that exposes files on the server",
    "CWE-552": "that exposes files on the server",
    "CWE-611": "that exposes files on the server",
    "CWE-918": "that makes the server send requests for them",
    "CWE-79": "that runs scripts in your browser",
    "CWE-352": "that tricks users into clicking",
    "CWE-200": "that leaks information",
    "CWE-209": "that leaks information",
    "CWE-532": "that leaks information",
    "CWE-787": "a memory bug",
    "CWE-416": "a memory bug",
    "CWE-119": "a memory bug",
    "CWE-120": "a memory bug",
    "CWE-121": "a memory bug",
    "CWE-122": "a memory bug",
    "CWE-125": "a memory bug",
    "CWE-843": "a memory bug",
    "CWE-190": "a memory bug",
    "CWE-347": "missing signature checks",
    "CWE-295": "broken certificate checks",
    "CWE-338": "weak randomness",
    "CWE-330": "weak randomness",
    "CWE-506": "a hidden backdoor",
    "CWE-400": "that crashes it",
    "CWE-404": "that crashes it",
    "CWE-476": "that crashes it",
    "CWE-835": "that crashes it",
    "CWE-770": "that crashes it",
}

IMPACTS = [
    (r"command injection|execut\w* (arbitrary |remote |os |system |shell )*commands", "that lets them run commands"),
    (r"remote code execution|code execution|execut\w* (arbitrary |malicious |remote )*code", "that lets them run their own code"),
    (r"take over|takeover|full control", "that lets them take over"),
    (r"hard-?coded (credential|password|key)", "hard-coded passwords"),
    (r"(authentication|auth|login) bypass|bypass\w* (the )?(authentication|login|auth)", "a login bypass"),
    (r"escalat\w* (their )?privileges|privilege escalation", "that gives them admin rights"),
    (r"upload (arbitrary |malicious )*files|unrestricted (file )?upload", "that lets them upload harmful files"),
    (r"sql injection", "that opens up the database"),
    (r"path traversal|directory traversal|read (arbitrary |local |sensitive )*files", "that exposes files on the server"),
    (r"server-side request forgery|ssrf", "that makes the server send requests for them"),
    (r"cross-site scripting|xss", "that runs scripts in your browser"),
    (r"disclos\w*|leak\w*|expos\w* sensitive", "that leaks information"),
    (r"denial of service|crash", "that crashes it"),
]


def flaw_phrase(description, cwes):
    for cwe in cwes:
        if cwe in CWES:
            return CWES[cwe]

    text = description.lower()
    text = re.split(r"potentially|could lead to|can be chained|could be chained|when chained", text)[0]
    for pattern, phrase in IMPACTS:
        if re.search(pattern, text):
            return phrase

    return ""


def attack_line(phrase, product):
    if not phrase:
        return [("attackers are exploiting a flaw in ", False), (product, True)]
    if phrase.startswith("that "):
        return [("attackers are exploiting a flaw in ", False), (product, True), (" " + phrase, False)]
    return [(f"attackers are exploiting {phrase} in ", False), (product, True)]


def device_type(description):
    text = description.lower()
    for device in ("router", "firewall", "camera", "nas", "printer"):
        if re.search(rf"\b{device}s?\b", text):
            return "NAS" if device == "nas" else device
    return ""
