"""Stand-in for the real scanners in end-to-end tests.

Called as: fake_tool.py <tool-name> <the real tool's arguments...>
It reads the same flags the real tool would, writes output in that tool's real
format, and exits with the tool's real exit codes. FAKE_FAIL=<tool> makes one
tool crash; FAKE_SLEEP=<tool> makes one hang.
"""
import json
import os
import sys
import time

tool, args = sys.argv[1], sys.argv[2:]


def arg(flag):
    return args[args.index(flag) + 1]


def write(path, text):
    assert os.path.isabs(path), f"{tool}: output path must be absolute, got {path}"
    with open(path, "w") as fh:
        fh.write(text)


if os.environ.get("FAKE_FAIL") == tool:
    print(f"{tool}: simulated crash", file=sys.stderr)
    sys.exit(3)
if os.environ.get("FAKE_SLEEP") == tool:
    time.sleep(30)

if tool == "nmap":
    target = args[-1]
    write(arg("-oX"), f"""<?xml version="1.0"?><nmaprun><host><address addr="{target}" addrtype="ipv4"/>
<hostnames><hostname name="ptr-name.cloudprovider.example" type="PTR"/></hostnames><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6"/></port>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx"/></port>
<port protocol="tcp" portid="8443"><state state="open"/><service name="http" tunnel="ssl"/>
<script id="http-vuln-cve2017-5638" output="VULNERABLE: Apache Struts CVE-2017-5638"/></port>
</ports></host></nmaprun>""")

elif tool == "masscan":
    ip = args[0]
    write(arg("-oJ"), f'[\n{{"ip": "{ip}", "ports": [{{"port": 80, "proto": "tcp", "status": "open"}}]}},\n'
                      f'{{"ip": "{ip}", "ports": [{{"port": 3306, "proto": "tcp", "status": "open"}}]}},\n]\n')

elif tool == "gvm-cli":
    assert "--gmp-password" not in args or arg("--gmp-password"), "empty password passed"
    xml = arg("--xml")
    if xml.startswith("<create_target"):
        print('<create_target_response status="201" id="tgt-1"/>')
    elif xml.startswith("<create_task"):
        assert 'id="tgt-1"' in xml
        print('<create_task_response status="201" id="task-1"/>')
    elif xml.startswith("<start_task"):
        print('<start_task_response status="202"><report_id>rep-1</report_id></start_task_response>')
    elif xml.startswith("<get_tasks"):
        print('<get_tasks_response status="200"><task id="task-1"><status>Done</status></task></get_tasks_response>')
    elif xml.startswith("<get_reports"):
        print("""<get_reports_response status="200"><report id="rep-1"><report><results>
<result id="a"><name>OpenSSH regreSSHion RCE</name><host>127.0.0.1</host><port>22/tcp</port>
<severity>8.1</severity><description>Race condition in sshd.</description>
<nvt oid="1.3.6.1.4.1.25623.1.0.1"><solution>Upgrade OpenSSH.</solution>
<refs><ref type="cve" id="CVE-2024-6387"/></refs></nvt></result></results></report></report></get_reports_response>""")
    else:
        sys.exit(1)

elif tool == "nuclei":
    url = arg("-u")
    rec = {"template-id": "git-config", "matched-at": url + "/.git/config",
           "info": {"name": "Git Config File Exposure", "severity": "medium",
                    "reference": ["https://example.org/git"], "classification": {"cve-id": None}}}
    write(arg("-o"), json.dumps(rec) + "\n")

elif tool == "nikto":
    write(arg("-o"), json.dumps([{"host": "127.0.0.1", "port": "80", "vulnerabilities": [
        {"id": "000126", "OSVDB": "0", "method": "GET", "url": "/",
         "msg": "The X-Content-Type-Options header is not set."},
        {"id": "003233", "OSVDB": "3233", "method": "GET", "url": "/icons/",
         "msg": "Directory indexing found."}]}]))
    sys.exit(1)  # nikto exits 1 when it reports items

elif tool == "ffuf":
    base = arg("-u").replace("/FUZZ", "")
    write(arg("-o"), json.dumps({"results": [{"url": base + "/.env", "status": 200, "length": 87},
                                             {"url": base + "/images", "status": 301, "length": 0}]}))

elif tool == "gobuster":
    write(arg("-o"), "/admin                (Status: 403) [Size: 199]\n/index.html           (Status: 200) [Size: 612]\n")

elif tool == "dirsearch":
    url = arg("-u").rstrip("/")
    write(arg("-o"), json.dumps({"info": {}, "results": [
        {"url": url + "/backup.zip", "status": 200, "content-length": 2048}]}))

elif tool == "dirbuster":
    os.chdir("/")  # Kali's launcher cds into the jar folder before running
    write(arg("-r"), "Dirs found with a 200 response:\n\n/\n/uploads/\n\nFiles found with a 200 responce:\n\n/phpinfo.php\n")

elif tool == "wpscan":
    write(arg("-o"), json.dumps({
        "version": {"number": "6.0", "status": "insecure", "vulnerabilities": [
            {"title": "WP < 6.0.3 Stored XSS", "fixed_in": "6.0.3", "references": {"cve": ["2022-43497"]}}]},
        "interesting_findings": [{"to_s": "XML-RPC seems to be enabled", "url": "x/xmlrpc.php"}],
        "users": {"admin": {}}}))
    sys.exit(5)  # wpscan: vulnerabilities found

elif tool == "sqlmap":
    url = arg("-u")
    print(f"""[12:00:01] [INFO] testing URL '{url}/item.php?id=1'
sqlmap identified the following injection point(s) with a total of 40 HTTP(s) requests:
---
Parameter: id (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: id=1 AND 4242=4242
---""")

else:
    sys.exit(f"unknown fake tool {tool}")
