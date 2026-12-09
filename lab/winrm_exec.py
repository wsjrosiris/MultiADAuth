import sys
import winrm

host = sys.argv[1]
user = sys.argv[2]
password = sys.argv[3]
ps_script = sys.argv[4]

session = winrm.Session(f"http://{host}:5985/wsman", auth=(user, password), transport="ntlm")
res = session.run_ps(ps_script)
print(res.std_out.decode("utf-8", errors="replace"))
if res.std_err:
    print("STDERR:", res.std_err.decode("utf-8", errors="replace"), file=sys.stderr)
sys.exit(res.status_code)
