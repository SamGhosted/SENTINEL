import hashlib, subprocess, yaml
from flask import request

def view():
    uid = request.args.get("id")
    cur.execute("SELECT * FROM users WHERE id = %s", (uid,))
    subprocess.run(["ping", "-c", "1", "localhost"], shell=False)
    cfg = yaml.safe_load(open("config.yml"))
    h = hashlib.sha256(b"x")
