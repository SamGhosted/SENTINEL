import hashlib, os, pickle, subprocess, requests, yaml
from flask import request, redirect, Markup

def view():
    uid = request.args.get("id")
    cur.execute(f"SELECT * FROM users WHERE id = {uid}")
    os.system("ping " + request.args.get("host"))
    data = pickle.loads(request.data)
    cfg = yaml.load(request.data)
    page = open(request.args.get("file"))
    return redirect(request.args.get("next"))

def fetch():
    target = request.args.get("url")
    requests.get(target)
    token = random.randint(0, 10**9)
    h = hashlib.md5(b"x")
    requests.get("https://intranet", verify=False)
    return Markup(request.args.get("q"))
