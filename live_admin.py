"""Read {realm, admin, viewer, foreign} from the Authika test runner on stdin."""
import json
import sys

from authika_admin import Admin, AdminError


def refused(code, attempt):
    try:
        attempt()
    except AdminError as error:
        if error.code == code:
            return
    raise RuntimeError("expected " + code)


data = json.load(sys.stdin)
users = Admin(data["realm"], data["admin"]).users
reader = Admin(data["realm"], data["viewer"]).users
refused("invalid", lambda: Admin(data["realm"], data["foreign"]))
names = ["python-a", "python-b", "python-c"]
for name in names:
    users.create(name, "demo")
if [i["id"] for i in reader.all(limit=2) if i["id"].startswith("python-")] != names:
    raise RuntimeError("unexpected listing")
version = reader.read("python-a")["version"]
refused("denied", lambda: reader.update("python-a", "other", version))
updated = users.update("python-a", "other", version)
refused("conflict", lambda: users.disable("python-a", version))
disabled = users.disable("python-a", updated["version"])
enabled = users.enable("python-a", disabled["version"])
if disabled["enabled"] or not enabled["enabled"]:
    raise RuntimeError("unexpected state")
users.delete("python-a", enabled["version"])
refused("not_found", lambda: users.read("python-a"))
print("Python admin lifecycle, paging, denial and conflict passed")
