"""Read sign-ins from the shared case runner on stdin and print their outcomes."""
import json
import sys
from time import sleep

from authika import Client, Unavailable, VerificationError

data = json.load(sys.stdin)
client = Client(data["issuer"], data["audience"])
outcomes = []
for index, item in enumerate(data["logins"]):
    if index == 1:
        sleep(data["pause"])
    try:
        client.login(item["nonce"]).verify(item["id_token"], item["access_token"])
        outcomes.append("ok")
    except VerificationError:
        outcomes.append("denied")
    except Unavailable:
        outcomes.append("unavailable")
print(json.dumps(outcomes))
