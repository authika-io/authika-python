"""Read a single synthetic login from stdin. Never echo the credentials."""
import asyncio
import json
import sys

from authika import Client, VerificationError


async def run():
    data = json.load(sys.stdin)
    login = Client.demo(data["issuer"], data["audience"]).login(data["nonce"])
    tokens = data["id_token"], data["access_token"]
    identity = await login.verify_async(*tokens)
    if (identity.issuer, identity.subject) != (data["issuer"], data["issuer"].rsplit("/", 1)[1] + "-alice"):
        raise RuntimeError("unexpected identity")
    try:
        login.verify(*tokens)
    except VerificationError:
        print("Python verification, UserInfo and replay checks passed")
        return
    raise RuntimeError("replay accepted")


if __name__ == "__main__":
    asyncio.run(run())
