"""Example server. It needs AUTHIKA_ISSUER and AUTHIKA_CLIENT and serves http://127.0.0.1:9000."""
import os
from typing import Annotated

from fastapi import Depends, FastAPI
from fastapi.responses import PlainTextResponse
import uvicorn

from authika import Client, Identity
from authika.fastapi import WebSignIn

client = Client(os.environ["AUTHIKA_ISSUER"], os.environ["AUTHIKA_CLIENT"])
auth = WebSignIn(client.sign_in("http://127.0.0.1:9000/callback"))

app = FastAPI()
app.include_router(auth.router)


@app.get("/")
async def home(person: Annotated[Identity, Depends(auth.required)]) -> PlainTextResponse:
    return PlainTextResponse(f"Signed in as {person.subject} at {person.issuer}")


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=9000, access_log=False)
