"""Runs sign-ins and machine clients for the shared live tests. One JSON command and one answer per line."""
from concurrent.futures import ThreadPoolExecutor
import json
import sys

from authika import Client, Unavailable, VerificationError


def report(found):
    return dict(active=found.active, client_id=found.client_id, scopes=sorted(found.scopes))


class Runner:
    def configure(self, issuer, audience, redirect_uri, client_secret):
        self.flow = Client(issuer, audience).sign_in(redirect_uri, client_secret=client_secret)
        return {}

    def start(self):
        started = self.flow.start()
        return dict(url=started.url, handle=started.handle)

    def finish(self, handle, query):
        self.session = self.flow.finish(handle, query)
        return dict(issuer=self.session.issuer, sub=self.session.subject, access_token=self.session.access_token)

    def refresh(self):
        # Two callers at once must share one request.
        with ThreadPoolExecutor(2) as pool:
            first, second = [pool.submit(self.session.refresh) for _ in range(2)]
            return dict(access_token=first.result(), shared=first.result() == second.result())

    def sign_out(self):
        self.session.sign_out()
        return {}

    def service(self, issuer, audience, client_secret, scope):
        self.tokens = Client(issuer, audience).service_tokens(client_secret, scope)
        return {}

    def get(self):
        with ThreadPoolExecutor(2) as pool:
            first, second = [pool.submit(self.tokens.get) for _ in range(2)]
            return dict(access_token=first.result(), shared=first.result() == second.result())

    def inspector(self, issuer, audience, client_secret):
        self.inspection = Client(issuer, audience).inspector(client_secret)
        return {}

    def inspect(self, token):
        return report(self.inspection.inspect(token))

    def authorize(self, header, scope):
        return report(self.inspection.authorize(header, scope))


if __name__ == "__main__":
    runner = Runner()
    for line in sys.stdin:
        options = json.loads(line)
        try:
            answer = getattr(runner, options.pop("command"))(**options)
        except VerificationError:
            answer = dict(error="denied")
        except Unavailable:
            answer = dict(error="unavailable")
        print(json.dumps(answer), flush=True)
