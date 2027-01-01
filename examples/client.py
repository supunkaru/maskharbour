"""Call MaskHarbour from another tool, such as a SOC triage app.

    MASKHARBOUR_TOKEN=mh_... python examples/client.py examples/sample.log
"""

import os
import sys

import httpx

URL = os.environ.get("MASKHARBOUR_URL", "http://127.0.0.1:8100")
TOKEN = os.environ.get("MASKHARBOUR_TOKEN", "")  # make one on the Account page


def analyze(logs: str, question: str = "") -> dict:
    headers = {"Authorization": f"Bearer {TOKEN}"}
    reply = httpx.post(f"{URL}/v1/analyze", json={"text": logs, "question": question}, headers=headers, timeout=330)
    if reply.status_code != 200:
        # Stop here. Never fall back to sending the raw logs somewhere else.
        raise RuntimeError(reply.json().get("detail", reply.status_code))
    return reply.json()


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8") as fh:
        result = analyze(fh.read())
    print(result["answer"]["verdict"], "-", result["answer"]["summary"])
    print("Hidden from the LLM:", result["counts"])
