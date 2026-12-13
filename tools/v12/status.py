"""Local, read-only observer check. Run twice to check progress."""
import sys
import json
import urllib.request

GENESIS = "0x678107bc4d21a4e7f9b12ee817af0c93f074cf04fbd7ee716976af42ca92f4c8"

def rpc(method, *params):
    body = json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params)).encode()
    request = urllib.request.Request(("http://127.0.0.1:9954" if "--pool" in sys.argv else "http://127.0.0.1:19904"), body, {"Content-Type": "application/json"})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=10) as response:
        reply = json.load(response)
    if reply.get("result") is None:
        raise SystemExit(str(reply.get("error", "missing RPC result")))
    return reply["result"]

def main():
    genesis = rpc("chain_getBlockHash", 0)
    if genesis != GENESIS:
        raise SystemExit("Unexpected genesis hash")
    finalized = rpc("chain_getFinalizedHead")
    height = int(rpc("chain_getHeader", finalized)["number"], 16)
    best = int(rpc("chain_getHeader")["number"], 16)
    print(f"genesis={genesis} best={best} finalized={height} hash={finalized}")

if __name__ == "__main__":
    main()
