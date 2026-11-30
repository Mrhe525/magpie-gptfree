"""Local stdio fixture for the image worker pool. Each line is a synthetic job."""
import json
import os
import sys
import time

for sequence, line in enumerate(sys.stdin, start=1):
    request = json.loads(line)
    started = time.time_ns() // 1_000_000
    time.sleep(request.get("delayMs", 0) / 1000)
    print(json.dumps({"id": request.get("id"), "started": started,
                      "pid": os.getpid(), "sequence": sequence}), flush=True)
