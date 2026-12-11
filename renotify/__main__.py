"""Worker: `python -m renotify worker` delivers queued notifications; `python -m renotify serve` runs the API."""

import os
import sys
import time


def main() -> None:
    cmd = sys.argv[1] if len(sys.argv) > 1 else "serve"
    if cmd == "serve":
        import uvicorn
        uvicorn.run("renotify.server:from_env", factory=True, host="0.0.0.0", port=int(os.environ.get("PORT", 8000)))  # noqa: S104
    elif cmd == "worker":
        from .server import from_env
        notifier = from_env().state.notifier
        while True:
            if notifier.dispatch() == 0:
                time.sleep(1)
    else:
        sys.exit("usage: python -m renotify [serve|worker]")


if __name__ == "__main__":
    main()
