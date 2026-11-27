import logging
import argparse
import signal
import sys
import threading

from sade_code_worker.job_runner import run_forever

log = logging.getLogger("sade_code_worker")


def main(argv=None) -> None:
    from sade_code_worker.analysis.sensitive.validation import read_json
    parser = argparse.ArgumentParser()
    parser.add_argument("--rules", help="Fallback JSON rule snapshot when the saved Data Types rules (ops.sensitive_rules) "
                        "cannot be read; omitted: the default 19 types")
    args = parser.parse_args(argv)
    rules = read_json(args.rules) if args.rules else {}
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    try:
        run_forever(stop, rules=rules)
    except Exception:
        log.exception("worker stopped unexpectedly")
        sys.exit(1)
    log.info("stopped")


if __name__ == "__main__":
    main()
