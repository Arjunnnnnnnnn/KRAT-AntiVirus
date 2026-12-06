"""Self-test: verify Krat detects EICAR and counts false positives.

Run from the project root:  python -m tools.selftest
"""
from pathlib import Path
import tempfile

from krat.rules_engine import RulesEngine

EICAR = (
    r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)


def main():
    engine = RulesEngine()
    if not engine.compile():
        print("Rules failed to compile:", engine.load_error)
        return

    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)

        eicar = tmp / "eicar.txt"
        eicar.write_text(EICAR, encoding="ascii")
        result = engine.scan(eicar)
        print(f"EICAR detected: {result.is_threat} rules={result.matched_rules}")

        benign = tmp / "hello.txt"
        benign.write_text("just a normal text file", encoding="utf-8")
        result = engine.scan(benign)
        print(f"Benign flagged: {result.is_threat}")


if __name__ == "__main__":
    main()