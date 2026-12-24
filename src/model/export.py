"""Record seeded runs and put them in the console: python -m src.model.export dashboard.html"""
import json, re, sys
from src.model.model import CyberTwin

def main(path):
    runs = {s: [] for s in ("A_secure", "B_jumphost", "C_flat")}
    for name in runs:
        for seed in range(1, 11):
            m = CyberTwin(name, seed).run()
            runs[name].append(dict(seed=seed, outcome=m.outcome, hours=m.hour, events=m.events))
    html = open(path, encoding="utf-8").read()
    html = re.sub(r"/\*RUNS\*/.*?/\*END\*/", lambda _: f"/*RUNS*/const RUNS={json.dumps(runs)};/*END*/", html, flags=re.S)
    open(path, "w", encoding="utf-8").write(html)

if __name__ == "__main__":
    main(sys.argv[1])
