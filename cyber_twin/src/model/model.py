"""Mesa model. Run one readable log: python -m src.model.model B_jumphost 7"""
import copy
import sys
from pathlib import Path

import mesa
import yaml

from src.ingest.schemas import load_scenario
from src.twin.graph import build_graph
from src.agents.agents import AttackerAgent, DefenderAgent, DeviceAgent, UserAgent

PROJECT_ROOT = Path(__file__).resolve().parents[2]
with (PROJECT_ROOT / "config.yaml").open(encoding="utf-8") as config_file:
    CONFIG = yaml.safe_load(config_file)

class CyberTwin(mesa.Model):
    def __init__(self, scenario="A_secure", seed=1, cfg=None, graph=None):
        super().__init__(rng=seed)
        self.cfg = copy.deepcopy(cfg or CONFIG)
        self.site = load_scenario(scenario, root=PROJECT_ROOT / "data") if isinstance(scenario, str) else scenario
        self.graph = graph if graph is not None else build_graph(self.site)
        self.devices = {i: DeviceAgent(self, a) for i, a in self.site["assets"].items()}
        self.users = mesa.agent.AgentSet(
            [UserAgent(self, i) for i, a in self.site["assets"].items() if a.user_role], random=self.random)
        self.attacker, self.defender = AttackerAgent(self), DefenderAgent(self)
        self.goal = next(i for i, a in self.site["assets"].items() if a.is_crown_jewel)
        self.hour, self.events, self.reset_accounts = 0, [], set()
        self.outcome, self.entered = "running", False
        self.datacollector = mesa.DataCollector(model_reporters={
            "compromised": lambda m: sum(d.compromised and not d.isolated for d in m.devices.values()),
            "isolated": lambda m: sum(d.isolated for d in m.devices.values()),
            "detections": lambda m: m.defender.detections})

    def patched(self):
        return {(i, c) for i, d in self.devices.items() for c in d.patched}

    def p_exploit(self, cve):
        return self.cfg["attacker"]["skill"] * self.site["cves"][cve].exploitability_score / 3.9

    def log(self, actor, kind, src, dst, via, ok=True):
        self.events.append(dict(t=self.hour, actor=actor, kind=kind, src=src, dst=dst, via=via, ok=ok))

    def attempt(self, actor, src, dst, kind, via, ok):
        self.log(actor, kind, src, dst, via, ok)
        dev = self.devices[dst]
        if ok:
            dev.compromised = self.entered = True
            self.attacker.gain(dst)
        p = self.cfg["defender"]["detect"][dev.asset.zone] * (1 - self.cfg["attacker"]["stealth"] / 2)
        if self.random.random() < p:
            self.log("defender", "alert", src, dst, via)
            self.defender.alert(dst, via, ok)

    def step(self):
        """Fixed order each hour: users, then attacker, then defender."""
        self.hour += 1
        self.users.shuffle_do("step")
        self.attacker.step()
        if self.devices[self.goal].compromised:
            self.outcome = "plc_compromised"
        else:
            self.defender.step()
            if self.entered and not self.attacker.footholds:
                self.outcome = "attacker_removed"
            elif self.hour >= self.cfg["max_steps"]:
                self.outcome = "time_limit"
        self.running = self.outcome == "running"
        self.datacollector.collect(self)

    def run(self):
        while self.outcome == "running":
            self.step()
        return self

def describe(e):
    result = "" if e["actor"] == "defender" else (" SUCCESS" if e["ok"] else " failed")
    route = f"{e['src']} -> {e['dst']}" if e["src"] else e["dst"]
    return f"h{e['t']:>3}  {e['actor']:<8} {e['kind']:<8} {route}  {e['via']}{result}"

if __name__ == "__main__":
    name, seed = (sys.argv[1:] + ["B_jumphost", "7"][len(sys.argv) - 1:])[:2]
    model = CyberTwin(name, int(seed)).run()
    print(*map(describe, model.events), f"Outcome: {model.outcome} after {model.hour} h", sep="\n")
