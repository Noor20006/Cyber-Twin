"""The four agent types."""
import mesa
from src.twin.graph import ZONES, accounts_on, moves, phish_cves

class DeviceAgent(mesa.Agent):
    def __init__(self, model, asset):
        super().__init__(model)
        self.asset, self.compromised, self.isolated, self.patched = asset, False, False, set()

    @property
    def state(self):
        if self.isolated: return "isolated"
        if self.compromised: return "compromised"
        return "patched" if self.patched else "healthy"

class UserAgent(mesa.Agent):
    def __init__(self, model, device_id):
        super().__init__(model)
        self.device_id = device_id

    def step(self):
        m, d = self.model, self.model.devices[self.device_id]
        u = m.cfg["users"]
        if d.compromised or d.isolated:
            return
        for cve in phish_cves(m.site, self.device_id):
            if (self.device_id, cve) in m.patched():
                continue
            if m.random.random() < u["phish_open_per_hour"] * (1 - u["training"]):
                ok = m.random.random() < m.p_exploit(cve)
                m.attempt("user", "internet", self.device_id, "phishing", cve, ok)

class AttackerAgent(mesa.Agent):
    """Knows only its footholds, what they can reach, and accounts found on them."""
    def __init__(self, model):
        super().__init__(model)
        self.cfg = model.cfg["attacker"]
        self.footholds, self.accounts, self.discovered = [], set(), set()

    def step(self):
        m = self.model
        options = []
        for x in self.footholds:
            for y, svc, kind, via in moves(m.site, m.graph, x, self.accounts, m.patched()):
                self.discovered.add(y)
                if not m.devices[y].compromised and not m.devices[y].isolated:
                    p = (m.p_exploit(via) if kind == "exploit"
                         else self.cfg["skill"] * self.cfg["login_success"])
                    options.append((x, y, kind, via, p))
        if not options:
            return
        x, y, kind, via, p = self.choose(options)
        m.attempt("attacker", x, y, kind, via, m.random.random() < p)

    def choose(self, options):
        m, c = self.model, self.cfg
        depth = lambda y: ZONES.index(m.devices[y].asset.zone) / 3
        if c["strategy"] == "random":
            return m.random.choice(options)
        if c["strategy"] == "greedy":
            return max(options, key=lambda o: (depth(o[1]), o[4]))
        risk = lambda y: m.cfg["defender"]["detect"][m.devices[y].asset.zone]
        return max(options, key=lambda o: c["w_goal"] * depth(o[1]) + c["w_success"] * o[4]
                   - c["w_risk"] * risk(o[1]) + c["noise"] * m.random.random())

    def gain(self, device_id):
        self.footholds.append(device_id)
        found = accounts_on(self.model.site, {device_id}) - self.model.reset_accounts
        self.accounts |= found

class DefenderAgent(mesa.Agent):
    """An alert becomes an action after a delay, with a daily limit."""
    def __init__(self, model):
        super().__init__(model)
        self.queue, self.used, self.detections = [], 0, 0

    def alert(self, device_id, cve, succeeded):
        due = self.model.hour + self.model.cfg["defender"]["response_delay"]
        self.queue.append((due, device_id, cve, succeeded))
        self.detections += 1

    def step(self):
        m, c = self.model, self.model.cfg["defender"]
        if m.hour % 24 == 1:
            self.used = 0
        waiting = []
        for due, d, cve, succeeded in self.queue:
            dev = m.devices[d]
            ot = dev.asset.zone in ("OT Control", "Field")
            window = m.hour % c["ot_window_every"] < c["ot_window_hours"]
            patch = (not succeeded and cve.startswith("CVE-")
                     and cve not in m.cfg.get("unpatchable", []))
            if due > m.hour or self.used >= c["actions_per_day"] or (patch and ot and not window):
                waiting.append((due, d, cve, succeeded))
            elif patch and cve not in dev.patched:
                dev.patched.add(cve); self.used += 1
                m.log("defender", "patch", "", d, cve)
            elif succeeded and not dev.isolated:
                dev.isolated = True; self.used += 1
                lost = accounts_on(m.site, {d})
                m.reset_accounts |= lost          # reset passwords exposed on that host
                m.attacker.accounts -= lost
                if d in m.attacker.footholds:
                    m.attacker.footholds.remove(d)
                m.log("defender", "isolate", "", d, ", ".join(sorted(lost)))
        self.queue = waiting
