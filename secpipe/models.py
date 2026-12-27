from dataclasses import dataclass, field, asdict

SEVERITIES = ["critical", "high", "medium", "low"]

@dataclass
class Finding:
    type: str            # secret | code | dependency
    rule_id: str
    severity: str        # critical | high | medium | low
    file: str
    line: int
    snippet: str
    recommendation: str
    extra: dict = field(default_factory=dict)

    def to_dict(self):
        return asdict(self)
