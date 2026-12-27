WEIGHTS = {"critical": 15, "high": 8, "medium": 3, "low": 1}
DEPENDENCY_PENALTY_CAP = 50   # satu pustaka usang tidak boleh sendirian menghabiskan seluruh skor

def grade_for(score):
    for g, floor in (("A", 90), ("B", 75), ("C", 60), ("D", 40)):
        if score >= floor:
            return g
    return "F"

def compute_score(findings):
    counts = {k: 0 for k in WEIGHTS}
    penalty = {"secret": 0, "code": 0, "dependency": 0}
    for f in findings:
        counts[f.severity] += 1
        penalty[f.type] += WEIGHTS[f.severity]
    penalty["dependency"] = min(penalty["dependency"], DEPENDENCY_PENALTY_CAP)
    score = max(0, 100 - sum(penalty.values()))
    return {"score": score, "grade": grade_for(score), "counts": counts, "total": sum(counts.values())}
