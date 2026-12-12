RAM_HEADROOM = 0.5
MIGRATION_YEARS = 3
CRQC_YEARS = 10
TIER_CRITICAL = 60
TIER_HIGH = 30
TIER_MEDIUM = 10
VULNERABLE_FAMILIES = {"rsa", "ecc", "dh"}

def is_vulnerable(family: str, quantum_status: str) -> bool:
    return family in VULNERABLE_FAMILIES or quantum_status == "vulnerable"

def priority_score(sensitivity: int, shelf_life: int, internet_facing: str) -> float:
    exposure = 1.2 if internet_facing.lower() == "yes" else 1.0
    return float(sensitivity * shelf_life * exposure)

def priority_tier(score: float) -> str:
    if score >= TIER_CRITICAL: return "critical"
    if score >= TIER_HIGH: return "high"
    if score >= TIER_MEDIUM: return "medium"
    return "low"

def hndl_risk(shelf_life: int) -> bool:
    return shelf_life + MIGRATION_YEARS > CRQC_YEARS
