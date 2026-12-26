from typing import Dict, Optional


class Baseline:
    def __init__(self, alpha: float = 0.2, min_samples: int = 30):
        self.alpha = alpha
        self.min_samples = min_samples
        # key -> {'mean': float, 'var': float, 'count': int}
        self._stats: Dict[str, dict] = {}

    def update(self, key: str, value: float) -> None:
        if key not in self._stats:
            self._stats[key] = {"mean": float(value), "var": 0.0, "count": 1}
            return
        s = self._stats[key]
        prev_mean = s["mean"]
        # EWMA mean
        new_mean = self.alpha * value + (1.0 - self.alpha) * prev_mean
        # EWMA variance
        new_var = (self.alpha * (value - new_mean) ** 2
                   + (1.0 - self.alpha) * s["var"])
        s["mean"] = new_mean
        s["var"] = new_var
        s["count"] += 1

    def z_score(self, key: str, value: float) -> Optional[float]:
        if key not in self._stats:
            return None
        s = self._stats[key]
        if s["count"] < self.min_samples:
            return None
        stdev = s["var"] ** 0.5
        if stdev < 1e-9:
            return 0.0 if abs(value - s["mean"]) < 1e-9 else float("inf")
        return (value - s["mean"]) / stdev

    def get_mean(self, key: str) -> Optional[float]:
        s = self._stats.get(key)
        return s["mean"] if s else None

    def get_stdev(self, key: str) -> Optional[float]:
        s = self._stats.get(key)
        return (s["var"] ** 0.5) if s else None

    def is_warmed_up(self, key: str) -> bool:
        s = self._stats.get(key)
        return bool(s and s["count"] >= self.min_samples)

    def reset(self, key: str = None) -> None:
        if key is None:
            self._stats.clear()
        else:
            self._stats.pop(key, None)