import hashlib
import re
from dataclasses import dataclass


@dataclass
class RouteDecision:
    tier: str
    estimated_cost: float
    cache_hit: bool
    response: str


class CostAwareRouter:
    def __init__(self, cheap_rate: float = 0.0002, heavy_rate: float = 0.003) -> None:
        self.cheap_rate = cheap_rate
        self.heavy_rate = heavy_rate
        self._cache: dict[str, str] = {}

    @staticmethod
    def _prompt_key(prompt: str) -> str:
        normalized = re.sub(r"\s+", " ", prompt.strip().lower())
        return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]

    def route(self, prompt: str, complexity: int) -> RouteDecision:
        key = self._prompt_key(prompt)
        if key in self._cache:
            return RouteDecision(
                tier="cache",
                estimated_cost=0.0,
                cache_hit=True,
                response=self._cache[key],
            )

        tokens_est = max(1, len(prompt.split()) * 2)
        if complexity <= 3 and tokens_est <= 80:
            tier = "cheap"
            cost = round(tokens_est * self.cheap_rate, 6)
            answer = f"fast_result:{key[:6]}"
        else:
            tier = "heavy"
            cost = round(tokens_est * self.heavy_rate, 6)
            answer = f"deep_result:{key[:6]}"

        self._cache[key] = answer
        return RouteDecision(
            tier=tier,
            estimated_cost=cost,
            cache_hit=False,
            response=answer,
        )


if __name__ == "__main__":
    router = CostAwareRouter()
    requests = [
        ("Classify ticket status", 2),
        ("classify   ticket status", 2),
        ("Design multi-region failover architecture", 8),
    ]

    total_spend = 0.0
    for prompt, score in requests:
        decision = router.route(prompt, score)
        total_spend += decision.estimated_cost
        print(
            f"ROUTE: tier={decision.tier} cache_hit={decision.cache_hit} "
            f"cost={decision.estimated_cost}"
        )
    print(f"SUMMARY: total_cost={round(total_spend, 6)}")