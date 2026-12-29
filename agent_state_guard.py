from dataclasses import dataclass, field


@dataclass
class AgentState:
    goal: str
    max_steps: int
    step_count: int = 0
    completed: bool = False
    history: list[tuple[str, str]] = field(default_factory=list)
    stop_reason: str = ""


def record_step(state: AgentState, action: str, target: str, done: bool = False) -> bool:
    if state.completed or state.stop_reason:
        return False

    if state.step_count >= state.max_steps:
        state.stop_reason = "max_steps_reached"
        return False

    signature = (action.strip().lower(), target.strip().lower())
    repeated_count = sum(1 for item in state.history[-3:] if item == signature)
    if repeated_count >= 2:
        state.stop_reason = "loop_detected"
        return False

    state.step_count += 1
    state.history.append(signature)

    if done:
        state.completed = True
        state.stop_reason = "goal_completed"
        return False

    return True


if __name__ == "__main__":
    agent = AgentState(goal="Triage security alerts", max_steps=5)
    plan = [
        ("fetch", "alerts", False),
        ("classify", "alert_1", False),
        ("classify", "alert_1", False),
        ("classify", "alert_1", False),
        ("report", "summary", True),
    ]

    for action, target, done in plan:
        can_continue = record_step(agent, action, target, done)
        if not can_continue:
            break

    print(f"STATUS: reason={agent.stop_reason} steps={agent.step_count}")