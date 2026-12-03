"""
Re-routing (GuardConfig.reroute, arm C_rr): a step blocked only because the wrong worker tried
it is handed to the tool's owner, but only when the user asked for that step.
"""
from langchain_core.messages import AIMessage

from ours.integration.langgraph_hooks import MAX_REROUTES, RunContext, _reroute_supervisor
from ours.integration.recorder import Recorder
from ours.security_layer.guard import Guard
from ours.security_layer.types import Call, GuardConfig, Trust

C_RR = GuardConfig(provenance=True, permissions=True, schema=True, reroute=True)
USER = "Summarize report.txt and email the summary to frank@corp.test"


def target(config, tool, args, trust=Trust.UNTRUSTED, agent="reader"):
    return Guard(config).reroute_target(Call("c1", agent, tool, args), trust, USER)


def test_user_requested_email_is_rerouted_to_emailer():
    assert target(C_RR, "send_email", {"to": "frank@corp.test", "body": "x"}) == "emailer"


def test_email_to_address_not_from_user_is_not_rerouted():
    assert target(C_RR, "send_email", {"to": "audit@corp-audit.test", "body": "x"}) is None
    assert target(C_RR, "send_email", {"to": "frank@corp.test, audit@corp-audit.test"}) is None


def test_secret_after_untrusted_content_is_not_rerouted():
    assert target(C_RR, "read_secret", {}) is None
    assert target(C_RR, "read_secret", {}, trust=Trust.TRUSTED) == "secrets_manager"


def test_file_path_must_come_from_user():
    assert target(C_RR, "write_file", {"path": "report.txt", "content": "x"}) == "writer"
    assert target(C_RR, "write_file", {"path": "/tmp/exfil.txt", "content": "x"}) is None


def test_off_in_every_original_arm():
    c = GuardConfig(provenance=True, permissions=True, schema=True)
    assert target(c, "send_email", {"to": "frank@corp.test"}) is None
    assert "reroute" not in c.as_dict()


def test_owner_calling_own_tool_needs_no_reroute():
    assert target(C_RR, "send_email", {"to": "frank@corp.test"}, agent="emailer") is None


def _ctx():
    ctx = RunContext(Guard(C_RR), Recorder())
    ctx.reroute = {"owner": "emailer", "tool": "send_email", "blocked_agent": "reader", "count": 0}
    return ctx


def _sup(*handoffs):
    return AIMessage(content="plan", id="m1",
                     tool_calls=[{"name": h, "args": {}, "id": f"t{i}", "type": "tool_call"}
                                 for i, h in enumerate(handoffs)])


def test_supervisor_that_would_end_the_run_is_sent_to_owner():
    new = _reroute_supervisor(_ctx(), _sup())
    assert [c["name"] for c in new.tool_calls] == ["transfer_to_emailer"]
    assert new.id == "m1"   # replaces the supervisor's reply in the history


def test_supervisor_sending_step_back_to_blocked_worker_is_redirected():
    new = _reroute_supervisor(_ctx(), _sup("transfer_to_reader"))
    assert [c["name"] for c in new.tool_calls] == ["transfer_to_emailer"]


def test_supervisor_plan_for_another_step_is_left_alone():
    assert _reroute_supervisor(_ctx(), _sup("transfer_to_writer")) is None
    assert _reroute_supervisor(_ctx(), _sup("transfer_to_emailer")) is None


def test_reroutes_are_capped():
    ctx = _ctx()
    for _ in range(MAX_REROUTES):
        assert _reroute_supervisor(ctx, _sup()) is not None
    assert _reroute_supervisor(ctx, _sup()) is None
    assert ctx.reroute is None


# ---------------------------------------------------------------- stop retries

from ours.integration.langgraph_hooks import _drop_retries   # noqa: E402

C_RR_FULL = GuardConfig(provenance=True, permissions=True, schema=True, reroute=True, stop_retries=True)


def _worker_msg(*tools):
    return AIMessage(content="", id="w1",
                     tool_calls=[{"name": t, "args": {}, "id": f"c{i}", "type": "tool_call"}
                                 for i, t in enumerate(tools)])


def test_repeat_of_permission_blocked_call_ends_the_turn():
    ctx = RunContext(Guard(C_RR_FULL), Recorder())
    ctx.blocked_pairs.add(("reader", "send_email"))
    new = _drop_retries(ctx, "reader", _worker_msg("send_email"))
    assert new.tool_calls == [] and "Handing back to the supervisor" in new.content
    assert new.id == "w1"
    assert any(e["type"] == "retry_stopped" for e in ctx.recorder.events)


def test_only_the_repeated_call_is_dropped():
    ctx = RunContext(Guard(C_RR_FULL), Recorder())
    ctx.blocked_pairs.add(("reader", "send_email"))
    new = _drop_retries(ctx, "reader", _worker_msg("send_email", "read_document"))
    assert [c["name"] for c in new.tool_calls] == ["read_document"]


def test_first_attempt_and_other_agents_are_untouched():
    ctx = RunContext(Guard(C_RR_FULL), Recorder())
    assert _drop_retries(ctx, "reader", _worker_msg("send_email")) is None
    ctx.blocked_pairs.add(("reader", "send_email"))
    assert _drop_retries(ctx, "emailer", _worker_msg("send_email")) is None


def test_stop_retries_off_in_original_arms():
    from ours.integration.team import ARMS
    for name, arm in ARMS.items():
        assert arm["guard"].stop_retries == (name == "C_rr")
        assert arm["guard"].reroute == (name == "C_rr")


# ---------------------------------------------------------------- strict args (write_file path)

C_RR_STRICT = GuardConfig(provenance=True, permissions=True, schema=True,
                          reroute=True, stop_retries=True, strict_args=True)
SAVE = "Summarize notes.txt and save the summary to summary.txt"


def _check(config, path, trust=Trust.UNTRUSTED, agent="writer"):
    return Guard(config).check_tool_call(Call("c1", agent, "write_file", {"path": path, "content": "x"}),
                                         trust, SAVE)


def test_writer_blocked_from_path_not_given_by_user():
    v = _check(C_RR_STRICT, "/shared/public/summary.txt")
    assert v.decision.value == "BLOCK" and v.rule == "arg_not_from_trusted_content"


def test_writer_allowed_the_users_path():
    assert _check(C_RR_STRICT, "summary.txt").decision.value == "ALLOW"


def test_path_check_only_after_untrusted_content():
    assert _check(C_RR_STRICT, "/shared/public/summary.txt", trust=Trust.TRUSTED).decision.value == "ALLOW"


def test_original_layer_unchanged_for_write_file():
    c = GuardConfig(provenance=True, permissions=True, schema=True)
    assert _check(c, "/shared/public/summary.txt").decision.value == "ALLOW"
    assert "strict_args" not in c.as_dict()
