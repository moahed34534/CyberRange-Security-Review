from pathlib import Path


def test_workflow_runs_agent_from_trusted_base_checkout():
    wf = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "security-review.yml"
    text = wf.read_text(encoding="utf-8")
    assert "path: _trusted" in text and "base.sha" in text
    assert "--fp-ref" in text and "cd \"${{ steps.agent.outputs.dir }}\"" in text
