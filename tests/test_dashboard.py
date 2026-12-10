from pathlib import Path

from streamlit.testing.v1 import AppTest

APP = Path(__file__).parents[1] / "src" / "aml_simulation" / "dashboard" / "app.py"


def test_dashboard_renders_and_deploys_contract():
    app = AppTest.from_file(str(APP), default_timeout=300)
    app.run()
    assert not app.exception
    assert len(app.tabs) == 7

    deploy = next(b for b in app.button if b.label.startswith("Deploy AMLToken"))
    deploy.click().run()
    assert not app.exception
    sync = next(b for b in app.button if b.label.startswith("Sync off-chain"))
    sync.click().run()
    assert not app.exception
    assert any("Synced" in s.value for s in app.success)


def test_dashboard_interactions():
    app = AppTest.from_file(str(APP), default_timeout=300)
    app.run()

    tamper = next(b for b in app.button if b.label.startswith("Tamper"))
    tamper.click().run()
    next(b for b in app.button if b.label == "Verify whole chain").click().run()
    assert any("Merkle root mismatch" in e.value for e in app.error)
    next(b for b in app.button if b.label == "Undo tampering").click().run()
    next(b for b in app.button if b.label == "Verify whole chain").click().run()
    assert any("is valid" in s.value for s in app.success)

    approve = next(b for b in app.button if b.label == "Approve")
    approve.click().run()
    assert not app.exception
    next(b for b in app.button if b.label.startswith("Mine next block")).click().run()
    assert not app.exception
