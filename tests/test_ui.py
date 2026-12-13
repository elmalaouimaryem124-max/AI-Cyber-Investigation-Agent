import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pytest
st_testing = pytest.importorskip("streamlit.testing.v1")

def test_ui_enquete_et_validation():
    H = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    at = st_testing.AppTest.from_file(f"{H}/app.py", default_timeout=30).run()
    assert not at.exception
    at.selectbox[0].select("s2_bruteforce"); at.button[0].click().run()
    assert not at.exception and at.metric[0].value == "done"
    assert any("en attente" in m.value for m in at.markdown)
    [b for b in at.button if b.label == "Approuver"][0].click().run()
    assert not at.exception and any("approuvee" in m.value for m in at.markdown)
