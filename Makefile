data: ; python scripts/make_data.py
test: ; python -m pytest tests -q
eval: ; python evaluate.py
ui: ; streamlit run app.py
web: ; python server.py
