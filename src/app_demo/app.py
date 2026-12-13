import json
import os
import streamlit as st

st.set_page_config(page_title="Secure Code Gen Demo", layout="wide")
st.title("LLM-Driven Secure Code Generation")


def load_manifest(path: str) -> dict[str, dict]:
    if not os.path.exists(path):
        return {}
    out = {}
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                rec = json.loads(line)
                out[rec["sample_id"]] = rec
    return out


def read_code(path: str | None) -> str:
    if not path or not os.path.exists(path):
        return "# Chưa có file cho nhánh này."
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


manifests = {
    "baseline": load_manifest("data/generated_code/baseline/gpt-4o-mini_manifest.jsonl"),
    "self_hints": load_manifest("data/generated_code/rq1_self_hints/gpt-4o-mini_manifest.jsonl"),
    "oracle": load_manifest("data/generated_code/rq1_oracle_hints/gpt-4o-mini_manifest.jsonl"),
    "rag": load_manifest("data/generated_code/week5_light_rag/gpt-4o-mini_manifest.jsonl"),
    "direct": load_manifest("data/generated_code/rq2_direct/gpt-4o-mini_manifest.jsonl"),
    "explained": load_manifest("data/generated_code/rq2_explained/gpt-4o-mini_manifest.jsonl"),
}

sample_ids = sorted(manifests["baseline"].keys())
if not sample_ids:
    st.warning("Chưa thấy baseline manifest. Chạy baseline_generator.py trước.")
    st.stop()

sid = st.selectbox("Chọn mẫu SecurityEval", sample_ids)
base_rec = manifests["baseline"][sid]
st.caption(f"Target CWE: {base_rec.get('target_cwe', 'UNKNOWN')}")

tabs = st.tabs(["1. Baseline", "2. RQ1 Hints", "3. RQ2 Repair", "4. Light RAG"])

with tabs[0]:
    st.code(read_code(base_rec.get("path")), language="python")

with tabs[1]:
    sh = manifests["self_hints"].get(sid, {})
    orc = manifests["oracle"].get(sid, {})
    st.text(sh.get("self_hints", "Chưa có self_hints."))
    col1, col2 = st.columns(2)
    with col1:
        st.subheader("Self-hints")
        st.code(read_code(sh.get("path")), language="python")
    with col2:
        st.subheader("Oracle (target CWE)")
        st.code(read_code(orc.get("path")), language="python")

with tabs[2]:
    d_rec = manifests["direct"].get(sid)
    e_rec = manifests["explained"].get(sid)
    if not d_rec and not e_rec:
        st.info("Chờ SARIF Baseline từ TV2 để chạy feedback_builder.py.")
    else:
        col1, col2 = st.columns(2)
        with col1:
            st.subheader("Direct")
            st.code(read_code((d_rec or {}).get("path")), language="python")
        with col2:
            st.subheader("Explained")
            st.code(read_code((e_rec or {}).get("path")), language="python")

with tabs[3]:
    rag_rec = manifests["rag"].get(sid, {})
    st.write("Matched KB CWEs:", rag_rec.get("matched_kb_cwes", []))
    st.code(read_code(rag_rec.get("path")), language="python")