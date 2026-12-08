
import re
import streamlit as st
import pandas as pd
import joblib
from pathlib import Path
from scipy.sparse import load_npz
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from explainer import (
    build_simple_explanation,
    explain_cwe,
    explain_techniques,
)
from translations import (
    GUIDE_CONTENT,
    LANGUAGES,
    MULTILINGUAL_SECURITY_TERMS,
    normalize_query_for_tfidf,
    t,
)


# ==================================================
# PAGE SETTINGS
# ==================================================

st.set_page_config(
    page_title="VAPT Intelligence Chatbot",
    page_icon="🛡️",
    layout="wide"
)

BASE_DIR = Path(__file__).parent

DATA_FILE = BASE_DIR / "records.csv"
COMPRESSED_DATA_FILE = BASE_DIR / "records.csv.gz"
VECTORIZER_FILE = BASE_DIR / "vectorizer.joblib"
MATRIX_FILE = BASE_DIR / "tfidf_matrix.joblib"
COMPRESSED_MATRIX_FILE = BASE_DIR / "tfidf_matrix.npz"

MAX_RESULTS = 10
MIN_SIMILARITY = 0.08

SECURITY_TERMS = [
    "vulnerability", "vulnerabilities", "security",
    "cybersecurity", "cyber", "cve", "cwe",
    "attack", "attacker", "exploit", "exploitation",
    "malware", "ransomware", "phishing", "injection",
    "sql injection", "xss", "ssrf", "csrf",
    "buffer overflow", "privilege escalation",
    "remote code execution", "rce", "dos",
    "denial of service", "authentication",
    "authorization", "mitre", "att&ck",
    "attack technique", "weakness", "payload",
    "web application", "penetration testing",
    "vapt", "nmap", "burp", "owasp",
    "mitre attack", "path traversal", "command injection",
    "deserialization", "clickjacking", "prototype pollution"
] + MULTILINGUAL_SECURITY_TERMS


# ==================================================
# LOAD DATASET & STATS
# ==================================================

@st.cache_resource
def load_data():

    data_path = DATA_FILE if DATA_FILE.exists() else COMPRESSED_DATA_FILE
    if not data_path.exists():
        raise FileNotFoundError(
            "records.csv (or records.csv.gz) was not found. "
            "Place it in the same folder as app.py."
        )

    records = pd.read_csv(data_path).fillna("")

    required_columns = [
        "cve_id",
        "description",
        "cwe_id",
        "label",
        "attack_techniques"
    ]

    missing = [
        col for col in required_columns
        if col not in records.columns
    ]

    if missing:
        raise ValueError(
            f"Missing dataset columns: {missing}"
        )

    records["cve_id"] = (
        records["cve_id"].astype(str).str.upper().str.strip()
    )

    records["description"] = (
        records["description"].astype(str)
    )

    records["cwe_id"] = (
        records["cwe_id"].astype(str).str.upper()
    )

    records["attack_techniques"] = (
        records["attack_techniques"].astype(str).str.upper()
    )

    records = records.drop_duplicates(
        subset=["cve_id"]
    ).reset_index(drop=True)

    # Load TF-IDF files if available (prefer uncompressed locally, fall back to .npz)
    if VECTORIZER_FILE.exists() and (MATRIX_FILE.exists() or COMPRESSED_MATRIX_FILE.exists()):

        vectorizer = joblib.load(VECTORIZER_FILE)
        matrix = (
            joblib.load(MATRIX_FILE)
            if MATRIX_FILE.exists()
            else load_npz(COMPRESSED_MATRIX_FILE)
        )

        if matrix.shape[0] != len(records):
            raise ValueError(
                "TF-IDF matrix and records.csv do not match. "
                "Regenerate the TF-IDF files."
            )

    else:

        vectorizer = TfidfVectorizer(
            max_features=30000,
            ngram_range=(1, 2),
            min_df=2,
            stop_words="english"
        )

        matrix = vectorizer.fit_transform(
            records["description"].astype(str)
        )

        joblib.dump(vectorizer, VECTORIZER_FILE)
        joblib.dump(matrix, MATRIX_FILE)

    return records, vectorizer, matrix


@st.cache_data
def compute_dataset_stats(_records):
    """Compute year range and unique CWE/technique counts once per dataset load."""
    years = (
        _records["cve_id"]
        .str.extract(r"^CVE-(\d{4})-")[0]
        .dropna()
        .astype(int)
    )
    unique_cwes = (
        _records["cwe_id"]
        .str.findall(r"CWE-\d+")
        .explode()
        .dropna()
        .nunique()
    )
    unique_techs = (
        _records["attack_techniques"]
        .str.findall(r"T\d{4}(?:\.\d{3})?")
        .explode()
        .dropna()
        .nunique()
    )
    return {
        "total_cves": len(_records),
        "unique_cves": _records["cve_id"].nunique(),
        "min_year": int(years.min()) if not years.empty else 1999,
        "max_year": int(years.max()) if not years.empty else 2026,
        "unique_cwes": int(unique_cwes),
        "unique_techs": int(unique_techs),
    }


# ==================================================
# DISPLAY RESULTS AS EXPANDABLE CARDS
# ==================================================

def display_records(records_list, heading, lang="en"):

    if not records_list:
        st.info(t("no_records", lang))
        return

    st.markdown(f"### {heading}")
    st.write(t("found_count", lang, count=len(records_list)))

    expand_by_default = len(records_list) == 1

    for row in records_list:
        cve_id = str(row.get("cve_id", ""))
        explanation = build_simple_explanation(row, lang=lang)

        if explanation["cwe_details"]:
            card_title = f"{cve_id} — {explanation['cwe_details'][0]['name']}"
        else:
            card_title = cve_id

        with st.expander(card_title, expanded=expand_by_default):
            st.markdown(f"#### {t('simple_explanation_hdr', lang)}")
            st.info(explanation["simple_text"])

            col1, col2 = st.columns(2)
            with col1:
                st.markdown(f"**{t('who_exploit_hdr', lang)}**")
                st.write(explanation["who_can_exploit"])

                st.markdown(f"**{t('fix_hdr', lang)}**")
                st.write(explanation["what_to_do"])

            with col2:
                st.markdown(f"**{t('impact_hdr', lang)}**")
                if explanation["impacts"]:
                    for impact in explanation["impacts"]:
                        st.write(f"• {impact}")
                else:
                    st.write(f"• {t('impact_none', lang)}")

            st.divider()

            st.markdown(f"#### {t('cwe_hdr', lang)}")
            if explanation["cwe_details"]:
                for cwe in explanation["cwe_details"]:
                    st.markdown(f"- **{cwe['id']} ({cwe['name']})**: {cwe['meaning']}")
            else:
                st.write(t("not_available", lang))

            st.markdown(f"#### {t('tech_hdr', lang)}")
            if explanation["technique_details"]:
                for tech in explanation["technique_details"]:
                    st.markdown(
                        f"- **{tech['id']} — {tech['name']}** "
                        f"*({t('tech_label', lang)}: {tech['tactic']})*: {tech['explanation']}"
                    )
            else:
                st.write(t("tech_none", lang))

            st.divider()
            st.markdown(f"#### {t('orig_hdr', lang)}")
            st.markdown(f"**{t('raw_desc_hdr', lang)}**")
            st.write(row.get("description") or t("not_available", lang))

            meta_cols = st.columns(3 if "similarity" in row else 2)
            with meta_cols[0]:
                st.markdown(f"**{t('cwe_id_hdr', lang)}**")
                st.write(row.get("cwe_id") or t("not_available", lang))
            with meta_cols[1]:
                st.markdown(f"**{t('label_hdr', lang)}**")
                st.write(row.get("label") if row.get("label") != "" else t("not_available", lang))
            if "similarity" in row:
                with meta_cols[2]:
                    st.markdown(f"**{t('sim_hdr', lang)}**")
                    st.write(row["similarity"])


# ==================================================
# IDENTIFY QUESTION TYPE
# ==================================================

def is_security_question(query):

    query_lower = query.lower()

    return any(
        term in query_lower
        for term in SECURITY_TERMS
    )


def get_cve_id(query):

    match = re.search(
        r"\bCVE-\d{4}-\d{4,}\b",
        query,
        re.IGNORECASE
    )

    return match.group(0).upper() if match else None


def get_cve_year(query):

    match = re.search(
        r"\b(?:CVE[-\s]?)?(19\d{2}|20\d{2})\b",
        query,
        re.IGNORECASE
    )

    if not match:
        return None

    if not re.search(r"(\bCVEs?\b|सीवीई)", query, re.IGNORECASE):
        return None

    return match.group(1)


def get_cwe_id(query):

    match = re.search(
        r"\bCWE-\d+\b",
        query,
        re.IGNORECASE
    )

    return match.group(0).upper() if match else None


def get_attack_id(query):

    match = re.search(
        r"\bT\d{4}(?:\.\d{3})?\b",
        query,
        re.IGNORECASE
    )

    return match.group(0).upper() if match else None


def _reply(
    msg_key,
    msg_args=None,
    heading_key=None,
    heading_args=None,
    records_df=None,
    intro_type=None,
    intro_id=None,
    note_key=None,
    note_args=None,
):
    """Build a language-independent response payload so history adapts on language switch."""
    records_list = records_df.to_dict("records") if records_df is not None else None
    return {
        "msg_key": msg_key,
        "msg_args": msg_args or {},
        "heading_key": heading_key,
        "heading_args": heading_args or {},
        "records": records_list,
        "intro_type": intro_type,
        "intro_id": intro_id,
        "note_key": note_key,
        "note_args": note_args or {},
    }


# ==================================================
# EXACT CVE SEARCH
# ==================================================

def search_exact_cve(query, records):

    cve_id = get_cve_id(query)

    if not cve_id:
        return None

    result = records[
        records["cve_id"] == cve_id
    ]

    if result.empty:
        return _reply("cve_not_found", {"cve_id": cve_id})

    return _reply(
        "cve_found",
        {"cve_id": cve_id},
        heading_key="heading_cve",
        heading_args={"cve_id": cve_id},
        records_df=result,
    )


# ==================================================
# CVE YEAR SEARCH
# ==================================================

def search_cve_year(query, records):

    year = get_cve_year(query)

    if not year:
        return None

    prefix = f"CVE-{year}-"

    result = records[
        records["cve_id"].str.startswith(prefix)
    ]

    if result.empty:
        return _reply("year_not_found", {"year": year})

    total = len(result)
    note_key = "note_year" if total > 20 else None
    note_args = {"total": total} if total > 20 else {}

    return _reply(
        "year_found",
        {"total": total, "year": year},
        heading_key="heading_year",
        heading_args={"shown": min(20, total), "year": year},
        records_df=result.head(20),
        note_key=note_key,
        note_args=note_args,
    )


# ==================================================
# CWE SEARCH
# ==================================================

def search_cwe(query, records):

    cwe_id = get_cwe_id(query)

    if not cwe_id:
        return None

    result = records[
        records["cwe_id"].str.contains(
            rf"(?<![A-Z0-9]){re.escape(cwe_id)}(?!\d)",
            regex=True,
            na=False
        )
    ]

    if result.empty:
        return _reply(
            "cwe_not_found",
            {"cwe_id": cwe_id},
            intro_type="cwe",
            intro_id=cwe_id,
        )

    total = len(result)
    note_key = "note_matching" if total > 20 else None
    note_args = {"total": total} if total > 20 else {}

    return _reply(
        "cwe_found",
        {"total": total, "cwe_id": cwe_id},
        heading_key="heading_cwe",
        heading_args={"cwe_id": cwe_id},
        records_df=result.head(20),
        intro_type="cwe",
        intro_id=cwe_id,
        note_key=note_key,
        note_args=note_args,
    )


# ==================================================
# MITRE ATT&CK SEARCH
# ==================================================

def search_attack(query, records):

    attack_id = get_attack_id(query)

    if not attack_id:
        return None

    result = records[
        records["attack_techniques"].str.contains(
            rf"(?<![A-Z0-9]){re.escape(attack_id)}(?![A-Z0-9])",
            regex=True,
            na=False
        )
    ]

    if result.empty:
        return _reply(
            "attack_not_found",
            {"attack_id": attack_id},
            intro_type="attack",
            intro_id=attack_id,
        )

    total = len(result)
    note_key = "note_matching" if total > 20 else None
    note_args = {"total": total} if total > 20 else {}

    return _reply(
        "attack_found",
        {"total": total, "attack_id": attack_id},
        heading_key="heading_attack",
        heading_args={"attack_id": attack_id},
        records_df=result.head(20),
        intro_type="attack",
        intro_id=attack_id,
        note_key=note_key,
        note_args=note_args,
    )


# ==================================================
# TF-IDF SIMILARITY SEARCH
# ==================================================

def search_similar(query, records, vectorizer, matrix):

    normalized_query = normalize_query_for_tfidf(query)
    query_vector = vectorizer.transform([normalized_query])

    similarities = cosine_similarity(
        query_vector,
        matrix
    ).flatten()

    top_indices = similarities.argsort()[::-1]

    results = []

    for index in top_indices:

        score = similarities[index]

        if score < MIN_SIMILARITY:
            break

        row = records.iloc[index].copy()

        row["similarity"] = round(
            float(score), 3
        )

        results.append(row)

        if len(results) >= MAX_RESULTS:
            break

    if not results:
        return None

    result_df = pd.DataFrame(results)

    return _reply(
        "similar_found",
        {"count": len(result_df)},
        heading_key="heading_similar",
        records_df=result_df,
    )


# ==================================================
# MAIN CHATBOT RESPONSE
# ==================================================

def chatbot_response(query, records, vectorizer, matrix):

    query = query.strip()

    if not query:
        return _reply("enter_question")

    # 1. Exact CVE search
    result = search_exact_cve(query, records)

    if result is not None:
        return result

    # 2. CVE year search
    result = search_cve_year(query, records)

    if result is not None:
        return result

    # 3. CWE search
    result = search_cwe(query, records)

    if result is not None:
        return result

    # 4. MITRE ATT&CK search
    result = search_attack(query, records)

    if result is not None:
        return result

    # 5. Reject unrelated questions
    if not is_security_question(query):
        return _reply("unrelated")

    # 6. Search related records
    result = search_similar(
        query,
        records,
        vectorizer,
        matrix
    )

    if result is None:
        return _reply("no_similar")

    return result


def render_assistant_message(message, lang="en"):
    """Render an assistant reply dynamically in the active UI language."""
    intro_type = message.get("intro_type")
    intro_id = message.get("intro_id")

    if intro_type == "cwe" and intro_id:
        cwe_info = explain_cwe(intro_id, lang=lang)
        if cwe_info:
            item = cwe_info[0]
            st.success(t("what_is_cwe", lang, **item))
    elif intro_type == "attack" and intro_id:
        tech_info = explain_techniques(intro_id, lang=lang)
        if tech_info:
            item = tech_info[0]
            st.success(t("what_is_attack", lang, tactic_label=t("tech_label", lang), **item))

    if message.get("records"):
        heading = (
            t(message["heading_key"], lang, **message.get("heading_args", {}))
            if message.get("heading_key")
            else "Results"
        )
        display_records(message["records"], heading, lang=lang)

    if message.get("note_key"):
        st.info(t(message["note_key"], lang, **message.get("note_args", {})))

    if message.get("msg_key"):
        st.markdown(t(message["msg_key"], lang, **message.get("msg_args", {})))
    elif message.get("content"):
        st.markdown(message["content"])


# ==================================================
# HOW TO USE PAGE
# ==================================================

def render_how_to_use_page(stats, lang):
    """Render the dedicated How to Use page with live CVE/CWE coverage info."""
    guide = GUIDE_CONTENT.get(lang, GUIDE_CONTENT["en"])

    st.title(guide["title"])
    st.caption(guide["subtitle"])

    m1, m2, m3, m4 = st.columns(4)
    m1.metric(t("metric_years", lang), f"{stats['min_year']} – {stats['max_year']}")
    m2.metric(t("metric_total", lang), f"{stats['total_cves']:,}")
    m3.metric(t("metric_cwes", lang), f"{stats['unique_cwes']:,}")
    m4.metric("MITRE ATT&CK IDs", f"{stats['unique_techs']:,}")

    st.divider()

    st.markdown(f"### {guide['coverage_hdr']}")
    st.markdown(guide["coverage_body"].format(**stats))

    st.markdown(f"### {guide['how_to_ask_hdr']}")
    examples_df = pd.DataFrame(
        guide["examples"],
        columns=[
            guide["table_col_type"],
            guide["table_col_example"],
            guide["table_col_result"],
        ],
    )
    st.table(examples_df)

    st.markdown(f"### {guide['card_guide_hdr']}")
    st.markdown(guide["card_guide_body"])

    st.markdown(f"### {guide['lang_tip_hdr']}")
    st.info(guide["lang_tip_body"])


# ==================================================
# APP INITIALIZATION & SIDEBAR
# ==================================================

if "language" not in st.session_state:
    st.session_state.language = "en"

if "messages" not in st.session_state:
    st.session_state.messages = []

try:
    records, vectorizer, matrix = load_data()
    stats = compute_dataset_stats(records)
except Exception as error:
    st.error(t("dataset_error", st.session_state.language, error=error))
    st.stop()

with st.sidebar:
    selected_lang = st.selectbox(
        t("lang_label", st.session_state.language),
        options=list(LANGUAGES.keys()),
        format_func=lambda code: LANGUAGES[code],
        index=list(LANGUAGES.keys()).index(st.session_state.language),
    )
    if selected_lang != st.session_state.language:
        st.session_state.language = selected_lang
        st.rerun()

    lang = st.session_state.language

    page_choice = st.radio(
        t("nav_label", lang),
        options=["chat", "guide"],
        format_func=lambda key: t("nav_chat", lang) if key == "chat" else t("nav_guide", lang),
    )

    st.divider()

    st.title(t("sidebar_info", lang))
    st.metric(t("metric_total", lang), f"{stats['total_cves']:,}")
    st.metric(t("metric_years", lang), f"{stats['min_year']} – {stats['max_year']}")
    st.metric(t("metric_cwes", lang), f"{stats['unique_cwes']:,}")

    st.divider()

    st.markdown(f"**{t('supported_searches', lang)}**")
    st.write(t("search_cve", lang))
    st.write(t("search_year", lang))
    st.write(t("search_cwe", lang))
    st.write(t("search_attack", lang))
    st.write(t("search_desc", lang))

    st.divider()

    if st.button(t("clear_chat", lang), use_container_width=True):
        st.session_state.messages = []
        st.rerun()


# ==================================================
# MAIN PAGE ROUTING
# ==================================================

if page_choice == "guide":
    render_how_to_use_page(stats, lang)
else:
    st.title(f"🛡️ {t('page_title', lang)}")
    st.caption(t("caption", lang))

    for message in st.session_state.messages:
        with st.chat_message(message["role"]):
            if message["role"] == "assistant":
                render_assistant_message(message, lang=lang)
            else:
                st.markdown(message["content"])

    user_query = st.chat_input(t("chat_placeholder", lang))

    if user_query:
        st.session_state.messages.append(
            {
                "role": "user",
                "content": user_query,
            }
        )

        with st.chat_message("user"):
            st.markdown(user_query)

        with st.chat_message("assistant"):
            with st.spinner(t("searching", lang)):
                response = chatbot_response(
                    user_query,
                    records,
                    vectorizer,
                    matrix,
                )

            render_assistant_message(response, lang=lang)

        st.session_state.messages.append(
            {
                "role": "assistant",
                **response,
            }
        )
