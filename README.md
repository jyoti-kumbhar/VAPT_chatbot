# VAPT Intelligence Chatbot

Dataset-based Streamlit chatbot providing plain-English, Hindi, and Marathi explanations for CVEs, CWEs, and MITRE ATT&CK techniques.

**Live Demo:** [https://vaptchatbot-lhzfym4qfnun9zeu5eagun.streamlit.app/](https://vaptchatbot-lhzfym4qfnun9zeu5eagun.streamlit.app/)

## Run Locally

```bash
pip install -r requirements.txt
python -m streamlit run app.py
```

## Deploy on Streamlit Community Cloud (Free)

1. Push this repository to **GitHub** (all tracked files are under GitHub's 100 MB limit; `records.csv.gz` and `tfidf_matrix.npz` replace the uncompressed files).
2. Go to [share.streamlit.io](https://share.streamlit.io) and sign in with GitHub.
3. Click **Create app** → select your repository, branch `main`, and main file path `app.py`.
4. Under **Advanced settings**, select **Python 3.12**, then click **Deploy!**.
