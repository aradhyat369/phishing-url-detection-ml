import streamlit as st
import joblib
import pandas as pd
from feature_extractor import extract_features, FEATURE_NAMES
model = joblib.load("xgboost_model.pkl")
st.title("🔍 Phishing URL Detection")
url = st.text_input("Enter URL")
if st.button("Check URL"):
    if url.strip() == "":
        st.warning("Please enter a URL")
    else:
        features = extract_features(url)
        from feature_extractor import KNOWN_LEGIT_DOMAINS
        from urllib.parse import urlparse
        parsed_check = urlparse(url if url.startswith('http') else 'http://' + url)
        bare = parsed_check.netloc.lower().replace('www.', '', 1)
        if bare in KNOWN_LEGIT_DOMAINS:
            st.success("✅ Legitimate URL — Verified trusted domain  (Confidence: 100.0%)")
            st.stop()
        X = pd.DataFrame([features], columns=FEATURE_NAMES)
        prediction   = model.predict(X)[0]
        probabilities = model.predict_proba(X)[0]
        confidence   = max(probabilities) * 100
        
        if prediction == 0:
            st.error(f"⚠️ Phishing URL Detected  —  Confidence: {confidence:.1f}%")
        else:
            st.success(f"✅ Legitimate URL  —  Confidence: {confidence:.1f}%")