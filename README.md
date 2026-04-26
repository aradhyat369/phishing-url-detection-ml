# 🔍 Phishing URL Detection System

A Machine Learning-based web application that detects whether a URL is **Phishing or Legitimate** using a hybrid approach (URL features + NLP).

---

## 🚀 Features

* Real-time phishing URL detection
* Hybrid ML model (TF-IDF + URL-based features)
* Confidence score prediction
* Streamlit web interface
* Detection of obfuscated and suspicious URLs

---

## 🧠 Tech Stack

* Python
* Scikit-learn / XGBoost
* Streamlit
* Pandas, NumPy

---

## 📊 How It Works

1. Extracts **26+ URL-based features** (length, domain, keywords, etc.)
2. Applies **TF-IDF (5000+ features)**
3. Combines features using sparse matrix
4. Predicts using trained ML model

---

## ▶️ Run Locally

```bash
pip install -r requirements.txt
streamlit run app.py
```

---

## 📁 Project Structure

* app.py – Streamlit app
* feature_extractor.py – Feature engineering
* model.pkl – Trained ML model
* notebook/ – Model training notebook

---

## 📸 Output

* Shows prediction (Phishing / Legitimate)
* Displays confidence score

---

## ⚠️ Disclaimer

This project is for **educational purposes only**.

---

## 👨‍💻 Author

Aradhya Tandon
