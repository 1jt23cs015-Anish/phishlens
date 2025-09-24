# phishing_model.py
import pandas as pd
import re
import pickle
from urllib.parse import urlparse
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score

# ---------- Feature Engineering ----------
def extract_features(url):
    features = {}
    parsed = urlparse(url)
    features['url_length'] = len(url)
    features['hostname_length'] = len(parsed.netloc)
    features['num_digits'] = sum(c.isdigit() for c in url)
    features['num_specials'] = len(re.findall(r'[@?=&%]', url))
    features['https'] = int(url.startswith("https"))
    features['num_subdomains'] = parsed.netloc.count('.')
    return list(features.values())

# ---------- Load Dataset ----------
df = pd.read_csv("dataset.csv")
X = df['url'].apply(extract_features).tolist()
y = df['label'].map({'legit':0, 'phishing':1})

# ---------- Train-Test Split ----------
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

# ---------- Train Model ----------
model = RandomForestClassifier(n_estimators=100, random_state=42)
model.fit(X_train, y_train)

# ---------- Evaluate ----------
y_pred = model.predict(X_test)
print("Accuracy:", accuracy_score(y_test, y_pred))

# ---------- Save Model ----------
with open("phish_model.pkl", "wb") as f:
    pickle.dump(model, f)

print("Model saved as phish_model.pkl")
