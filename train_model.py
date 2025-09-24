# train_model.py
"""
Train an XGBoost model using features from features.py.
Saves: phish_model.joblib (model + scaler and feature names)
"""

import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report, confusion_matrix
import joblib
import xgboost as xgb
import time
from features import extract_features

DATA_PATH = "dataset.csv"
MODEL_PATH = "phish_model.joblib"

def build_feature_matrix(urls, compute_whois=True, verbose=False):
    X = []
    names = None
    for i, u in enumerate(urls):
        vec, name_dict = extract_features(u, compute_whois=compute_whois)
        if names is None:
            names = list(name_dict.keys())
        X.append(vec)
        if verbose and i % 50 == 0:
            print(f"Processed {i}/{len(urls)}")
    return np.array(X), names

def main():
    df = pd.read_csv(DATA_PATH)
    # Expect dataset.csv with columns: url,label where label in {legit,phishing} or {0,1}
    if 'label' not in df.columns or 'url' not in df.columns:
        raise ValueError("dataset.csv must contain 'url' and 'label' columns")
    # Map label to 0/1
    if df['label'].dtype == object:
        y = df['label'].map({'legit':0, 'phishing':1}).astype(int)
    else:
        y = df['label'].astype(int)
    urls = df['url'].astype(str).tolist()

    print("Extracting features (this may take a while if WHOIS is enabled)...")
    start = time.time()
    X, feature_names = build_feature_matrix(urls, compute_whois=True, verbose=True)
    print("Feature extraction done in %.2fs" % (time.time() - start))
    # Handle missing sentinel values (-1 for domain age etc). Replace -1 with median or similar.
    # Simple imputation:
    col_medians = np.median(np.where(X==-1, np.nan, X), axis=0)
    inds = np.where(X==-1)
    # fill -1 with median of that column
    for r,c in zip(inds[0], inds[1]):
        X[r,c] = col_medians[c]

    # Train-test split
    X_train, X_test, y_train, y_test = train_test_split(X, y.values, test_size=0.2, random_state=42, stratify=y)

    # Scale features
    scaler = StandardScaler()
    X_train_s = scaler.fit_transform(X_train)
    X_test_s = scaler.transform(X_test)

    # XGBoost model
    clf = xgb.XGBClassifier(n_estimators=200, max_depth=6, learning_rate=0.1, use_label_encoder=False, eval_metric='logloss', random_state=42)
    clf.fit(X_train_s, y_train)

    # Evaluate
    y_pred = clf.predict(X_test_s)
    print("Classification report:")
    print(classification_report(y_test, y_pred, target_names=["legit","phishing"]))
    print("Confusion matrix:")
    print(confusion_matrix(y_test, y_pred))

    # Save model+scaler+feature_names
    bundle = {"model": clf, "scaler": scaler, "feature_names": feature_names}
    joblib.dump(bundle, MODEL_PATH)
    print(f"Saved trained model bundle to {MODEL_PATH}")

if __name__ == "__main__":
    main()
