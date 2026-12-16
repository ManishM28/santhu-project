import hashlib
import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import make_pipeline

here = Path(__file__).resolve().parent
out = here.parent / "backend"
sys.path.insert(0, str(out))
from app.features import domain, host_features, normalize, parse  # noqa: E402

for name in ("email", "url"):
    if len(sys.argv) > 1 and name not in sys.argv[1:]:
        continue
    email = name == "email"
    file = here / ("email.jsonl" if email else "url.zip")
    if email:
        df = pd.read_json(file, lines=True)
        data = (df.subject + " " + df.body).map(normalize)
        labels = df.label.map({"phishing": 1, "benign": 0})
    else:
        df = (
            pd.read_csv(file, usecols=["URL", "label"])
            .dropna()
            .sample(frac=1, random_state=42)
        )
        data = df.URL
        labels = 1 - df.label
    assert set(labels) == {0, 1}
    rows = {}
    conflicts = set()
    for t, label in zip(data, labels):
        if not email:
            try:
                host = parse(t)[1].removeprefix("www.")
                t = "https://" + host
            except ValueError:
                continue
            if t in rows and rows[t][1] != label:
                conflicts.add(t)
        if t and t not in rows:
            try:
                rows[t] = (
                    t if email else list(host_features(t).values()),
                    label,
                    " ".join(t.split()[:4]) if email else domain(parse(t)[1]),
                )
            except (ValueError, UnicodeError):
                continue
        if email and len(rows) >= 50000:
            break
    rows = {k: v for k, v in rows.items() if k not in conflicts}
    x, y, g = map(np.array, zip(*rows.values()))

    def split(i, x=x, y=y, g=g):
        a, b = next(
            GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=41).split(
                x[i], y[i], g[i]
            )
        )
        return i[a], i[b]

    dev, test = split(np.arange(len(y)))
    train, val = split(dev)
    models = [
        make_pipeline(
            TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True),
            LogisticRegression(C=c, max_iter=500),
        )
        for c in (1, 5)
    ]
    if not email:
        models = [
            RandomForestClassifier(n_estimators=60, max_depth=14, random_state=42),
            make_pipeline(
                __import__("sklearn").preprocessing.StandardScaler(),
                LogisticRegression(max_iter=500),
            ),
        ]
    scores = [
        f1_score(y[val], m.fit(x[train], y[train]).predict(x[val])) for m in models
    ]
    model = models[np.argmax(scores)].fit(x[dev], y[dev])
    p = model.predict(x[test])
    a, b, c, d = confusion_matrix(y[test], p).ravel()
    stats = {
        f.__name__: float(f(y[test], p))
        for f in (accuracy_score, precision_score, recall_score, f1_score)
    }
    stats.update(
        size=len(y),
        classes=np.bincount(y).tolist(),
        validation_F1=list(map(float, scores)),
        selected=int(np.argmax(scores)),
        matrix=[[int(a), int(b)], [int(c), int(d)]],
        FPR=float(b / (a + b)),
        FNR=float(c / (c + d)),
        AUC=float(roc_auc_score(y[test], model.predict_proba(x[test])[:, 1])),
        source_sha256=hashlib.sha256(file.read_bytes()).hexdigest(),
    )
    print(stats, flush=True)
    joblib.dump(model, out / (name + ".joblib"), compress=3)
    (out / (name + ".json")).write_text(json.dumps(stats, indent=2))
