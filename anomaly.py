# anomaly.py
# Lightweight anomaly detection using IsolationForest on online features
import time
import pandas as pd
from sklearn.ensemble import IsolationForest
import joblib
from collections import defaultdict, deque

class AnomalyDetector:
    def __init__(self):
        self.window = deque(maxlen=1000)  # keep recent feature vectors
        self.model = IsolationForest(contamination=0.01, random_state=42)
        self.trained = False
        self.last_train = 0

    def _vectorize(self, feat):
        # numeric feature vector: [len, dport, proto]
        return [feat.get('len',0), feat.get('dport',0), feat.get('proto',0)]

    def predict_and_maybe_alert(self, feat):
        vec = self._vectorize(feat)
        self.window.append(vec)
        if not self.trained and len(self.window) >= 200:
            self._train()
            return False
        if self.trained:
            import numpy as np
            score = self.model.decision_function([vec])[0]
            # decision_function: more negative -> more anomalous
            if score < -0.2:
                return True
        return False

    def _train(self):
        import numpy as np
        data = list(self.window)
        self.model.fit(data)
        self.trained = True
        self.last_train = time.time()
        print("[*] AnomalyDetector trained on recent traffic")
