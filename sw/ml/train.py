#!/usr/bin/env python3
"""Anomali tespiti: ozellik kayitlarindan model egit, test et, kaydet.

Uc model:
  IsolationForest, LOF : SADECE temiz normal trafikle egitilir (etiket gerekmez);
                     daha once hic gorulmemis saldiri turlerini de yakalayabilir.
  RandomForest    : etiketli egitilir -> karsilastirma icin ust sinir.

Neden ayri "temiz" kayit? win_pkts / win_bytes, 10 ms penceredeki TUM trafigi sayar
(FPGA feature_extractor boyle calisir). Saldiri iceren bir kayittaki normal paketler,
saldiri penceresine dustuklerinde yuksek pencere degerleri tasir; etiketsiz modeller
bunlarla egitilirse "yuksek hiz = normal" ogrenir. Bu yuzden etiketsiz modeller
saldirisiz bir kayittan (gen_traffic --no-attacks) ogrenir: gercekte de diyot
devreye alinirken toplanan temiz "referans donem" trafigine karsilik gelir.

Kullanim: python3 sw/ml/train.py data/train data/test data/clean
          (data/clean verilmezse data/train icindeki normal paketler kullanilir - onerilmez)
Cikti   : models/iforest.joblib, models/lof.joblib, models/rf.joblib, models/confusion.png
"""
import sys
from pathlib import Path

import joblib
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.neighbors import LocalOutlierFactor
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler
from sklearn.metrics import ConfusionMatrixDisplay, classification_report, confusion_matrix

FEATURES = ["is_tcp", "is_udp", "syn", "frame_len", "dst_port", "win_pkts", "win_bytes"]
WINDOW_US = 10000          # rtl/feature_extractor.v WINDOW_US ile ayni olmali


def features(df: pd.DataFrame) -> pd.DataFrame:
    """Kayit -> model girdisi. IP adresleri bilerek YOK: model adres ezberlemesin, davranis ogrensin."""
    X = pd.DataFrame(index=df.index)
    X["is_tcp"] = (df["ip_proto"] == 6).astype(int)
    X["is_udp"] = (df["ip_proto"] == 17).astype(int)
    X["syn"] = ((df["tcp_flags"] & 0x02) > 0).astype(int)
    X["frame_len"] = df["frame_len"]
    X["dst_port"] = df["dst_port"]
    X["win_pkts"] = df["win_pkts"]
    X["win_bytes"] = df["win_bytes"]
    return X[FEATURES]


def eval_groups(test: pd.DataFrame) -> pd.Series:
    """Rapor gruplari: normal paketleri, saldiriyla ayni pencereye dusup dusmedigine gore ikiye ayir."""
    win = test["ts_us"] // WINDOW_US
    attack_wins = set(win[test["label"] != "normal"])
    grp = test["label"].copy()
    is_norm = test["label"] == "normal"
    grp[is_norm & win.isin(attack_wins)] = "normal*"      # saldiri penceresindeki normal paket
    return grp


def print_rates(name: str, groups: pd.Series, flagged: np.ndarray):
    print(f"  {'grup':14s} {'paket':>6s}  anomali dedi")
    for g in sorted(groups.unique(), key=lambda s: (s not in ("normal", "normal*"), s)):
        m = (groups == g).to_numpy()
        print(f"  {g:14s} {m.sum():6d}  %{100 * flagged[m].mean():5.1f}")
    print("  (normal  = temiz penceredeki normal paket -> buradaki oran gercek yanlis alarm orani)")
    print("  (normal* = saldiriyla ayni 10 ms penceresindeki normal paket; pencere ozellikleri saldiriyi tasir)\n")


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    train = pd.read_csv(sys.argv[1] + ".records.csv")
    test = pd.read_csv(sys.argv[2] + ".records.csv")
    Xtr, Xte = features(train), features(test)
    groups = eval_groups(test)
    y_true = (test["label"] != "normal").astype(int)          # 1 = anomali
    out = Path("models")
    out.mkdir(exist_ok=True)

    if len(sys.argv) > 3:
        clean = pd.read_csv(sys.argv[3] + ".records.csv")
        normal = features(clean[clean["label"] == "normal"]) if "label" in clean else features(clean)
        print(f"Etiketsiz modeller temiz kayittan egitiliyor: {sys.argv[3]} ({len(normal)} paket)\n")
    else:
        normal = Xtr[train["label"] == "normal"]
        print("UYARI: temiz kayit verilmedi; saldiri pencerelerindeki normal paketler egitimi kirletebilir.\n")

    # ---- 1) Etiketsiz modeller: sadece normal trafikle egitilir ----
    models = {
        "Isolation Forest": IsolationForest(n_estimators=200, contamination=0.01, random_state=0),
        "LOF": make_pipeline(FunctionTransformer(np.log1p), StandardScaler(),
                             LocalOutlierFactor(n_neighbors=20, novelty=True, contamination=0.01)),
    }
    preds = {}
    for name, model in models.items():
        model.fit(normal)
        preds[name] = (model.predict(Xte) == -1).astype(int)
        print(f"=== {name} (sadece normal trafikle egitildi) ===")
        print(classification_report(y_true, preds[name], target_names=["normal", "anomali"], digits=3))
        print_rates(name, groups, preds[name])

    # ---- 2) Random Forest: etiketli karsilastirma ----
    rf = RandomForestClassifier(n_estimators=100, random_state=0)
    rf.fit(Xtr, train["label"])
    y_rf = rf.predict(Xte)
    unseen = sorted(set(test["label"]) - set(train["label"]))
    print("=== Random Forest (etiketli, saldiri turunu de soyler) ===")
    if unseen:
        print(f"Egitimde HIC gorulmemis siniflar: {unseen} -> RF bunlari ancak bildigi bir sinifa benzetebilir")
    print(classification_report(test["label"], y_rf, digits=3, zero_division=0))
    print_rates("Random Forest", groups, (y_rf != "normal").astype(int))
    print("Ozellik onemleri:", {k: round(float(v), 3) for k, v in zip(FEATURES, rf.feature_importances_)})

    joblib.dump(models["Isolation Forest"], out / "iforest.joblib")
    joblib.dump(models["LOF"], out / "lof.joblib")
    joblib.dump(rf, out / "rf.joblib")

    fig, ax = plt.subplots(1, 3, figsize=(20, 6))
    for i, name in enumerate(models):
        ConfusionMatrixDisplay(confusion_matrix(y_true, preds[name]), display_labels=["normal", "anomali"]).plot(ax=ax[i], colorbar=False)
        ax[i].set_title(name)
    ConfusionMatrixDisplay.from_predictions(test["label"], y_rf, ax=ax[2], colorbar=False, xticks_rotation=45)
    ax[2].set_title("Random Forest")
    fig.tight_layout()
    fig.savefig(out / "confusion.png", dpi=130)
    print(f"\nModeller ve grafik -> {out}/")


if __name__ == "__main__":
    main()
