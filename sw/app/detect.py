#!/usr/bin/env python3
"""Tespit hatti: ozellik kayitlari -> model -> olaylar -> veritabani.

  1) LOF her kayda "normal / anomali" der.
  2) Anomali kayitlari kaynak IP'ye gore gruplanir; ayni kaynaktan IDLE_US boyunca
     yeni anomali gelmezse olay kapanir. (Tek tek paketler degil, OLAY kaydedilir.)
  3) MIN_PACKETS'ten kucuk gruplar atilir -> tek tuk yanlis alarmlar olay olmaz.
  4) Olayin turunu Random Forest'in cogunluk oyu belirler.

Kullanim: python3 sw/app/detect.py data/test          (data/test.records.csv okur)
"""
import sys
from collections import Counter
from pathlib import Path

import joblib
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ml"))
sys.path.insert(0, str(ROOT / "app"))
from train import features          # noqa: E402  (egitimdekiyle AYNI ozellik fonksiyonu)
import store                        # noqa: E402

IDLE_US = 1_000_000      # 1 sn sessizlik -> olay biter
MIN_PACKETS = 20         # bundan az anomali paketi olan grup olay sayilmaz


class Detector:
    def __init__(self, model_dir="models"):
        self.lof = joblib.load(Path(model_dir) / "lof.joblib")
        self.rf = joblib.load(Path(model_dir) / "rf.joblib")

    def run(self, df: pd.DataFrame):
        """Kayit tablosunu isle, olay sozluklerini sirayla uret."""
        X = features(df)
        df = df.assign(anom=self.lof.predict(X) == -1, kind=self.rf.predict(X))
        open_ev = {}                                    # src_ip -> biriken olay
        for r in df[df["anom"]].itertuples():
            ev = open_ev.get(r.src_ip)
            if ev and r.ts_us - ev["end_us"] > IDLE_US:
                yield from self._close(open_ev.pop(r.src_ip))
                ev = None
            if ev is None:
                ev = open_ev[r.src_ip] = dict(src_ip=r.src_ip, start_us=r.ts_us, end_us=r.ts_us, packets=0,
                                              bytes=0, kinds=Counter(), dsts=Counter(), ports=set())
            ev["end_us"] = r.ts_us
            ev["packets"] += 1
            ev["bytes"] += r.frame_len
            ev["kinds"][r.kind] += 1
            ev["dsts"][r.dst_ip] += 1
            ev["ports"].add(r.dst_port)
        for ev in sorted(open_ev.values(), key=lambda e: e["start_us"]):
            yield from self._close(ev)

    @staticmethod
    def _close(ev):
        if ev["packets"] < MIN_PACKETS:
            return
        kind = ev.pop("kinds").most_common(1)[0][0]
        ev["kind"] = "unknown" if kind == "normal" else kind    # LOF supheli, RF taniyamadi
        ev["dst_ip"] = ev.pop("dsts").most_common(1)[0][0]
        ev["dst_ports"] = len(ev.pop("ports"))
        yield ev


def main():
    df = pd.read_csv(sys.argv[1] + ".records.csv")
    db = store.connect()
    n = 0
    for ev in Detector().run(df):
        eid = store.add_event(db, ev)
        n += 1
        print(f"#{eid} {ev['kind']:10s} {ev['src_ip']:>15s} -> {ev['dst_ip']:<15s} "
              f"{ev['packets']:6d} paket, {ev['dst_ports']:5d} port, "
              f"{(ev['end_us'] - ev['start_us']) / 1e6:.2f} sn (t={ev['start_us'] / 1e6:.1f} sn)")
    print(f"{len(df)} kayit islendi, {n} olay diode.db'ye yazildi")


if __name__ == "__main__":
    main()
