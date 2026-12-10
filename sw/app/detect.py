#!/usr/bin/env python3
"""Tespit hatti: ozellik kayitlari -> model -> olaylar -> veritabani.

  1) LOF her kayda "normal / anomali" der.
     Kaynak dogrulamasi: FPGA'nin pencere sayaclari (win_pkts, win_bytes) 10 ms'deki TUM trafigi sayar.
     Bir saldiri sirasinda ayni penceredeki masum paketler de yuksek deger tasir ve supheli gorunur.
     Bu yuzden anomali denen kayit, pencere sayaclari SADECE kendi kaynaginin paketleriyle yeniden
     hesaplanarak bir kez daha sorulur; yine anomaliyse supheli kalir, degilse anomali baska bir
     kaynagin trafiginden geliyordur ve bu kaynaga yazilmaz.
  2) Anomali kayitlari kaynak IP'ye gore gruplanir; ayni kaynaktan IDLE_US boyunca
     yeni anomali gelmezse olay kapanir. (Tek tek paketler degil, OLAY kaydedilir.)
  3) MIN_PACKETS'ten kucuk gruplar atilir -> tek tuk yanlis alarmlar olay olmaz.
  4) Olayin turunu Random Forest'in cogunluk oyu belirler.

Kullanim: python3 sw/app/detect.py data/test          (data/test.records.csv okur)
Canli    : python3 sw/app/receiver.py                 (FPGA'den UDP ile gelen kayitlar)
"""
import sys
from collections import Counter
from pathlib import Path

import joblib
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ml"))
sys.path.insert(0, str(ROOT / "app"))
from train import features, WINDOW_US   # noqa: E402  (egitimdekiyle AYNI ozellik fonksiyonu ve pencere)
import store                        # noqa: E402

IDLE_US = 1_000_000      # 1 sn sessizlik -> olay biter
MIN_PACKETS = 20         # bundan az anomali paketi olan grup olay sayilmaz


class Detector:
    """Olay olusturucu. Iki kullanim:
      * dosyadan: run(df)  -> tum tabloyu isler, sonunda acik olaylari kapatir
      * canli    : process(df) parca parca cagrilir, close_idle(now_us) sessiz kaynaklarin
                   olayini kapatir (receiver.py). Acik olaylar parcalar arasinda korunur.
    """

    def __init__(self, model_dir="models"):
        self.lof = joblib.load(Path(model_dir) / "lof.joblib")
        self.rf = joblib.load(Path(model_dir) / "rf.joblib")
        self.open_ev = {}                               # src_ip -> biriken olay
        self.win_id = None                              # kaynak bazli pencere sayaclari (partiler arasi korunur)
        self.src_pkts, self.src_bytes = {}, {}

    def _source_windows(self, df):
        """Her kayit icin, ayni 10 ms penceresinde SADECE kendi kaynaginin o ana kadarki paket/bayt sayisi.
        FPGA'deki win_pkts/win_bytes ile ayni kural (sabit pencere, kayit dahil birikimli)."""
        pk, by = [], []
        for ts, src, n in zip(df["ts_us"], df["src_ip"], df["frame_len"]):
            wid = ts // WINDOW_US
            if wid != self.win_id:
                self.win_id = wid
                self.src_pkts.clear()
                self.src_bytes.clear()
            self.src_pkts[src] = self.src_pkts.get(src, 0) + 1
            self.src_bytes[src] = self.src_bytes.get(src, 0) + n
            pk.append(self.src_pkts[src])
            by.append(self.src_bytes[src])
        return pk, by

    def _anomalous(self, df):
        X = features(df)
        anom = self.lof.predict(X) == -1
        Xs = X.assign(**dict(zip(("win_pkts", "win_bytes"), self._source_windows(df))))
        if anom.any():                                  # kaynak dogrulamasi (yalnizca supheli kayitlar icin)
            anom[anom] = self.lof.predict(Xs[anom]) == -1
        return X, anom

    def process(self, df: pd.DataFrame):
        """Bir grup kaydi isle; bu sirada kapanan olaylari sirayla uret."""
        if df.empty:
            return
        X, anom = self._anomalous(df)
        df = df.assign(anom=anom, kind=self.rf.predict(X))
        for r in df[df["anom"]].itertuples():
            ev = self.open_ev.get(r.src_ip)
            if ev and r.ts_us - ev["end_us"] > IDLE_US:
                yield from self._close(self.open_ev.pop(r.src_ip))
                ev = None
            if ev is None:
                ev = self.open_ev[r.src_ip] = dict(src_ip=r.src_ip, start_us=r.ts_us, end_us=r.ts_us, packets=0,
                                                   bytes=0, kinds=Counter(), dsts=Counter(), ports=set())
            ev["end_us"] = r.ts_us
            ev["packets"] += 1
            ev["bytes"] += r.frame_len
            ev["kinds"][r.kind] += 1
            ev["dsts"][r.dst_ip] += 1
            ev["ports"].add(r.dst_port)

    def close_idle(self, now_us: int):
        """Son anomalisinden beri IDLE_US gecen kaynaklarin olaylarini kapat (canli kullanim)."""
        for ip in [ip for ip, ev in self.open_ev.items() if now_us - ev["end_us"] > IDLE_US]:
            yield from self._close(self.open_ev.pop(ip))

    def flush(self):
        """Acik kalan tum olaylari kapat."""
        for ev in sorted(self.open_ev.values(), key=lambda e: e["start_us"]):
            yield from self._close(ev)
        self.open_ev.clear()

    def run(self, df: pd.DataFrame):
        """Kayit tablosunu bastan sona isle, olay sozluklerini sirayla uret."""
        yield from self.process(df)
        yield from self.flush()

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
