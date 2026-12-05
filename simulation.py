"""
Simulation of the Risk-Based Authentication model on the CMU Keystroke Dynamics dataset.

Dataset: Killourhy & Maxion (2009), "Comparing Anomaly-Detection Algorithms for
Keystroke Dynamics". 51 subjects typed the password ".tie5Roanl" 400 times
(8 sessions x 50 repetitions). Download "DSL-StrongPasswordData.csv" from
    https://www.cs.cmu.edu/~keystroke/
and put it in the  data/  folder.

Run:   python simulation.py      (or cell 3 of the notebook)

What it produces (in results/):
  keystroke_eer.csv          EER of the keystroke signal for every subject
  scenario_levels.csv        % LOW / MEDIUM / HIGH for each login scenario
  baseline_comparison.csv    our model vs password-only, always-MFA, IP-only, keystroke-only, device-only
  threshold_sweep.csv        how the LOW threshold changes attack bypass vs user friction
  weight_sensitivity.csv     how changing the weights changes the results
  summary.txt                the main numbers in plain text
  fig1_keystroke_scores.png  genuine vs impostor keystroke scores
  fig2_scenario_levels.png   decision for each scenario
  fig3_baselines.png         comparison with baseline methods
  fig4_threshold_tradeoff.png
"""
import argparse
import os
import sys

import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

import risk_engine as eng                    # noqa: E402

RESULTS = os.path.join(ROOT, "results")

# ---------------------------------------------------------------
# Simulated context: the user's normal network and login hours.
# Device and context are not in the CMU dataset, so they are simulated
# with the probabilities below (explain these in the report's setup section).
# ---------------------------------------------------------------
HOME_IP, SAME_NET_IP, NEW_IP = "10.0.0.5", "10.0.0.77", "185.20.30.40"
USUAL_HOURS = list(range(8, 23))          # the user's history: 08:00-22:00
UNUSUAL_HOURS = [1, 2, 3, 4, 5]
CTX_PROFILE = {"known_ips": [HOME_IP], "login_hours": USUAL_HOURS * 2, "failed_attempts": 0}

SCENARIOS = {
    #   name: (who types, device, P(known IP), P(same network), P(usual hour), resource probabilities)
    "G1 Genuine, usual device":         ("genuine",  "known",   0.80, 0.15, 0.90, (0.70, 0.25, 0.05)),
    "G2 Genuine, new device":           ("genuine",  "new",     0.30, 0.20, 0.80, (0.70, 0.25, 0.05)),
    "A1 Stolen password, own device":   ("impostor", "new",     0.00, 0.05, 0.60, (0.40, 0.30, 0.30)),
    "A2 Stolen password, victim device": ("impostor", "known",  0.70, 0.20, 0.60, (0.40, 0.30, 0.30)),
    "A3 Stolen password + forged typing": ("mimic",  "new",     0.00, 0.05, 0.60, (0.40, 0.30, 0.30)),
}
# Attempts per subject for each scenario. Most real logins come from the usual device.
N_ATTEMPTS = {"G1 Genuine, usual device": 80, "G2 Genuine, new device": 20,
              "A1 Stolen password, own device": 40, "A2 Stolen password, victim device": 30,
              "A3 Stolen password + forged typing": 30}
GENUINE = [s for s in SCENARIOS if s.startswith("G")]
ATTACKS = [s for s in SCENARIOS if s.startswith("A")]

# Reference palette (validated categorical slots 1-3) and text tokens
C1, C2, C3 = "#2a78d6", "#eb6834", "#1baf7a"
INK, INK2, GRID, SURFACE = "#0b0b0b", "#52514e", "#e6e5e1", "#fcfcfb"


# ---------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------
def eer(genuine, impostor):
    """Equal error rate for distance-like scores (higher = more suspicious)."""
    g, i = np.asarray(genuine), np.asarray(impostor)
    best = (1.0, 0.0, 0.0)
    for t in np.unique(np.concatenate([g, i])):
        frr = np.mean(g > t)       # genuine rejected
        far = np.mean(i <= t)      # impostor accepted
        if abs(frr - far) < best[0]:
            best = (abs(frr - far), frr, far)
    return (best[1] + best[2]) / 2


def sample_context(rng, p_known, p_net, p_usual, res_p):
    r = rng.random()
    ip = HOME_IP if r < p_known else SAME_NET_IP if r < p_known + p_net else NEW_IP
    hour = int(rng.choice(USUAL_HOURS)) if rng.random() < p_usual else int(rng.choice(UNUSUAL_HOURS))
    resource = rng.choice(["low", "medium", "high"], p=res_p)
    return {"ip": ip, "hour": hour, "resource": str(resource)}


def device_score(rng, kind):
    if kind == "known":
        return 0.0 if rng.random() < 0.95 else 0.2   # 5%: browser updated -> partial match
    return 1.0


# ---------------------------------------------------------------
# Step 1: build per-subject profiles and score keystroke samples
# ---------------------------------------------------------------
def keystroke_stage(df):
    feat_cols = [c for c in df.columns if c.startswith(("H.", "DD.", "UD."))]
    subjects = df["subject"].unique()
    print(f"Dataset: {len(df)} samples, {len(subjects)} subjects, {len(feat_cols)} features")

    eer_rows, per_subject = [], {}
    for s in subjects:
        own = df[df["subject"] == s].sort_values(["sessionIndex", "rep"])
        train = own.iloc[:200][feat_cols].to_numpy()            # sessions 1-4: enrollment
        test_gen = own.iloc[200:][feat_cols].to_numpy()        # sessions 5-8: genuine logins
        others = df[df["subject"] != s].sort_values(["subject", "sessionIndex", "rep"])
        test_imp = others.groupby("subject").head(5)[feat_cols].to_numpy()   # 5 per other subject

        profile = eng.build_profile(train)
        mean, mad = np.array(profile["mean"]), np.array(profile["mad"])
        d_gen = [eng.scaled_manhattan(x, mean, mad) for x in test_gen]
        d_imp = [eng.scaled_manhattan(x, mean, mad) for x in test_imp]
        s_gen = [eng.distance_to_score(d, profile["threshold"]) for d in d_gen]
        s_imp = [eng.distance_to_score(d, profile["threshold"]) for d in d_imp]

        eer_rows.append({"subject": s, "eer": eer(d_gen, d_imp),
                         "genuine_score_mean": np.mean(s_gen), "impostor_score_mean": np.mean(s_imp)})
        per_subject[s] = {"gen": np.array(s_gen), "imp": np.array(s_imp)}
    return pd.DataFrame(eer_rows), per_subject


# ---------------------------------------------------------------
# Step 2: simulate login attempts for every scenario
# ---------------------------------------------------------------
def simulate_attempts(per_subject, rng):
    rows = []
    for subj, sc in per_subject.items():
        for name, (who, dev, p_known, p_net, p_usual, res_p) in SCENARIOS.items():
            pool = sc["imp"] if who == "impostor" else sc["gen"]
            if who == "mimic":
                # Worst case: the attacker reproduces the victim's typing perfectly
                # (robotic forgery, Yu et al. [15]) -> use the victim's own genuine samples.
                pool = sc["gen"]
            n = N_ATTEMPTS[name]
            picks = rng.choice(pool, size=n, replace=len(pool) < n)
            for s_k in picks:
                ctx = sample_context(rng, p_known, p_net, p_usual, res_p)
                s_c, _ = eng.score_context(ctx, CTX_PROFILE)
                rows.append({"subject": subj, "scenario": name, "s_k": float(s_k),
                             "s_d": device_score(rng, dev), "s_c": s_c, **ctx})
    return pd.DataFrame(rows)


def decide(df, low=None, high=None, weights=None):
    """Apply the risk calculator to every simulated attempt."""
    old = (eng.W_KEYSTROKE, eng.W_DEVICE, eng.W_CONTEXT)
    if weights:
        eng.W_KEYSTROKE, eng.W_DEVICE, eng.W_CONTEXT = weights
    try:
        out = [eng.combine(r.s_k, r.s_d, r.s_c, low, high)
               for r in df.itertuples(index=False)]
    finally:
        eng.W_KEYSTROKE, eng.W_DEVICE, eng.W_CONTEXT = old
    d = df.copy()
    d["risk"] = [o[0] for o in out]
    d["level"] = [o[1] for o in out]
    return d


def metrics(d, mfa_col="mfa"):
    gen = d[d["scenario"].isin(GENUINE)]
    att = d[d["scenario"].isin(ATTACKS)]
    return {
        "attack_bypass_%": 100 * (~att[mfa_col]).mean(),    # attacker logged in with no extra check
        "user_mfa_prompts_%": 100 * gen[mfa_col].mean(),    # genuine logins that were interrupted
    }


# ---------------------------------------------------------------
# Charts (matplotlib, static PNG for the Word report)
# ---------------------------------------------------------------
def style(ax, title, xlabel=None, ylabel=None):
    ax.set_facecolor(SURFACE)
    ax.set_title(title, loc="left", fontsize=12, color=INK, pad=12)
    if xlabel: ax.set_xlabel(xlabel, color=INK2, fontsize=10)
    if ylabel: ax.set_ylabel(ylabel, color=INK2, fontsize=10)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)
    ax.tick_params(colors=INK2, labelsize=9)
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def make_charts(per_subject, decided, baselines, sweep):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    # Fig 1: keystroke score distributions
    gen = np.concatenate([v["gen"] for v in per_subject.values()])
    imp = np.concatenate([v["imp"] for v in per_subject.values()])
    fig, ax = plt.subplots(figsize=(7, 4), facecolor=SURFACE)
    bins = np.linspace(0, 1, 26)
    ax.hist(gen, bins=bins, weights=np.ones_like(gen) * 100 / len(gen), color=C1, label="Genuine user",
            edgecolor=SURFACE, linewidth=1.5)
    ax.hist(imp, bins=bins, weights=np.ones_like(imp) * 100 / len(imp), color=C2, alpha=0.85,
            label="Impostor", edgecolor=SURFACE, linewidth=1.5)
    style(ax, "Figure 1. Keystroke score: genuine vs impostor", "Keystroke score S_k (0 = matches profile)",
          "% of samples")
    ax.legend(frameon=False, fontsize=9)
    fig.tight_layout(); fig.savefig(os.path.join(RESULTS, "fig1_keystroke_scores.png"), dpi=200); plt.close(fig)

    # Fig 2: decision per scenario (100% stacked horizontal bars)
    tab = (decided.groupby("scenario")["level"].value_counts(normalize=True).unstack(fill_value=0)
           .reindex(columns=["LOW", "MEDIUM", "HIGH"], fill_value=0).reindex(list(SCENARIOS)) * 100)
    fig, ax = plt.subplots(figsize=(8, 4), facecolor=SURFACE)
    left = np.zeros(len(tab))
    for lvl, col in zip(["LOW", "MEDIUM", "HIGH"], [C3, C1, C2]):
        ax.barh(tab.index, tab[lvl], left=left, color=col, label=lvl, edgecolor=SURFACE, linewidth=2, height=0.6)
        for y, (l, v) in enumerate(zip(left, tab[lvl])):
            if v >= 7:
                ax.text(l + v / 2, y, f"{v:.0f}%", ha="center", va="center", fontsize=8, color="white")
        left += tab[lvl].to_numpy()
    style(ax, "Figure 2. Risk decision for each login scenario", "% of login attempts")
    ax.grid(axis="y", visible=False); ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.invert_yaxis(); ax.set_xlim(0, 100)
    ax.legend(frameon=False, fontsize=9, ncol=3, loc="lower center", bbox_to_anchor=(0.5, -0.32))
    fig.tight_layout(); fig.savefig(os.path.join(RESULTS, "fig2_scenario_levels.png"), dpi=200); plt.close(fig)

    # Fig 3: baseline comparison (grouped bars)
    fig, ax = plt.subplots(figsize=(8, 4.2), facecolor=SURFACE)
    x = np.arange(len(baselines)); w = 0.36
    b1 = ax.bar(x - w / 2 - 0.01, baselines["attack_bypass_%"], w, color=C2, label="Attacks with no extra check")
    b2 = ax.bar(x + w / 2 + 0.01, baselines["user_mfa_prompts_%"], w, color=C1, label="Genuine logins asked for OTP")
    for bars in (b1, b2):
        for b in bars:
            v = b.get_height()
            ax.text(b.get_x() + b.get_width() / 2, v + 1.5, f"{v:.1f}" if 0 < v < 1 else f"{v:.0f}",
                    ha="center", fontsize=8, color=INK2)
    ax.set_xticks(x, baselines["method"], fontsize=8)
    style(ax, "Figure 3. Proposed model vs baseline methods (lower is better)", None, "%")
    ax.set_ylim(0, 125)
    ax.legend(frameon=False, fontsize=9, loc="upper center", ncol=2)
    fig.tight_layout(); fig.savefig(os.path.join(RESULTS, "fig3_baselines.png"), dpi=200); plt.close(fig)

    # Fig 4: threshold trade-off
    fig, ax = plt.subplots(figsize=(7, 4), facecolor=SURFACE)
    ax.plot(sweep["low_threshold"], sweep["attack_bypass_%"], color=C2, linewidth=2, marker="o", markersize=4,
            label="Attacks with no extra check")
    ax.plot(sweep["low_threshold"], sweep["user_mfa_prompts_%"], color=C1, linewidth=2, marker="o", markersize=4,
            label="Genuine logins asked for OTP")
    ax.axvline(eng.LOW_THRESHOLD, color=INK2, linestyle="--", linewidth=1)
    ax.text(eng.LOW_THRESHOLD + 0.01, 95, f"chosen = {eng.LOW_THRESHOLD}", fontsize=8, color=INK2)
    style(ax, "Figure 4. Effect of the LOW-risk threshold", "LOW threshold", "%")
    ax.set_ylim(0, 100)
    ax.legend(frameon=False, fontsize=9)
    fig.tight_layout(); fig.savefig(os.path.join(RESULTS, "fig4_threshold_tradeoff.png"), dpi=200); plt.close(fig)


# ---------------------------------------------------------------
# Main
# ---------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=os.path.join(ROOT, "data", "DSL-StrongPasswordData.csv"))
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--no-charts", action="store_true")
    args = ap.parse_args()

    if not os.path.exists(args.data):
        sys.exit(f"Dataset not found: {args.data}\n"
                 "Download DSL-StrongPasswordData.csv from https://www.cs.cmu.edu/~keystroke/ "
                 "and save it in the data/ folder.")
    os.makedirs(RESULTS, exist_ok=True)
    rng = np.random.default_rng(args.seed)
    df = pd.read_csv(args.data)

    # 1. Keystroke signal
    eer_df, per_subject = keystroke_stage(df)
    eer_df.to_csv(os.path.join(RESULTS, "keystroke_eer.csv"), index=False)

    # 2. Simulated login attempts + our model
    attempts = simulate_attempts(per_subject, rng)
    decided = decide(attempts)
    decided["mfa"] = decided["level"] != "LOW"

    levels = (decided.groupby("scenario")["level"].value_counts(normalize=True).unstack(fill_value=0)
              .reindex(columns=["LOW", "MEDIUM", "HIGH"], fill_value=0).reindex(list(SCENARIOS)) * 100).round(1)
    levels["mean_risk"] = decided.groupby("scenario")["risk"].mean().reindex(list(SCENARIOS)).round(3)
    levels.to_csv(os.path.join(RESULTS, "scenario_levels.csv"))

    # 3. Baselines, evaluated on exactly the same attempts
    b = decided.copy()
    b["pw_only"] = False
    b["always_mfa"] = True
    b["ip_only"] = b["ip"] != HOME_IP                     # RBA using only the IP address
    b["ks_only"] = b["s_k"] >= 0.5                        # typing rhythm alone
    b["dev_only"] = b["s_d"] >= 0.5                       # device alone
    methods = [("Password only", "pw_only"), ("Always MFA", "always_mfa"), ("IP-only RBA", "ip_only"),
               ("Keystroke only", "ks_only"), ("Device only", "dev_only"), ("Proposed model", "mfa")]
    baselines = pd.DataFrame([{"method": n, **metrics(b, c)} for n, c in methods]).round(1)
    baselines.to_csv(os.path.join(RESULTS, "baseline_comparison.csv"), index=False)

    # 4. Threshold sweep
    sweep_rows = []
    for t in np.round(np.arange(0.05, 0.65, 0.05), 2):
        d = decide(attempts, low=t)
        d["mfa"] = d["level"] != "LOW"
        sweep_rows.append({"low_threshold": t, **metrics(d)})
    sweep = pd.DataFrame(sweep_rows).round({"attack_bypass_%": 1, "user_mfa_prompts_%": 1})
    sweep.to_csv(os.path.join(RESULTS, "threshold_sweep.csv"), index=False)

    # 5. Weight sensitivity
    wrows = []
    for w in [(0.40, 0.35, 0.25), (0.34, 0.33, 0.33), (0.50, 0.30, 0.20), (0.30, 0.40, 0.30), (0.60, 0.20, 0.20)]:
        d = decide(attempts, weights=w)
        d["mfa"] = d["level"] != "LOW"
        wrows.append({"w_keystroke": w[0], "w_device": w[1], "w_context": w[2], **metrics(d)})
    pd.DataFrame(wrows).round({"attack_bypass_%": 1, "user_mfa_prompts_%": 1}).to_csv(os.path.join(RESULTS, "weight_sensitivity.csv"), index=False)

    # 6. Summary
    m = baselines.set_index("method").loc["Proposed model"]
    lines = [
        "RISK-BASED AUTHENTICATION - SIMULATION SUMMARY",
        f"Dataset: {os.path.basename(args.data)}  ({df['subject'].nunique()} subjects, {len(df)} samples)",
        f"Simulated login attempts: {len(attempts)}  (seed {args.seed})",
        f"Weights: keystroke {eng.W_KEYSTROKE}, device {eng.W_DEVICE}, context {eng.W_CONTEXT}",
        f"Thresholds: LOW < {eng.LOW_THRESHOLD} <= MEDIUM < {eng.HIGH_THRESHOLD} <= HIGH",
        "",
        f"Keystroke signal EER (scaled Manhattan): mean {eer_df['eer'].mean():.3f}, std {eer_df['eer'].std():.3f}",
        "",
        "Decision per scenario (% of attempts):",
        levels.to_string(),
        "",
        "Comparison with baselines:",
        baselines.to_string(index=False),
        "",
        f"Proposed model: {m['attack_bypass_%']:.1f}% of attacks passed with no extra check, "
        f"{m['user_mfa_prompts_%']:.1f}% of genuine logins were asked for OTP.",
    ]
    text = "\n".join(lines)
    with open(os.path.join(RESULTS, "summary.txt"), "w", encoding="utf-8") as f:
        f.write(text + "\n")
    print(text)

    if not args.no_charts:
        make_charts(per_subject, decided, baselines, sweep)
        print(f"\nCharts and tables saved in {RESULTS}")


if __name__ == "__main__":
    main()
