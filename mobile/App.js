import React, { useState, useEffect } from "react";
import {
  View, Text, TextInput, TouchableOpacity, ScrollView, StyleSheet,
  ActivityIndicator, StatusBar, Platform, KeyboardAvoidingView, Image, Alert,
} from "react-native";

// Public address from the tunnel (change it whenever the tunnel is restarted)
const API = "https://phishing-website-detection-api-vycu.onrender.com";

const C = {
  bg: "#F5F7FF", card: "#FFFFFF", border: "#E3E8F7", text: "#1F2340",
  muted: "#6B7194", accent: "#3B5BFF", accentDark: "#EC4899",
  pink: "#EC4899", blueSoft: "#E8EEFF", pinkSoft: "#FDE7F3",
  high: "#E11D48", medium: "#F59E0B", low: "#16A34A",
};
const riskColor = (l) => (l === "High" ? C.high : l === "Medium" ? C.medium : C.low);
const TOP = Platform.OS === "android" ? (StatusBar.currentHeight || 24) + 8 : 54;

async function api(path, { method = "GET", body, token } = {}) {
  let res;
  try {
    res = await fetch(API + path, {
      method,
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch (e) {
    throw new Error("Cannot reach the server. Check the internet and the API address.");
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof data.detail === "string" ? data.detail : "Please check your input");
  }
  return data;
}

const ADVICE = {
  High: ["Do not enter passwords or personal details", "Close the page and do not click any links", "Report the site to your IT team"],
  Medium: ["Check the website address carefully", "Open the official site by typing its address yourself", "Avoid sharing sensitive information"],
  Low: ["Still check the padlock and the spelling of the domain", "Never share OTPs or passwords through links in messages"],
};

function Btn({ title, onPress, busy, secondary }) {
  return (
    <TouchableOpacity style={[s.btn, secondary && s.btnSecondary]} onPress={onPress} disabled={busy}>
      {busy ? <ActivityIndicator color="#fff" /> : <Text style={s.btnText}>{title}</Text>}
    </TouchableOpacity>
  );
}
/* ---------------- Welcome ---------------- */
function WelcomeScreen({ onLogin, onRegister }) {
  const points = [
    ["🔍", "Instant URL check", "Paste any link and see if it looks like phishing."],
    ["🧠", "Explainable AI", "See exactly which URL features raised the risk."],
    ["📋", "Bulk scan and alerts", "Scan many links at once and track High risk alerts."],
  ];
  return (
    <ScrollView style={s.root} contentContainerStyle={[w.wrap, { paddingTop: TOP + 24 }]}>
      <StatusBar barStyle="dark-content" />
      <View style={w.logoCircle}><Text style={w.logo}>🛡️</Text></View>
      <Text style={w.title}>PhishGuard</Text>
      <Text style={w.tagline}>AI-Based Phishing Website Detection</Text>
      <Text style={w.sub}>Check links before you click them.</Text>

      {points.map(([icon, head, body]) => (
        <View key={head} style={w.point}>
          <Text style={w.pointIcon}>{icon}</Text>
          <View style={{ flex: 1 }}>
            <Text style={w.pointHead}>{head}</Text>
            <Text style={w.pointBody}>{body}</Text>
          </View>
        </View>
      ))}

      <TouchableOpacity style={w.primary} onPress={onRegister}>
        <Text style={w.primaryText}>Get Started</Text>
      </TouchableOpacity>
      <TouchableOpacity style={w.secondary} onPress={onLogin}>
        <Text style={w.secondaryText}>I already have an account</Text>
      </TouchableOpacity>

     
    </ScrollView>
  );
}

const w = StyleSheet.create({
  wrap: { padding: 24, alignItems: "center", paddingBottom: 40 },
  logoCircle: { width: 96, height: 96, borderRadius: 48, backgroundColor: C.blueSoft, alignItems: "center", justifyContent: "center", marginBottom: 12 },
  logo: { fontSize: 48 },
  title: { color: C.accent, fontSize: 34, fontWeight: "800" },
  tagline: { color: C.pink, fontSize: 15, fontWeight: "700", marginTop: 4 },
  sub: { color: C.muted, marginTop: 6, marginBottom: 22 },
  point: { flexDirection: "row", alignItems: "center", backgroundColor: C.card, borderColor: C.border, borderWidth: 1, borderRadius: 16, padding: 14, marginBottom: 10, width: "100%" },
  pointIcon: { fontSize: 26, marginRight: 14 },
  pointHead: { color: C.text, fontWeight: "700", fontSize: 15 },
  pointBody: { color: C.muted, fontSize: 13, marginTop: 2 },
  primary: { backgroundColor: C.accent, borderRadius: 14, paddingVertical: 15, alignItems: "center", width: "100%", marginTop: 18 },
  primaryText: { color: "#fff", fontWeight: "800", fontSize: 17 },
  secondary: { borderColor: C.pink, borderWidth: 2, borderRadius: 14, paddingVertical: 13, alignItems: "center", width: "100%", marginTop: 12 },
  secondaryText: { color: C.pink, fontWeight: "700", fontSize: 16 },
  footer: { color: C.muted, fontSize: 12, textAlign: "center", marginTop: 26, lineHeight: 18 },
});

/* ---------------- Login / Register ---------------- */
function AuthScreen({ mode, onDone, switchTo, onBack }) {
  const isReg = mode === "register";
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const submit = async () => {
    setError("");
    setBusy(true);
    try {
      const data = await api(isReg ? "/register" : "/login", {
        method: "POST",
        body: isReg ? { name, email, password } : { email, password },
      });
      onDone(data);
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <KeyboardAvoidingView style={s.root} behavior={Platform.OS === "ios" ? "padding" : undefined}>
      <StatusBar barStyle="dark-content" />
      <ScrollView contentContainerStyle={[s.authWrap, { paddingTop: TOP + 30 }]} keyboardShouldPersistTaps="handled">
        <Text style={s.logo}>🛡️</Text>
        <Text style={s.title}>PhishGuard</Text>
        <Text style={s.subtitle}>{isReg ? "Create your account" : "Sign in to check links safely"}</Text>
        <View style={s.card}>
          {isReg && (
            <TextInput style={s.input} placeholder="Full name" placeholderTextColor={C.muted}
              value={name} onChangeText={setName} />
          )}
          <TextInput style={s.input} placeholder="Email" placeholderTextColor={C.muted}
            autoCapitalize="none" keyboardType="email-address" value={email} onChangeText={setEmail} />
          <TextInput style={s.input} placeholder="Password (min 6 characters)" placeholderTextColor={C.muted}
            secureTextEntry value={password} onChangeText={setPassword} />
          {!!error && <Text style={s.error}>{error}</Text>}
          <Btn title={isReg ? "Register" : "Login"} onPress={submit} busy={busy} />
        </View>
        <TouchableOpacity onPress={switchTo}>
          <Text style={s.link}>{isReg ? "Already have an account? Login" : "New here? Create an account"}</Text>
        </TouchableOpacity>
                {onBack && (
          <TouchableOpacity onPress={onBack}>
            <Text style={[s.muted, { marginTop: 16 }]}>← Back to welcome</Text>
          </TouchableOpacity>
        )}
      </ScrollView>
    </KeyboardAvoidingView>
  );
}

/* ---------------- Home ---------------- */
function HomeScreen({ token, name, go, logout }) {
  const [scans, setScans] = useState(null);
  const [alerts, setAlerts] = useState(null);

  useEffect(() => {
    api("/history", { token }).then(setScans).catch(() => setScans([]));
    api("/alerts", { token }).then(setAlerts).catch(() => setAlerts([]));
  }, []);

  const high = scans ? scans.filter((x) => x.risk_level === "High").length : "-";
  const open = alerts ? alerts.filter((x) => x.status === "open").length : "-";
  const tiles = [
    ["check", "🔍 Check a URL"],
    ["bulk", "📋 Bulk scan"],
    ["insights", "📊 Model insights"],
    ["history", "🕘 History"],
    ["alerts", "🚨 Alerts"],
    ["analytics", "📈 Analytics and reports"],
    ["profile", "👤 Profile and settings"],
  ];

  return (
    <ScrollView contentContainerStyle={[s.page, { paddingTop: TOP }]}>
      <Text style={s.hello}>Welcome back,</Text>
      <Text style={s.h1}>{name} 👋</Text>
      <View style={s.statRow}>
        <View style={s.stat}><Text style={s.statNum}>{scans ? scans.length : "-"}</Text><Text style={s.muted}>Scans</Text></View>
        <View style={s.stat}><Text style={[s.statNum, { color: C.high }]}>{high}</Text><Text style={s.muted}>High risk</Text></View>
        <View style={s.stat}><Text style={[s.statNum, { color: C.medium }]}>{open}</Text><Text style={s.muted}>Open alerts</Text></View>
      </View>
      <Text style={s.h2}>What do you want to do?</Text>
      {tiles.map(([key, label]) => (
        <TouchableOpacity key={key} style={s.tile} onPress={() => go(key)}>
          <Text style={s.tileText}>{label}</Text>
        </TouchableOpacity>
      ))}
      <View style={{ height: 12 }} />
      <Btn title="Logout" onPress={logout} secondary />
    </ScrollView>
  );
}

/* ---------------- Check (scanner + features + threat intelligence) ---------------- */
function CheckScreen({ token }) {
  const [url, setUrl] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [out, setOut] = useState(null);
  const [showFeats, setShowFeats] = useState(false);

  const check = async () => {
    setError("");
    setOut(null);
    setShowFeats(false);
    setBusy(true);
    try {
      const body = { url };
      const pred = await api("/predict", { method: "POST", body, token });
      const threat = await api("/threat", { method: "POST", body, token }).catch(() => null);
      const feats = await api("/features", { method: "POST", body, token }).catch(() => null);
      setOut({ pred, threat, feats });
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  const pred = out && out.pred;
  const pct = pred ? Math.round(pred.phishing_probability * 100) : 0;
  const col = pred ? riskColor(pred.risk_level) : C.accent;
  const t = out && out.threat;

  return (
    <ScrollView contentContainerStyle={[s.page, { paddingTop: TOP }]} keyboardShouldPersistTaps="handled">
      <Text style={s.h1}>Check a website</Text>
      <View style={s.card}>
        <TextInput style={s.input} placeholder="Paste a URL here" placeholderTextColor={C.muted}
          autoCapitalize="none" autoCorrect={false} value={url} onChangeText={setUrl} />
        <Btn title="Check URL" onPress={check} busy={busy} />
        {!!error && <Text style={s.error}>{error}</Text>}
      </View>

      {pred && (
        <>
          <View style={[s.card, { borderColor: col }]}>
            <View style={[s.badge, { backgroundColor: col }]}>
              <Text style={s.badgeText}>{pred.risk_level.toUpperCase()} RISK</Text>
            </View>
            <Text style={[s.score, { color: col }]}>{pct}%</Text>
            <Text style={s.muted}>chance this is phishing</Text>
            <View style={s.barBg}><View style={[s.barFill, { width: `${pct}%`, backgroundColor: col }]} /></View>

            <Text style={s.h2}>Why this result (SHAP)</Text>
            {pred.reasons.map((r, i) => (
              <View key={i} style={s.row}>
                <Text style={s.rowText}>{r.feature}</Text>
                <Text style={{ color: r.direction === "raises risk" ? C.high : C.low, fontWeight: "600" }}>
                  {r.direction === "raises risk" ? "▲ raises" : "▼ lowers"}
                </Text>
              </View>
            ))}

            <Text style={s.h2}>What to do</Text>
            {ADVICE[pred.risk_level].map((x, i) => <Text key={i} style={s.advice}>• {x}</Text>)}
          </View>

          <View style={s.card}>
            <Text style={s.h2b}>Threat intelligence</Text>
            {!t || !t.feed_available ? (
              <Text style={s.muted}>The OpenPhish list is not available right now.</Text>
            ) : t.listed ? (
              <Text style={{ color: C.high, fontWeight: "700" }}>⚠️ Found in the OpenPhish list ({t.match})</Text>
            ) : (
              <Text style={s.advice}>Not found in the OpenPhish list of {t.feed_size} known phishing URLs. Not being listed does not prove a site is safe.</Text>
            )}
          </View>

          {out.feats && (
            <View style={s.card}>
              <TouchableOpacity onPress={() => setShowFeats(!showFeats)}>
                <Text style={s.h2b}>Feature analysis (27 features) {showFeats ? "▲" : "▼"}</Text>
              </TouchableOpacity>
              {showFeats && Object.entries(out.feats).map(([k, v]) => (
                <View key={k} style={s.row}>
                  <Text style={s.rowText}>{k}</Text>
                  <Text style={s.rowText}>{typeof v === "number" ? Number(v.toFixed(3)) : String(v)}</Text>
                </View>
              ))}
            </View>
          )}
        </>
      )}
    </ScrollView>
  );
}

/* ---------------- Bulk scan ---------------- */
function BulkScreen({ token }) {
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [res, setRes] = useState(null);

  const run = async () => {
    setError("");
    setRes(null);
    setBusy(true);
    try {
      const urls = text.split("\n").map((x) => x.trim()).filter(Boolean);
      setRes(await api("/bulk", { method: "POST", body: { urls }, token }));
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <ScrollView contentContainerStyle={[s.page, { paddingTop: TOP }]} keyboardShouldPersistTaps="handled">
      <Text style={s.h1}>Bulk scan</Text>
      <View style={s.card}>
        <Text style={s.muted}>Paste one URL per line (up to 50).</Text>
        <TextInput style={[s.input, { height: 140, textAlignVertical: "top", marginTop: 10 }]} multiline
          placeholder={"http://example.com/login\nhttps://www.google.com"} placeholderTextColor={C.muted}
          autoCapitalize="none" autoCorrect={false} value={text} onChangeText={setText} />
        <Btn title="Scan all" onPress={run} busy={busy} />
        {!!error && <Text style={s.error}>{error}</Text>}
      </View>

      {res && (
        <>
          <View style={s.statRow}>
            {["High", "Medium", "Low"].map((k) => (
              <View key={k} style={s.stat}>
                <Text style={[s.statNum, { color: riskColor(k) }]}>{res.summary[k]}</Text>
                <Text style={s.muted}>{k}</Text>
              </View>
            ))}
          </View>
          {res.results.map((r, i) => (
            <View key={i} style={[s.card, { flexDirection: "row", alignItems: "center" }]}>
              <View style={[s.dot, { backgroundColor: riskColor(r.risk_level) }]} />
              <View style={{ flex: 1 }}>
                <Text style={s.rowText} numberOfLines={2}>{r.url}</Text>
                <Text style={s.muted}>{r.risk_level} · {Math.round(r.score * 100)}%</Text>
              </View>
            </View>
          ))}
        </>
      )}
    </ScrollView>
  );
}

/* ---------------- Insights (model comparison + plots) ---------------- */
const FIGS = [
  ["roc_curve.png", "ROC curves"],
  ["confusion_matrix_xgboost.png", "Confusion matrix: XGBoost"],
  ["confusion_matrix_randomforest.png", "Confusion matrix: Random Forest"],
  ["shap_summary_xgboost.png", "SHAP summary: XGBoost"],
  ["feature_importance_rf.png", "Feature importance: Random Forest"],
];

function InsightsScreen({ token }) {
  const [models, setModels] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    api("/models", { token }).then((d) => setModels(d.models)).catch((e) => setError(e.message));
  }, []);

  return (
    <ScrollView contentContainerStyle={[s.page, { paddingTop: TOP }]}>
      <Text style={s.h1}>Model insights</Text>
      {!!error && <Text style={s.error}>{error}</Text>}
      {!models && !error && <ActivityIndicator color={C.accent} />}
      {models && (
        <View style={s.card}>
          <Text style={s.h2b}>Model comparison (test set, %)</Text>
          {models.map((m, i) => (
            <View key={i} style={{ marginBottom: 12 }}>
              <Text style={s.rowText}>{m.name}</Text>
              <Text style={s.muted}>Acc {m.accuracy} · Prec {m.precision} · Recall {m.recall} · F1 {m.f1}</Text>
            </View>
          ))}
        </View>
      )}
      {FIGS.map(([file, caption]) => (
        <View key={file} style={s.card}>
          <Text style={s.h2b}>{caption}</Text>
          <Image source={{ uri: `${API}/figures/${file}` }} style={{ width: "100%", height: 260 }} resizeMode="contain" />
        </View>
      ))}
    </ScrollView>
  );
}

/* ---------------- History ---------------- */
function HistoryScreen({ token }) {
  const [items, setItems] = useState(null);
  const [error, setError] = useState("");
  useEffect(() => { api("/history", { token }).then(setItems).catch((e) => setError(e.message)); }, []);

  return (
    <ScrollView contentContainerStyle={[s.page, { paddingTop: TOP }]}>
      <Text style={s.h1}>Scan history</Text>
      {!!error && <Text style={s.error}>{error}</Text>}
      {items === null && !error && <ActivityIndicator color={C.accent} />}
      {items && items.length === 0 && <Text style={s.muted}>No scans yet.</Text>}
      {items && items.map((it, i) => (
        <View key={i} style={[s.card, { flexDirection: "row", alignItems: "center" }]}>
          <View style={[s.dot, { backgroundColor: riskColor(it.risk_level) }]} />
          <View style={{ flex: 1 }}>
            <Text style={s.rowText} numberOfLines={2}>{it.url}</Text>
            <Text style={s.muted}>{it.risk_level} · {Math.round(it.score * 100)}% · {it.created_at}</Text>
          </View>
        </View>
      ))}
    </ScrollView>
  );
}

/* ---------------- Alerts ---------------- */
function AlertsScreen({ token }) {
  const [items, setItems] = useState(null);
  const [error, setError] = useState("");
  const [filter, setFilter] = useState("open");
  const load = () => api("/alerts", { token }).then(setItems).catch((e) => setError(e.message));
  useEffect(() => { load(); }, []);

  const toggle = async (a) => {
    setError("");
    try {
      await api(`/alerts/${a.id}/status`, {
        method: "POST", token,
        body: { status: a.status === "open" ? "closed" : "open" },
      });
      await load();
    } catch (e) { setError(e.message); }
  };

  const count = (k) => (items ? items.filter((a) => a.status === k).length : 0);
  const shown = items ? items.filter((a) => a.status === filter) : null;

  return (
    <ScrollView contentContainerStyle={[s.page, { paddingTop: TOP }]}>
      <Text style={s.h1}>Alerts</Text>
      <Text style={s.muted}>Every High risk scan creates an alert. Close it once you have dealt with it.</Text>
      <View style={{ flexDirection: "row", gap: 10, marginTop: 14, marginBottom: 14 }}>
        {["open", "closed"].map((k) => (
          <TouchableOpacity key={k} onPress={() => setFilter(k)}
            style={{ paddingVertical: 8, paddingHorizontal: 16, borderRadius: 20, borderWidth: 1,
              borderColor: filter === k ? C.accent : C.border,
              backgroundColor: filter === k ? C.accent : C.card }}>
            <Text style={{ color: filter === k ? "#fff" : C.muted, fontWeight: "700" }}>
              {k === "open" ? "Open" : "Closed"} ({count(k)})
            </Text>
          </TouchableOpacity>
        ))}
      </View>
      {!!error && <Text style={s.error}>{error}</Text>}
      {items === null && !error && <ActivityIndicator color={C.accent} />}
      {shown && shown.length === 0 && <Text style={s.muted}>No {filter} alerts.</Text>}
      {shown && shown.map((a) => (
        <View key={a.id} style={s.card}>
          <Text style={s.rowText} numberOfLines={2}>{a.url}</Text>
          <Text style={s.muted}>{Math.round(a.score * 100)}% · {a.created_at}</Text>
          <View style={{ flexDirection: "row", alignItems: "center", marginTop: 10 }}>
            <Text style={{ color: a.status === "open" ? C.high : C.low, fontWeight: "700", flex: 1 }}>
              {a.status.toUpperCase()}
            </Text>
            <TouchableOpacity onPress={() => toggle(a)}>
              <Text style={s.link}>{a.status === "open" ? "Close alert" : "Reopen"}</Text>
            </TouchableOpacity>
          </View>
        </View>
      ))}
    </ScrollView>
  );
}

/* ---------------- Analytics (visible to every user) ---------------- */
function AnalyticsScreen({ token }) {
  const [d, setD] = useState(null);
  const [error, setError] = useState("");
  useEffect(() => { api("/analytics", { token }).then(setD).catch((e) => setError(e.message)); }, []);
  const total = d ? Math.max(d.total_scans, 1) : 1;

  return (
    <ScrollView contentContainerStyle={[s.page, { paddingTop: TOP }]}>
      <Text style={s.h1}>Analytics and reports</Text>
      {!!error && <Text style={s.error}>{error}</Text>}
      {!d && !error && <ActivityIndicator color={C.accent} />}
      {d && (
        <>
          <View style={s.statRow}>
            <View style={s.stat}><Text style={s.statNum}>{d.users}</Text><Text style={s.muted}>Users</Text></View>
            <View style={s.stat}><Text style={s.statNum}>{d.total_scans}</Text><Text style={s.muted}>All scans</Text></View>
            <View style={s.stat}><Text style={[s.statNum, { color: C.accent }]}>{d.my_scans}</Text><Text style={s.muted}>My scans</Text></View>
          </View>

          <View style={s.card}>
            <Text style={s.h2b}>Scans by risk level (all users)</Text>
            {["High", "Medium", "Low"].map((k) => {
              const n = d.by_risk[k] || 0;
              return (
                <View key={k} style={{ marginBottom: 10 }}>
                  <Text style={s.rowText}>{k}: {n} ({Math.round((n / total) * 100)}%)</Text>
                  <View style={s.barBg}>
                    <View style={[s.barFill, { width: `${Math.round((n / total) * 100)}%`, backgroundColor: riskColor(k) }]} />
                  </View>
                </View>
              );
            })}
          </View>

          <View style={s.card}>
            <Text style={s.h2b}>Scans per day (last 7 days)</Text>
            {d.per_day.length === 0 && <Text style={s.muted}>No data yet.</Text>}
            {d.per_day.map((r) => (
              <View key={r.day} style={s.row}>
                <Text style={s.rowText}>{r.day}</Text>
                <Text style={s.rowText}>{r.c}</Text>
              </View>
            ))}
          </View>

          <View style={s.card}>
            <Text style={s.h2b}>My recent High risk URLs</Text>
            <Text style={s.muted}>Open alerts: {d.my_open_alerts}</Text>
            {d.my_recent_high.length === 0 && <Text style={s.muted}>None yet.</Text>}
            {d.my_recent_high.map((r, i) => (
              <Text key={i} style={s.advice} numberOfLines={2}>• {r.url} ({Math.round(r.score * 100)}%)</Text>
            ))}
          </View>
        </>
      )}
    </ScrollView>
  );
}
/* ---------------- Profile and settings ---------------- */
const p = StyleSheet.create({
  head: { alignItems: "center", marginBottom: 18 },
  avatar: { width: 88, height: 88, borderRadius: 44, backgroundColor: C.accent, alignItems: "center", justifyContent: "center", marginBottom: 10 },
  avatarText: { color: "#fff", fontSize: 38, fontWeight: "800" },
  name: { color: C.text, fontSize: 22, fontWeight: "800" },
  email: { color: C.muted, marginTop: 2 },
  okText: { color: C.low, fontWeight: "700", marginBottom: 12 },
  dangerBtn: { borderColor: C.high, borderWidth: 2, borderRadius: 12, padding: 13, alignItems: "center", marginTop: 10 },
  dangerText: { color: C.high, fontWeight: "700", fontSize: 15 },
});

function ProfileScreen({ token, session, onName, logout }) {
  const [me, setMe] = useState(null);
  const [name, setName] = useState(session.name);
  const [oldPw, setOldPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [msg, setMsg] = useState({ type: "", text: "" });
  const [busy, setBusy] = useState("");

  const load = () => api("/me", { token }).then(setMe).catch((e) => setMsg({ type: "err", text: e.message }));
  useEffect(() => { load(); }, []);

  const run = async (key, fn, okText) => {
    setMsg({ type: "", text: "" });
    setBusy(key);
    try {
      await fn();
      setMsg({ type: "ok", text: okText });
    } catch (e) {
      setMsg({ type: "err", text: e.message });
    } finally {
      setBusy("");
    }
  };

  const saveName = () => run("name", async () => {
    const d = await api("/me/name", { method: "POST", token, body: { name } });
    onName(d.name);
    await load();
  }, "Name updated");

  const savePw = () => run("pw", async () => {
    await api("/me/password", { method: "POST", token, body: { old_password: oldPw, new_password: newPw } });
    setOldPw("");
    setNewPw("");
  }, "Password changed");

  const clearAll = () => Alert.alert(
    "Clear history",
    "This deletes all your scans and alerts. Continue?",
    [
      { text: "Cancel", style: "cancel" },
      { text: "Clear", style: "destructive",
        onPress: () => run("clear", async () => {
          await api("/me/clear-history", { method: "POST", token });
          await load();
        }, "History cleared") },
    ]
  );

  const deleteAcc = () => Alert.alert(
    "Delete account",
    "This permanently deletes your account and all your data.",
    [
      { text: "Cancel", style: "cancel" },
      { text: "Delete", style: "destructive",
        onPress: async () => {
          try {
            await api("/me/delete", { method: "POST", token });
            logout();
          } catch (e) {
            setMsg({ type: "err", text: e.message });
          }
        } },
    ]
  );

  const initial = (session.name || "?").trim().charAt(0).toUpperCase();

  return (
    <ScrollView contentContainerStyle={[s.page, { paddingTop: TOP }]} keyboardShouldPersistTaps="handled">
      <View style={p.head}>
        <View style={p.avatar}><Text style={p.avatarText}>{initial}</Text></View>
        <Text style={p.name}>{session.name}</Text>
        <Text style={p.email}>{me ? me.email : " "}</Text>
      </View>

      <View style={s.statRow}>
        <View style={s.stat}><Text style={s.statNum}>{me ? me.scans : "-"}</Text><Text style={s.muted}>Scans</Text></View>
        <View style={s.stat}><Text style={[s.statNum, { color: C.high }]}>{me ? me.high : "-"}</Text><Text style={s.muted}>High risk</Text></View>
        <View style={s.stat}><Text style={[s.statNum, { color: C.pink }]}>{me ? me.open_alerts : "-"}</Text><Text style={s.muted}>Open alerts</Text></View>
      </View>

      {!!msg.text && <Text style={msg.type === "ok" ? p.okText : s.error}>{msg.text}</Text>}

      <View style={s.card}>
        <Text style={s.h2b}>Edit name</Text>
        <TextInput style={s.input} value={name} onChangeText={setName}
          placeholder="Your name" placeholderTextColor={C.muted} />
        <Btn title="Save name" onPress={saveName} busy={busy === "name"} />
      </View>

      <View style={s.card}>
        <Text style={s.h2b}>Change password</Text>
        <TextInput style={s.input} value={oldPw} onChangeText={setOldPw} secureTextEntry
          placeholder="Current password" placeholderTextColor={C.muted} />
        <TextInput style={s.input} value={newPw} onChangeText={setNewPw} secureTextEntry
          placeholder="New password (min 6 characters)" placeholderTextColor={C.muted} />
        <Btn title="Change password" onPress={savePw} busy={busy === "pw"} secondary />
      </View>

      <View style={s.card}>
        <Text style={s.h2b}>Settings</Text>
        <TouchableOpacity style={p.dangerBtn} onPress={clearAll}>
          <Text style={p.dangerText}>Clear my scan history</Text>
        </TouchableOpacity>
        <TouchableOpacity style={p.dangerBtn} onPress={deleteAcc}>
          <Text style={p.dangerText}>Delete my account</Text>
        </TouchableOpacity>
        <View style={{ height: 12 }} />
        <Btn title="Logout" onPress={logout} secondary />
      </View>

      <View style={s.card}>
        <Text style={s.h2b}>About</Text>
        <View style={s.row}><Text style={s.rowText}>App version</Text><Text style={s.rowText}>1.0.0</Text></View>
        <View style={s.row}><Text style={s.rowText}>Detection model</Text><Text style={s.rowText}>XGBoost, 27 features</Text></View>
        <View style={s.row}><Text style={s.rowText}>Explanations</Text><Text style={s.rowText}>SHAP</Text></View>
      </View>
    </ScrollView>
  );
}

/* ---------------- App shell ---------------- */
export default function App() {
   const [screen, setScreen] = useState("welcome");
  const [session, setSession] = useState(null);
  const [tab, setTab] = useState("home");

  const onAuth = (d) => { setSession(d); setTab("home"); };
  const logout = () => { setSession(null); setScreen("login"); };
  if (!session) {
    if (screen === "welcome") {
      return (
        <WelcomeScreen
          onLogin={() => setScreen("login")}
          onRegister={() => setScreen("register")}
        />
      );
    }
    return (
      <AuthScreen
        key={screen}
        mode={screen}
        onDone={onAuth}
        switchTo={() => setScreen(screen === "login" ? "register" : "login")}
        onBack={() => setScreen("welcome")}
      />
    );
  }

  const token = session.token;
  const bar = [["home", "🏠 Home"], ["check", "🔍 Check"], ["history", "🕘 History"], ["alerts", "🚨 Alerts"], ["profile", "👤 Profile"]];

  return (
    <View style={s.root}>
      <StatusBar barStyle="dark-content" />
      {tab === "home" && <HomeScreen token={token} name={session.name} go={setTab} logout={logout} />}
      {tab === "check" && <CheckScreen token={token} />}
      {tab === "bulk" && <BulkScreen token={token} />}
      {tab === "insights" && <InsightsScreen token={token} />}
      {tab === "history" && <HistoryScreen token={token} />}
      {tab === "alerts" && <AlertsScreen token={token} />}
      {tab === "analytics" && <AnalyticsScreen token={token} />}
      {tab === "profile" && (
        <ProfileScreen
          token={token}
          session={session}
          onName={(n) => setSession({ ...session, name: n })}
          logout={logout}
        />
      )}
      <View style={s.tabBar}>
        {bar.map(([k, label]) => (
          <TouchableOpacity key={k} style={s.tab} onPress={() => setTab(k)}>
            <Text style={[s.tabText, tab === k && s.tabActive]}>{label}</Text>
          </TouchableOpacity>
        ))}
      </View>
    </View>
  );
}

const s = StyleSheet.create({
  root: { flex: 1, backgroundColor: C.bg },
  authWrap: { padding: 24, alignItems: "center" },
  logo: { fontSize: 56 },
  title: { color: C.accent, fontSize: 32, fontWeight: "800", marginTop: 4 },
  subtitle: { color: C.pink, marginBottom: 20, marginTop: 4, fontWeight: "600" },
  page: { padding: 20, paddingBottom: 40 },
  hello: { color: C.muted, fontSize: 15 },
  h1: { color: C.text, fontSize: 26, fontWeight: "800", marginBottom: 14, marginTop: 4 },
  h2: { color: C.pink, fontSize: 16, fontWeight: "700", marginTop: 18, marginBottom: 8 },
  h2b: { color: C.accent, fontSize: 16, fontWeight: "700", marginBottom: 10 },
  card: {
    backgroundColor: C.card, borderColor: C.border, borderWidth: 1, borderRadius: 18,
    padding: 16, marginBottom: 16, width: "100%",
    shadowColor: "#3B5BFF", shadowOpacity: 0.08, shadowRadius: 10,
    shadowOffset: { width: 0, height: 4 }, elevation: 3,
  },
  input: { backgroundColor: C.bg, color: C.text, borderColor: C.border, borderWidth: 1, borderRadius: 12, padding: 14, marginBottom: 12, fontSize: 15 },
  btn: { backgroundColor: C.accent, borderRadius: 12, padding: 14, alignItems: "center" },
  btnSecondary: { backgroundColor: C.pink },
  btnText: { color: "#fff", fontWeight: "700", fontSize: 16 },
  link: { color: C.accent, fontSize: 15, fontWeight: "600" },
  error: { color: C.high, marginBottom: 10, marginTop: 4 },
  badge: { alignSelf: "flex-start", borderRadius: 20, paddingHorizontal: 12, paddingVertical: 5 },
  badgeText: { color: "#fff", fontWeight: "800", fontSize: 12 },
  score: { fontSize: 52, fontWeight: "800", marginTop: 8 },
  muted: { color: C.muted, fontSize: 13 },
  barBg: { height: 10, backgroundColor: C.blueSoft, borderRadius: 5, marginTop: 6, overflow: "hidden" },
  barFill: { height: 10, borderRadius: 5 },
  row: { flexDirection: "row", justifyContent: "space-between", paddingVertical: 6, borderBottomColor: C.border, borderBottomWidth: 1 },
  rowText: { color: C.text, flex: 1, paddingRight: 8, fontSize: 14 },
  advice: { color: C.text, marginBottom: 6, fontSize: 14, lineHeight: 20 },
  dot: { width: 12, height: 12, borderRadius: 6, marginRight: 12 },
  statRow: { flexDirection: "row", gap: 10, marginBottom: 16 },
  stat: { flex: 1, backgroundColor: C.card, borderColor: C.border, borderWidth: 1, borderRadius: 16, padding: 14, alignItems: "center" },
  statNum: { color: C.accent, fontSize: 26, fontWeight: "800" },
  tile: { backgroundColor: C.card, borderColor: C.border, borderWidth: 1, borderLeftWidth: 5, borderLeftColor: C.pink, borderRadius: 14, padding: 16, marginBottom: 10 },
  tileText: { color: C.text, fontSize: 16, fontWeight: "600" },
  tabBar: { flexDirection: "row", backgroundColor: C.card, borderTopColor: C.border, borderTopWidth: 1, paddingBottom: Platform.OS === "ios" ? 24 : 10, paddingTop: 10 },
  tab: { flex: 1, alignItems: "center" },
  tabText: { color: C.muted, fontSize: 12, fontWeight: "600" },
  tabActive: { color: C.accent },
});