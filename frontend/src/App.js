(function () {
  const { useState, useEffect, useRef, createElement: h } = React;

  window.App = function App() {
    const [session, setSession] = useState(null);
    const [username, setUsername] = useState("");
    const [password, setPassword] = useState("");
    const [loginError, setLoginError] = useState("");
    const [cfg, setCfg] = useState(null);
    const [scan, setScan] = useState(null);
    const [findings, setFindings] = useState([]);
    const [assessments, setAssessments] = useState({});
    const [compare, setCompare] = useState(null);
    const [version, setVersion] = useState(0);
    const [resetKey, setResetKey] = useState(0);
    const [notice, setNotice] = useState(null);
    const timer = useRef(null);

    async function login(e) {
      e.preventDefault();
      try {
        const res = await api("/api/login", { method: "POST", body: JSON.stringify({ username, password }) });
        api.setToken(res.token);
        setSession({ customer: res.customer });
        setLoginError("");
      } catch (err) { setLoginError(err.message); }
    }
    function signOut() { api.setToken(null); setSession(null); setPassword(""); }

    const refreshAssess = () => api("/api/assessments").then((r) => setAssessments(r.assessments)).catch(() => {});
    useEffect(() => {
      if (!session) return;
      api("/api/config").then(setCfg);
      api("/api/findings").then((r) => { if (r.findings.length) { setFindings(r.findings); setScan({ state: "done", progress: null, log: [], findings: r.findings }); } });
      refreshAssess();
    }, [session]);

    async function startScan() {
      setNotice(null);
      await api("/api/scan/start", { method: "POST", body: "{}" });
      setCompare(null);
      clearInterval(timer.current);
      timer.current = setInterval(async () => {
        const s = await api("/api/scan/status");
        setScan(s);
        if (s.state !== "running") {
          clearInterval(timer.current);
          if (s.state === "done") {
            setFindings(s.findings);
            setCompare(await api("/api/scan/compare"));
            refreshAssess();
          }
        }
      }, 250);
    }
    async function reset() {
      try {
        await api("/api/reset", { method: "POST", body: "{}" });
        clearInterval(timer.current);
        setScan(null); setFindings([]); setCompare(null); setAssessments({}); setVersion((v) => v + 1); setResetKey((k) => k + 1);
        setNotice({ ok: true, text: "Demo reset: legacy/ restored, scan results and records cleared." });
      } catch (e) {
        setNotice({ ok: false, text: "Reset failed: " + e.message });
      }
    }
    const ctx = { cfg, scan, startScan, findings, assessments, refreshAssess, compare, version, bump: () => setVersion((v) => v + 1) };

    if (!session) {
      return h("div", null,
        h("h1", null, "Payment Portal"),
        h("p", null, "Sign in with a demonstration account."),
        h("form", { onSubmit: login },
          h("p", null, "Username: ", h("input", { value: username, onChange: (e) => setUsername(e.target.value) })),
          h("p", null, "Password: ", h("input", { type: "password", value: password, onChange: (e) => setPassword(e.target.value) })),
          h("button", { type: "submit" }, "Sign in")),
        loginError && h("p", { className: "bad" }, loginError));
    }
    return h("div", null,
      h("h1", null, "Payment Portal"),
      h("h2", null, "Demo 1: Interpreting a Codebase Scan"),
      h("p", null, "Signed-in reviewer: ", h("b", null, session.customer), " ", h("button", { onClick: signOut }, "Sign out"), h("button", { onClick: reset }, "Reset Demo"),
        notice && h("span", { className: notice.ok ? "ok" : "bad" }, " " + notice.text)),
      h(Demo1, { ctx, key: resetKey }),
      h("p", { className: "notice" }, "Training notice: all names, accounts and values in this application are fictional. No real data is used."));
  };
})();
