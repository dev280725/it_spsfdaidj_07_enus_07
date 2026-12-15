(function () {
  const { useState, useEffect, useRef, createElement: h } = React;

  function CodeViewer({ file, highlight, version, height }) {
    const [lines, setLines] = useState([]);
    const [error, setError] = useState("");
    const box = useRef(null);
    useEffect(() => {
      let live = true;
      api("/api/file?path=" + encodeURIComponent(file))
        .then((r) => { if (live) { setLines(r.lines); setError(""); } })
        .catch((e) => { if (live) setError(e.message); });
      return () => { live = false; };
    }, [file, version]);
    useEffect(() => {
      if (!box.current || !highlight) return;
      const row = box.current.querySelector(".hl");
      if (row) box.current.scrollTop = Math.max(0, row.offsetTop - 70);
    }, [lines, file, highlight && highlight[0]]);
    if (error) return h("p", { className: "bad" }, error);
    const on = (n) => highlight && n >= highlight[0] && n <= highlight[1];
    return h("div", null,
      h("div", { className: "label" }, file),
      h("div", { className: "code", ref: box, style: { maxHeight: height || 300 } },
        lines.map((t, i) => h("div", { key: i, className: "cl" + (on(i + 1) ? " hl" : "") },
          h("span", { className: "ln" }, i + 1), h("span", { className: "tx" }, t || " ")))));
  }

  function DiffView({ diff }) {
    if (!diff) return null;
    return h("div", { className: "code diff", style: { maxHeight: 360 } },
      diff.split("\n").map((t, i) => {
        const cls = t.startsWith("@@") ? "hunk" : t.startsWith("+") && !t.startsWith("+++") ? "add" : t.startsWith("-") && !t.startsWith("---") ? "del" : "";
        return h("div", { key: i, className: "cl " + cls }, h("span", { className: "tx" }, t || " "));
      }));
  }

  function ProbeResult({ result }) {
    if (!result) return null;
    return h("div", null,
      h("table", { className: "grid" },
        h("thead", null, h("tr", null, h("th", null, "Input"), h("th", null, "What the code did"))),
        h("tbody", null, result.steps.map((s, i) => h("tr", { key: i },
          h("td", null, s.label), h("td", { className: "mono", style: { whiteSpace: "pre-wrap", wordBreak: "break-all" } }, s.result))))),
      h("p", null, h("b", null, "Observed: "), result.summary));
  }

  function TraceView({ steps, onOpen }) {
    if (!steps) return null;
    return h("ol", { style: { margin: "4px 0", paddingLeft: 22 } }, steps.map((s, i) => h("li", { key: i },
      h("a", { href: "#", onClick: (e) => { e.preventDefault(); onOpen && onOpen(s.file, s.call_line); } },
        s.file + " : " + s.function + "()"),
      i < steps.length - 1 ? h("span", { className: "gray" }, "  calls the next step at line " + s.call_line)
                           : h("span", { className: "gray" }, "  flagged line " + s.call_line))));
  }

  function Severity({ value }) { return h("span", { className: "sev-" + value }, value); }

  function FindingsTable({ findings, selectedId, onSelect, assessments, groupBy }) {
    const keyOf = (f) => groupBy === "rule" ? f.rule + "  " + f.title : groupBy === "severity" ? f.severity : f.file;
    const sorted = findings.slice().sort((a, b) => {
      const order = { HIGH: 0, MEDIUM: 1, LOW: 2 };
      if (groupBy === "severity") return order[a.severity] - order[b.severity] || a.file.localeCompare(b.file) || a.line - b.line;
      return keyOf(a).localeCompare(keyOf(b)) || a.line - b.line;
    });
    const rows = [];
    let last = null;
    sorted.forEach((f) => {
      if (keyOf(f) !== last) { last = keyOf(f); rows.push(h("tr", { key: "g" + last, className: "grp" }, h("td", { colSpan: 6 }, last))); }
      const a = assessments && assessments[f.key];
      rows.push(h("tr", { key: f.id, className: "pick" + (f.id === selectedId ? " sel" : ""), onClick: () => onSelect(f.id) },
        h("td", null, f.id), h("td", null, h(Severity, { value: f.severity })), h("td", null, f.rule),
        h("td", { className: "mono" }, f.file + ":" + f.line), h("td", { className: "mono" }, f.function + "()"),
        h("td", null, f.message)));
    });
    return h("table", { className: "grid" },
      h("thead", null, h("tr", null, ["ID", "Severity", "Rule", "Location", "Function", "Scanner message"].map((c) => h("th", { key: c }, c)))),
      h("tbody", null, rows));
  }

  function OwaspSelect({ options, value, onChange }) {
    return h("select", { value, onChange: (e) => onChange(e.target.value) },
      h("option", { value: "" }, "Select a category"), (options || []).map((o) => h("option", { key: o, value: o }, o)));
  }

  function CopyBox({ text }) {
    const [copied, setCopied] = useState(false);
    function copy() {
      const done = () => { setCopied(true); setTimeout(() => setCopied(false), 1500); };
      if (navigator.clipboard) navigator.clipboard.writeText(text).then(done, done); else done();
    }
    return h("div", null,
      h("pre", { className: "out", style: { maxHeight: 220, overflow: "auto" } }, text),
      h("button", { onClick: copy }, "Copy prompt"), copied && h("span", { className: "ok" }, "Copied"));
  }

  Object.assign(window, { CodeViewer, DiffView, ProbeResult, TraceView, Severity, FindingsTable, OwaspSelect, CopyBox });
})();
