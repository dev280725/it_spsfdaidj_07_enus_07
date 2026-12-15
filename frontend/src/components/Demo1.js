(function () {
  const { useState, useEffect, createElement: h } = React;

  function FindingEvidence({ finding, version }) {
    const [trace, setTrace] = useState(null);
    const [probe, setProbe] = useState(null);
    const [error, setError] = useState("");
    const [view, setView] = useState(null);
    useEffect(() => {
      setTrace(null); setProbe(null); setView(null); setError("");
      api("/api/trace?finding=" + finding.id).then((r) => setTrace(r.steps)).catch(() => {});
    }, [finding.id, version]);
    async function runProbe() {
      try { setError(""); setProbe(await api("/api/probe", { method: "POST", body: JSON.stringify({ finding: finding.id }) })); }
      catch (e) { setError(e.message); }
    }
    const file = view ? view.file : finding.file;
    const highlight = view ? [view.line, view.line] : [finding.line, finding.end_line];
    return h("div", null,
      h("h3", null, finding.id + ": " + finding.title),
      h("table", { className: "plain" }, h("tbody", null,
        h("tr", null, h("td", { className: "gray" }, "Rule"), h("td", null, finding.rule + "   " + finding.cwe)),
        h("tr", null, h("td", { className: "gray" }, "Severity"), h("td", null, h(Severity, { value: finding.severity }))),
        h("tr", null, h("td", { className: "gray" }, "Location"), h("td", { className: "mono" }, finding.file + ":" + finding.line + "  in  " + finding.function + "()")),
        h("tr", null, h("td", { className: "gray" }, "Scanner says"), h("td", null, finding.message)))),
      h("div", { className: "cols" },
        h("div", null, h(CodeViewer, { file, highlight, version, height: 330 })),
        h("div", null,
          h("div", { className: "label" }, "Workflow: how a request reaches this code (click a step to open it)"),
          h(TraceView, { steps: trace, onOpen: (f, l) => setView({ file: f, line: l }) }),
          view && h("button", { onClick: () => setView(null) }, "Back to flagged line"),
          h("div", { className: "label" }, "Behavior"),
          finding.probe ? h("button", { onClick: runProbe }, "Run Behavior Probe") : h("p", { className: "gray" }, "No probe for this finding."),
          error && h("p", { className: "bad" }, error),
          h(ProbeResult, { result: probe }))));
  }

  function AssessForm({ finding, saved, owasp, onSaved }) {
    const [cls, setCls] = useState("");
    const [cat, setCat] = useState("");
    const [note, setNote] = useState("");
    const [msg, setMsg] = useState("");
    useEffect(() => {
      setCls(saved ? saved.classification : ""); setCat(saved ? saved.owasp : ""); setNote(saved ? saved.note : ""); setMsg("");
    }, [finding.id, !!saved]);
    async function save() {
      await api("/api/assess", { method: "POST", body: JSON.stringify({ finding: finding.id, classification: cls, owasp: cat, note }) });
      setMsg("Recorded"); onSaved();
    }
    return h("div", { className: "box" },
      h("div", { className: "label" }, "Record your assessment of " + finding.id),
      h("label", null, h("input", { type: "radio", name: "cls", checked: cls === "true_positive", onChange: () => setCls("true_positive") }), " True positive   "),
      h("label", null, h("input", { type: "radio", name: "cls", checked: cls === "false_positive", onChange: () => setCls("false_positive") }), " False positive"),
      h("p", null, "OWASP Top 10:2025 category (true positives): ", h(OwaspSelect, { options: owasp, value: cat, onChange: setCat })),
      h("div", { className: "label" }, "Evidence from the code"),
      h("textarea", { rows: 3, value: note, placeholder: "Which lines and what behavior support this classification?", onChange: (e) => setNote(e.target.value) }),
      h("button", { onClick: save, disabled: !cls }, "Record Assessment"), msg && h("span", { className: "ok" }, msg));
  }

  function AssessmentCard({ a, finding }) {
    return h("div", { className: "box" },
      h("div", null, h("b", null, a.finding_id + "  " + a.function + "()"), "   " + a.rule + "   " + a.file + ":" + a.line),
      h("div", { className: "label" }, "Scanner claim"), h("div", null, finding ? finding.message : ""),
      h("div", { className: "label" }, "Evidence in the code"), h("div", null, a.note || "(none recorded)"),
      h("div", { className: "label" }, "Behavior observed"), h("div", null, a.behavior_evidence || "(probe not run)"),
      h("div", { className: "label" }, "Verdict"),
      h("div", { className: a.classification === "true_positive" ? "bad" : "ok" },
        a.classification === "true_positive" ? "True positive" + (a.owasp ? "  -  " + a.owasp : "") : "False positive"));
  }

  window.FindingEvidence = FindingEvidence;
  window.AssessmentCard = AssessmentCard;

  window.Demo1 = function Demo1({ ctx }) {
    const { cfg, scan, startScan, findings, assessments, refreshAssess, version } = ctx;
    const [file, setFile] = useState("legacy/orders.py");
    const [groupBy, setGroupBy] = useState("file");
    const [selected, setSelected] = useState(null);
    const finding = findings.find((f) => f.id === selected);
    const list = Object.values(assessments);
    const tps = list.filter((a) => a.classification === "true_positive");
    const fps = list.filter((a) => a.classification === "false_positive");
    const byId = (id) => findings.find((f) => f.id === id);
    const done = scan && scan.state === "done" && findings.length > 0;

    return h("div", null,
      h("section", null,
        h("h2", null, "1. Prepare"),
        h("p", null, "The codebase under review is ", h("span", { className: "mono" }, "legacy/"), ". Choose a file to read it."),
        cfg && h("div", null, cfg.files.map((f) => h("span", { key: f, className: "chip" + (f === file ? " on" : ""), onClick: () => setFile(f) }, f.replace("legacy/", "")))),
        h(CodeViewer, { file, version, height: 300 }),
        cfg && h("div", { className: "cols" },
          h("div", null, h("div", { className: "label" }, "Scan configuration (scanner/scan_config.json)"),
            h("pre", { className: "out" }, JSON.stringify(cfg.config, null, 2))),
          h("div", null, h("div", { className: "label" }, "Rules enabled"),
            h("table", { className: "grid" },
              h("thead", null, h("tr", null, ["Rule", "Checks for", "CWE", "Severity"].map((c) => h("th", { key: c }, c)))),
              h("tbody", null, cfg.rules.map((r) => h("tr", { key: r.id },
                h("td", null, r.id), h("td", null, r.name), h("td", null, r.cwe), h("td", null, h(Severity, { value: r.severity }))))))))),

      h("section", null,
        h("h2", null, "2. Execute"),
        h(ScanPanel, { scan, onStart: startScan })),

      done && h("section", null,
        h("h2", null, "3. Examine"),
        h("p", null, "Every finding the scanner produced, with nothing filtered, suppressed or labeled. Group by: ",
          ["file", "rule", "severity"].map((g) => h("span", { key: g, className: "chip" + (groupBy === g ? " on" : ""), onClick: () => setGroupBy(g) }, g))),
        h(FindingsTable, { findings, selectedId: selected, onSelect: setSelected, groupBy, assessments }),
        h("p", { className: "gray" }, "Within a group, findings are listed by line number. Severity is the scanner's rating for the rule, not a judgement about this code.")),

      done && finding && h("section", null,
        h("h2", null, "4 and 5. Verify against the code"),
        h(FindingEvidence, { finding, version }),
        h(AssessForm, { finding, saved: assessments[finding.key], owasp: cfg ? cfg.owasp : [], onSaved: refreshAssess })),

      done && h("section", null,
        h("h2", null, "6. Compare"),
        tps.length && fps.length ? h("div", { className: "cols" },
          h("div", null, h("h3", null, "Recorded as true positive"), tps.map((a) => h(AssessmentCard, { key: a.finding_id, a, finding: byId(a.finding_id) }))),
          h("div", null, h("h3", null, "Recorded as false positive"), fps.map((a) => h(AssessmentCard, { key: a.finding_id, a, finding: byId(a.finding_id) }))))
          : h("p", { className: "gray" }, "Record at least one true positive and one false positive to compare them side by side.")),

      done && h("section", null,
        h("h2", null, "7. Conclude: assessment record"),
        list.length ? h("table", { className: "grid" },
          h("thead", null, h("tr", null, ["Finding", "Location", "Rule", "Assessment", "OWASP", "Evidence"].map((c) => h("th", { key: c }, c)))),
          h("tbody", null, list.map((a) => h("tr", { key: a.finding_id },
            h("td", null, a.finding_id), h("td", { className: "mono" }, a.file + ":" + a.line + " " + a.function + "()"), h("td", null, a.rule),
            h("td", { className: a.classification === "true_positive" ? "bad" : "ok" }, a.classification === "true_positive" ? "True positive" : "False positive"),
            h("td", null, a.owasp || "-"), h("td", null, a.note || "-")))))
          : h("p", { className: "gray" }, "No assessments recorded yet."),
        h("p", { className: "gray" }, "Saved to records/review_record.json. The scanner's label alone never decides: each row above cites code and behavior.")));
  };
})();
