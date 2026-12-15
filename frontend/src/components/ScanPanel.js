(function () {
  const { useEffect, useRef, createElement: h } = React;

  window.ScanPanel = function ScanPanel({ scan, onStart, label }) {
    const logRef = useRef(null);
    useEffect(() => { if (logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight; }, [scan && scan.log && scan.log.length]);
    const p = scan && scan.progress;
    const running = scan && scan.state === "running";
    const pct = p ? Math.round((p.step / p.total) * 100) : 0;
    return h("div", null,
      h("button", { onClick: onStart, disabled: running }, running ? "Scanning..." : label || "Run Static Analysis Scan"),
      scan && scan.state !== "idle" && h("div", null,
        h("p", { className: "mono" }, running && p && p.rule
          ? "Scanning " + p.file + "  (file " + p.file_index + " of " + p.file_count + ")  rule " + p.rule + "  -  " + p.rule_name
          : scan.state === "done" ? "Scan complete." : scan.state === "error" ? "Scan failed." : "Starting..."),
        h("progress", { className: "bar", max: 100, value: scan.state === "done" ? 100 : pct }),
        h("span", null, "  " + (scan.state === "done" ? 100 : pct) + "%   findings so far: " + (p ? p.found : 0)),
        h("div", { className: "log", ref: logRef }, (scan.log || []).join("\n") || " ")),
      scan && scan.state === "done" && h("p", { className: "status" },
        "Scan complete: " + scan.findings.length + " findings across " + (p ? p.file_count : "") + " files, " + (p ? p.total : "") + " checks. No filters applied."));
  };
})();
