# Course 7 Demo 1: Interpreting a Codebase Scan
Topic ID `it_spsfdaidj_07_enus_07`. Objective: interpret static analysis findings and tell true positives from false positives using evidence from the actual code.

## Run
```
cd course7-demo1
python server.py
```
Open http://127.0.0.1:8004, sign in, click **Reset Demo**.

## Mock login details
| Username | Password |
|---|---|
| `demo_customer_1` | `demo-pass-1` |
| `demo_customer_2` | `demo-pass-2` |

Mock in-memory accounts only. Not real authentication.

## Layout
| Path | Role |
|---|---|
| `legacy/` | The codebase under review (read-only during this demo). |
| `scanner/scan.py`, `scan_config.json` | Stand-in static analyzer and its configuration. |
| `harness/probe.py`, `review.py` | Behavior probes and the workflow trace. |
| `reference/legacy/` | Pristine copy used by **Reset Demo**. |
| `records/review_record.json` | Created at run time: your recorded assessments. |
| `frontend/` | Plain React UI. |

## The codebase: six planted vulnerabilities (and two decoys)
| ID | Finding | Where | Scanner rule | OWASP Top 10:2025 |
|---|---|---|---|---|
| F-01 | Sensitive data in logs (password) | `audit.py` `log_login_attempt` | LOGSENS-001 | A09 Security Logging and Alerting Failures |
| F-02 | Log injection (unescaped user field) | `audit.py` `log_search` | LOGINJ-001 | A09 Security Logging and Alerting Failures |
| F-03 | **Decoy (false positive)**: log line mentions "password", logs a constant | `audit.py` `log_policy_check` | LOGSENS-001 | n/a |
| F-04 | Fail-open authorization (catch-all returns True) | `auth.py` `is_authorized` | FAILOPEN-001 | A10 Mishandling of Exceptional Conditions |
| F-05 | Missing object-level authorization (IDOR) | `orders.py` `get_order` | IDOR-001 | A01 Broken Access Control |
| F-06 | SQL injection by string concatenation | `orders.py` `find_orders_by_status` | SQLI-001 | A05 Injection |
| F-07 | **Decoy (false positive)**: SQL built from an allowlisted column | `orders.py` `list_orders` | SQLI-001 | n/a |
| F-08 | Reflected XSS (unencoded output) | `views.py` `render_search_page` | XSS-001 | A05 Injection |

An unfiltered scan reports exactly these 8 findings, numbered F-01 to F-08 in file and line order.

## Flow (matches the requirement)
1. **Prepare.** Show the files in `legacy/` and the scan configuration (no exclusions, no threshold, no suppressions).
2. **Execute.** **Run Static Analysis Scan**: live progress to "Scan complete: 8 findings".
3. **Examine.** The full unfiltered list; group by file, rule or severity.
4. **True positive: F-06.** Highlighted line 12 concatenates `status` into SQL; workflow trace from `filter_orders`; probe returns another customer's orders. Record: true positive, A05 Injection.
5. **False positive: F-07.** Same rule; the concatenated `column` comes from the fixed `SORT_COLUMNS` dictionary and the value stays bound; probe shows the payload is ignored. Record: false positive.
6. **Compare.** Side-by-side evidence cards.
7. **Conclude.** The assessment table and `records/review_record.json`; scanner labels alone are not evidence.

The full narration is in `Demo1_Script.docx`.

## Notes
- The scanner is a training stand-in (Python `ast` rules) because real scanners are native programs that cannot be installed offline. It reads current files only and uses fixed patterns, not data-flow analysis; that is why it flags the two decoys.
- Behavior probes run in a fresh Python process against the current `legacy/`.
- **Reset Demo** restores `legacy/` from `reference/legacy/` and clears scans and records. It is refused while a scan is running.
- `SCAN_STEP_DELAY` (seconds, default 0.2) controls how fast the progress display runs, e.g. `SCAN_STEP_DELAY=0.4 python server.py`.
- Python 3 standard library only; React loads from cdnjs, so the browser needs internet. No npm or pip.
- All names, accounts and values are fictional.
