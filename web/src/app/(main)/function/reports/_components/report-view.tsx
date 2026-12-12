"use client";

import type { Finding, Report } from "@/lib/types";

const NAVY = "#1C2E4A";
const TABLE_HEAD_BG = "#2C3E50";

const SEVERITY_COLORS: Record<string, string> = {
  critical: "#1a1a1a",
  high: "#C0392B",
  medium: "#E67E22",
  low: "#27AE60",
};

function titleCase(s: string): string {
  const t = (s ?? "").trim().toLowerCase();
  return t ? t.charAt(0).toUpperCase() + t.slice(1) : "";
}

function findingTitle(f: Finding): string {
  return (f.name ?? "").trim() || f.vulnclass || "Uncategorized";
}

function nonEmpty(s?: string): boolean {
  return !!s && s.trim() !== "";
}

const thClass = "border border-neutral-300 px-3 py-2 text-left font-semibold text-white";
const tdClass = "border border-neutral-300 px-3 py-2 align-top";

export function ReportView({ report, findings }: { report: Report; findings: Finding[] }) {
  const target = report.target_name.trim() || report.title;
  const date = report.report_date ?? new Date().toISOString().slice(0, 10);
  const scopeLines = report.scope_urls
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean);

  return (
    <div className="report-print mx-auto max-w-4xl bg-white p-6 text-neutral-900 shadow-sm sm:p-10">
      <h1 className="text-2xl font-bold" style={{ color: NAVY }}>
        Web Application Penetration Test Report
      </h1>
      <h2 className="mt-1 text-xl font-semibold" style={{ color: NAVY }}>
        {target}
      </h2>

      <div className="mt-4 space-y-1 text-sm">
        <p>
          <strong>Date:</strong> {date}
        </p>
        {nonEmpty(report.tester_name) || nonEmpty(report.tester_email) ? (
          <p>
            <strong>Tester:</strong> {report.tester_name.trim()}
            {nonEmpty(report.tester_email) ? ` (${report.tester_email.trim()})` : ""}
          </p>
        ) : null}
        {nonEmpty(report.client_name) ? (
          <p>
            <strong>Client:</strong> {report.client_name.trim()}
          </p>
        ) : null}
        {scopeLines.length > 0 ? (
          <div>
            <p>
              <strong>Scope:</strong>
            </p>
            {scopeLines.map((line, i) => (
              <p key={i}>{line}</p>
            ))}
          </div>
        ) : null}
        {nonEmpty(report.auth_note) ? (
          <p>
            <strong>HTTP Basic Auth:</strong> {report.auth_note.trim()}
          </p>
        ) : null}
        {nonEmpty(report.methodology) ? (
          <p>
            <strong>Methodology:</strong> {report.methodology.trim()}
          </p>
        ) : null}
      </div>

      <hr className="my-6" />

      <h2 className="text-lg font-bold" style={{ color: NAVY }}>
        1. Summary
      </h2>
      {nonEmpty(report.planning_text) ? (
        <>
          <h3 className="mt-4 font-semibold" style={{ color: NAVY }}>
            Planning
          </h3>
          <p className="mt-2 whitespace-pre-wrap text-sm">{report.planning_text.trim()}</p>
        </>
      ) : null}
      {nonEmpty(report.execution_text) ? (
        <>
          <h3 className="mt-4 font-semibold" style={{ color: NAVY }}>
            Execution
          </h3>
          <p className="mt-2 whitespace-pre-wrap text-sm">{report.execution_text.trim()}</p>
        </>
      ) : null}
      {nonEmpty(report.reporting_text) ? (
        <>
          <h3 className="mt-4 font-semibold" style={{ color: NAVY }}>
            Reporting
          </h3>
          <p className="mt-2 whitespace-pre-wrap text-sm">{report.reporting_text.trim()}</p>
        </>
      ) : null}

      <h3 className="mt-4 font-semibold" style={{ color: NAVY }}>
        Findings Summary
      </h3>
      <table className="mt-2 w-full border-collapse text-sm">
        <thead>
          <tr style={{ backgroundColor: TABLE_HEAD_BG }}>
            <th className={thClass}>#</th>
            <th className={thClass}>OWASP Category</th>
            <th className={thClass}>Finding</th>
            <th className={thClass}>Severity</th>
          </tr>
        </thead>
        <tbody>
          {findings.map((f, i) => (
            <tr key={f.id}>
              <td className={tdClass}>3.{i + 1}</td>
              <td className={tdClass}>{f.vulnclass}</td>
              <td className={tdClass}>{findingTitle(f)}</td>
              <td className={tdClass}>
                <span style={{ color: SEVERITY_COLORS[f.severity] ?? undefined }} className="font-semibold">
                  {titleCase(f.severity)}
                </span>
              </td>
            </tr>
          ))}
        </tbody>
      </table>

      <hr className="my-6" />

      <h2 className="text-lg font-bold" style={{ color: NAVY }}>
        2. Risk Handling Recommendations
      </h2>
      <table className="mt-2 w-full border-collapse text-sm">
        <thead>
          <tr style={{ backgroundColor: TABLE_HEAD_BG }}>
            <th className={thClass}>Risk impact</th>
            <th className={thClass}>Description</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td className={tdClass}>
              <strong>Critical</strong>
            </td>
            <td className={tdClass}>
              It is recommended to take immediate mitigating actions or limit the possibility of vulnerability
              exploitation.
            </td>
          </tr>
          <tr>
            <td className={tdClass}>
              <strong>High</strong>
            </td>
            <td className={tdClass}>It is recommended to take mitigating actions as soon as possible.</td>
          </tr>
          <tr>
            <td className={tdClass}>
              <strong>Medium</strong>
            </td>
            <td className={tdClass}>
              The mitigating actions should be taken after eliminating the vulnerabilities with critical and high risk
              impact.
            </td>
          </tr>
          <tr>
            <td className={tdClass}>
              <strong>Low</strong>
            </td>
            <td className={tdClass}>
              The mitigating actions should be taken after eliminating the vulnerabilities with critical, high, and
              medium risk impact.
            </td>
          </tr>
        </tbody>
      </table>
      <p className="mt-2 text-sm">The decision whether to take mitigating actions should be made by the client.</p>

      <hr className="my-6" />

      <h2 className="text-lg font-bold" style={{ color: NAVY }}>
        3. Vulnerabilities
      </h2>
      {findings.map((f, i) => (
        <div key={f.id} className="mt-6">
          {i > 0 ? <hr className="mb-6" /> : null}
          <h3 className="font-semibold" style={{ color: NAVY }}>
            3.{i + 1}. {findingTitle(f)}
          </h3>
          <table className="mt-2 w-full border-collapse text-sm">
            <thead>
              <tr style={{ backgroundColor: TABLE_HEAD_BG }}>
                <th className={thClass}>Risk impact</th>
                <th className={thClass}>
                  <span style={{ color: SEVERITY_COLORS[f.severity] ?? "#fff" }}>{titleCase(f.severity)}</span>
                </th>
                <th className={thClass}>CVSS</th>
                <th className={thClass}>{f.cvss_score ?? "—"}</th>
                <th className={thClass}>ASVS</th>
                <th className={thClass}>{nonEmpty(f.asvs) ? f.asvs : "—"}</th>
              </tr>
            </thead>
            <tbody>
              {nonEmpty(f.exploitation_conditions) ? (
                <tr>
                  <td className={tdClass}>
                    <strong>Exploitation conditions</strong>
                  </td>
                  <td className={tdClass} colSpan={5}>
                    {f.exploitation_conditions}
                  </td>
                </tr>
              ) : null}
              {nonEmpty(f.exploitation_results) ? (
                <tr>
                  <td className={tdClass}>
                    <strong>Exploitation results</strong>
                  </td>
                  <td className={tdClass} colSpan={5}>
                    {f.exploitation_results}
                  </td>
                </tr>
              ) : null}
              {nonEmpty(f.refs) ? (
                <tr>
                  <td className={tdClass}>
                    <strong>References</strong>
                  </td>
                  <td className={tdClass} colSpan={5}>
                    {f.refs}
                  </td>
                </tr>
              ) : null}
              {nonEmpty(f.remediation) ? (
                <tr>
                  <td className={tdClass}>
                    <strong>Remediation</strong>
                  </td>
                  <td className={tdClass} colSpan={5}>
                    {f.remediation}
                  </td>
                </tr>
              ) : null}
            </tbody>
          </table>
          {nonEmpty(f.summary) ? (
            <>
              <p className="mt-3 text-sm font-semibold">Vulnerability description:</p>
              <p className="mt-1 whitespace-pre-wrap text-sm">{f.summary.trim()}</p>
            </>
          ) : null}
          {nonEmpty(f.report) || nonEmpty(f.evidence) ? (
            <>
              <p className="mt-3 text-sm font-semibold">Test case:</p>
              <p className="mt-1 whitespace-pre-wrap text-sm">{(f.report ?? "").trim() || (f.evidence ?? "").trim()}</p>
            </>
          ) : null}
        </div>
      ))}

      {nonEmpty(report.additional_notes) ? (
        <>
          <hr className="my-6" />
          <h2 className="text-lg font-bold" style={{ color: NAVY }}>
            4. Additional Notes
          </h2>
          <ul className="mt-2 list-disc space-y-1 pl-5 text-sm">
            {report.additional_notes
              .split("\n")
              .map((l) => l.trim())
              .filter(Boolean)
              .map((line, i) => (
                <li key={i}>{line.startsWith("-") ? line.slice(1).trim() : line}</li>
              ))}
          </ul>
        </>
      ) : null}

      <hr className="my-6" />
      <h2 className="text-lg font-bold" style={{ color: NAVY }}>
        5. Remediation Priority
      </h2>
      <table className="mt-2 w-full border-collapse text-sm">
        <thead>
          <tr style={{ backgroundColor: TABLE_HEAD_BG }}>
            <th className={thClass}>Priority</th>
            <th className={thClass}>Finding</th>
            <th className={thClass}>Action</th>
          </tr>
        </thead>
        <tbody>
          {findings.map((f, i) => {
            const sev = (f.severity ?? "").toLowerCase();
            const priority = sev === "critical" ? "Immediate" : sev === "high" ? "This sprint" : "Next sprint";
            const firstLine = nonEmpty(f.remediation)
              ? (f.remediation ?? "").trim().split("\n")[0].trim().slice(0, 120)
              : "";
            return (
              <tr key={f.id}>
                <td className={tdClass}>{priority}</td>
                <td className={tdClass}>
                  3.{i + 1}. {findingTitle(f)}
                </td>
                <td className={tdClass}>{firstLine || findingTitle(f)}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
