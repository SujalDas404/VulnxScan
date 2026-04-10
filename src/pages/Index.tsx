import { useState, useCallback, useEffect } from "react";
import ScannerInput from "@/components/ScannerInput";
import ScanProgress from "@/components/ScanProgress";
import PortTable from "@/components/PortTable";
import RiskOverview from "@/components/RiskOverview";
import type { ScanResult } from "@/lib/scan-data";
import { Download, RotateCcw, Shield } from "lucide-react";

type Phase = "input" | "scanning" | "results";

const Index = () => {
  const [phase, setPhase] = useState<Phase>("input");
  const [target, setTarget] = useState("");
  const [results, setResults] = useState<ScanResult[] | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const [uiDone, setUiDone] = useState(false);
  const [backendDone, setBackendDone] = useState(false);

  const runScan = useCallback(async (t: string) => {
    try {
      const apiBase = (import.meta.env.VITE_API_BASE_URL || "").replace(/\/$/, "");
      const res = await fetch(`${apiBase}/api/scan`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ target: t }),
      });

      const data = await res.json().catch(() => null);

      if (!res.ok) {
        throw new Error(data?.error || "Scan failed. Please try again.");
      }

      setResults(data?.results ?? []);
      setScanError(null);
    } catch (err: any) {
      console.error(err);
      setResults(null);
      setScanError(err?.message || "Scan failed. Please try again.");
    } finally {
      setBackendDone(true);
    }
  }, []);

  const handleScan = (t: string) => {
    setTarget(t);
    setResults(null);
    setScanError(null);
    setUiDone(false);
    setBackendDone(false);
    setPhase("scanning");
    void runScan(t);
  };

  const handleComplete = useCallback(() => {
    setUiDone(true);
  }, []);

  useEffect(() => {
    if (phase === "scanning" && uiDone && backendDone) {
      setPhase("results");
    }
  }, [phase, uiDone, backendDone]);

  const handleReset = () => {
    setPhase("input");
    setTarget("");
    setResults(null);
    setScanError(null);
    setUiDone(false);
    setBackendDone(false);
  };

  const exportPdfReport = useCallback(() => {
    if (!results || results.length === 0) return;
    window.print();
  }, [results]);

  return (
    <div className="relative min-h-screen overflow-hidden cyber-dashboard-bg text-foreground">
      <div className="absolute inset-0 pointer-events-none particle-field opacity-70 print:hidden" />
      <div className="absolute inset-x-0 top-0 h-80 bg-[radial-gradient(circle_at_top,rgba(34,211,238,0.18),transparent_60%)] pointer-events-none print:hidden" />

      <header className="sticky top-0 z-50 border-b border-white/10 bg-slate-950/30 backdrop-blur-xl print:hidden">
        <div className="mx-auto flex w-full max-w-[1500px] items-center justify-between px-6 py-4 md:px-12 lg:px-24">
          <div className="flex items-center gap-2">
            <Shield className="h-5 w-5 text-cyan-300" />
            <span className="text-sm font-semibold tracking-wide text-white">VulnScanner</span>
            <span className="ml-2 font-mono text-xs text-cyan-200/70">v1.0</span>
          </div>
          {phase === "results" && (
            <button
              onClick={handleReset}
              className="flex items-center gap-2 rounded-xl border border-cyan-300/30 bg-cyan-400/5 px-3 py-2 font-mono text-xs text-cyan-200/80 transition-all duration-300 hover:-translate-y-0.5 hover:border-cyan-200/60 hover:text-cyan-100"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              New Scan
            </button>
          )}
        </div>
      </header>

      <main className="relative z-10 mx-auto w-full max-w-[1500px] px-6 md:px-12 lg:px-24 print:hidden">
        {phase === "input" && <ScannerInput onScan={handleScan} isScanning={false} />}

        {phase === "scanning" && (
          <div className="py-12">
            <ScanProgress target={target} onComplete={handleComplete} />
          </div>
        )}

        {phase === "results" && (
          <div className="py-10 animate-fade-in-up">
            {scanError ? (
              <p className="text-center text-sm font-mono text-destructive">
                {scanError}
              </p>
            ) : results && results.length > 0 ? (
              <>
                <div className="flex flex-col gap-6 lg:flex-row">
                  <div className="shrink-0 lg:w-80">
                    <RiskOverview results={results} target={target} />
                  </div>
                  <div className="min-w-0 flex-1">
                    <div className="mb-3 flex justify-end">
                      <button
                        onClick={exportPdfReport}
                        className="flex items-center gap-2 rounded-xl border border-cyan-300/30 bg-cyan-400/5 px-3 py-2 font-mono text-xs text-cyan-200/80 transition-all duration-300 hover:-translate-y-0.5 hover:border-cyan-200/60 hover:text-cyan-100"
                      >
                        <Download className="h-3.5 w-3.5" />
                        Export PDF
                      </button>
                    </div>
                    <PortTable results={results} />
                  </div>
                </div>

                <p className="mt-8 text-center font-mono text-xs text-cyan-100/40">
                  Real scan via InternetDB and HackerTarget (no API key required).
                </p>
              </>
            ) : (
              <p className="text-center text-sm font-mono text-muted-foreground">
                No open ports detected on this target.
              </p>
            )}
          </div>
        )}
      </main>

      {phase === "results" && results && results.length > 0 && (
        <section className="hidden print:block print:bg-white print:text-black print:p-8">
          <h1 className="text-2xl font-bold mb-2">VulnScanner Security Report</h1>
          <p className="text-sm mb-1"><strong>Target:</strong> {target}</p>
          <p className="text-sm mb-1"><strong>Generated:</strong> {new Date().toLocaleString()}</p>
          <p className="text-sm mb-6"><strong>Open Ports:</strong> {results.length}</p>

          <h2 className="text-lg font-semibold mb-3">Scan Findings</h2>
          <div className="space-y-4">
            {results.map((result) => (
              <article key={`print-${result.port}`} className="border border-gray-300 rounded-md p-3 break-inside-avoid">
                <h3 className="font-semibold mb-1">
                  Port {result.port} - {result.service}
                </h3>
                <p className="text-sm mb-1"><strong>Version:</strong> {result.version || "Unknown"}</p>
                <p className="text-sm mb-1"><strong>Risk:</strong> {result.risk.toUpperCase()}</p>
                <p className="text-sm mb-1"><strong>Possible Attacks:</strong> {result.attack}</p>
                <p className="text-sm mb-2"><strong>Recommendation:</strong> {result.recommendation}</p>
                <h4 className="font-medium mb-1">CVE Details</h4>
                {result.cves && result.cves.length > 0 ? (
                  <ul className="list-disc pl-5 space-y-1 text-sm">
                    {result.cves.map((cve) => (
                      <li key={`print-${result.port}-${cve.id}`}>
                        <strong>{cve.id}</strong> ({cve.severity.toUpperCase()}) - {cve.description} [{cve.reference}]
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-sm">No CVE details available for this service.</p>
                )}
              </article>
            ))}
          </div>
        </section>
      )}
    </div>
  );
};

export default Index;
