import { useState } from "react";
import { Shield, Search, AlertTriangle } from "lucide-react";

interface ScannerInputProps {
  onScan: (target: string) => void;
  isScanning: boolean;
}

const ipv4Regex =
  /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

const domainRegex =
  /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/i;

const isValidTarget = (value: string) => {
  const raw = value.trim();
  if (!raw) return false;
  if (ipv4Regex.test(raw)) return true;

  try {
    const withScheme = raw.includes("://") ? raw : `http://${raw}`;
    const parsed = new URL(withScheme);
    const host = (parsed.hostname || "").trim().toLowerCase();
    if (!host) return false;
    return ipv4Regex.test(host) || domainRegex.test(host);
  } catch {
    return false;
  }
};

const ScannerInput = ({ onScan, isScanning }: ScannerInputProps) => {
  const [target, setTarget] = useState("");
  const [error, setError] = useState<string | null>(null);
  const statusStats = [
    { label: "Ports Scanned", value: "65,535" },
    { label: "CVEs Checked", value: "212K+" },
    { label: "Risk Engine", value: "ACTIVE" },
  ];

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const value = target.trim();

    if (!value) return;

    if (!isValidTarget(value)) {
      setError("Invalid target. Enter a valid IPv4, domain, or URL.");
      return;
    }

    setError(null);
    onScan(value);
  };

  return (
    <section className="relative flex min-h-[calc(100vh-84px)] items-center py-12 md:py-16">
      <div className="scan-radar absolute left-1/2 top-1/2 h-[38rem] w-[38rem] -translate-x-1/2 -translate-y-1/2 rounded-full opacity-40" />

      <div className="relative w-full rounded-[28px] border border-white/10 bg-white/5 p-6 shadow-[0_0_45px_rgba(34,211,238,0.2)] backdrop-blur-xl md:p-10 lg:p-14 animate-fade-in-up">
        <div className="absolute inset-0 rounded-[28px] bg-[linear-gradient(135deg,rgba(34,211,238,0.08),transparent_35%,rgba(20,184,166,0.07))] pointer-events-none" />
        <div className="scanline-sweep absolute inset-x-8 top-0 h-20 rounded-full blur-md" />

        <div className="relative text-center">
          <div className="mb-8 inline-flex items-center justify-center gap-4">
            <div className="rounded-2xl border border-cyan-300/40 bg-cyan-300/10 p-4 shadow-[0_0_30px_rgba(34,211,238,0.35)]">
              <Shield className="h-10 w-10 text-cyan-300" />
            </div>
            <h1 className="text-5xl font-extrabold tracking-tight text-white md:text-7xl">
              <span className="text-white">Vulnerability </span>
              <span className="bg-gradient-to-r from-cyan-400 to-teal-400 bg-clip-text text-transparent">
                VulnScanner
              </span>
            </h1>
          </div>

          <p className="mx-auto mb-2 max-w-3xl text-lg text-gray-400 md:text-xl">
            Real-time network reconnaissance with CVE correlation and risk intelligence.
          </p>
          <p className="mx-auto mb-10 max-w-2xl font-mono text-sm text-gray-400/70">
            Offensive-grade visibility. Defensive-grade decision speed.
          </p>

          <form onSubmit={handleSubmit} className="mx-auto w-full max-w-5xl">
            <div className="relative group">
              <div className="absolute -inset-[1px] rounded-2xl bg-gradient-to-r from-cyan-400/40 via-teal-300/25 to-cyan-400/40 opacity-0 blur-sm transition-opacity duration-300 group-hover:opacity-100 group-focus-within:opacity-100" />

              <div className="relative flex flex-col gap-3 rounded-2xl border border-white/10 bg-slate-950/65 p-3 transition-all duration-300 focus-within:border-cyan-300/70 focus-within:shadow-[0_0_28px_rgba(34,211,238,0.4)] md:flex-row md:items-center">
                <div className="flex flex-1 items-center rounded-xl border border-white/5 bg-black/30 px-4">
                  <Search className="h-5 w-5 shrink-0 text-cyan-200/70" />
                  <input
                    type="text"
                    value={target}
                    onChange={(e) => {
                      setTarget(e.target.value);
                      if (error) setError(null);
                    }}
                    placeholder="Enter IPv4, domain, or URL (e.g., 8.8.8.8, scanme.nmap.org, https://example.com/login)"
                    className="h-16 w-full bg-transparent px-4 text-base text-slate-100 placeholder:text-slate-400/60 focus:outline-none md:h-20 md:text-lg"
                    disabled={isScanning}
                  />
                </div>

                <button
                  type="submit"
                  disabled={isScanning || !target.trim()}
                  className="h-16 rounded-2xl bg-gradient-to-r from-cyan-400 to-teal-400 px-7 text-sm font-semibold text-slate-950 transition-all duration-300 hover:-translate-y-0.5 hover:scale-[1.02] hover:shadow-[0_0_30px_rgba(45,212,191,0.55)] disabled:cursor-not-allowed disabled:opacity-50 md:h-20 md:px-10 md:text-base"
                >
                  {isScanning ? "Scanning..." : "Launch Deep Scan"}
                </button>
              </div>
            </div>
          </form>

          {error && (
            <p className="mt-3 font-mono text-xs text-red-400">{error}</p>
          )}

          <div className="mt-9 grid gap-3 text-left sm:grid-cols-3">
            {statusStats.map((stat) => (
              <div
                key={stat.label}
                className="rounded-2xl border border-cyan-300/20 bg-slate-950/40 px-4 py-3 backdrop-blur-lg"
              >
                <p className="font-mono text-[11px] uppercase tracking-[0.2em] text-cyan-100/55">
                  {stat.label}
                </p>
                <p className="mt-1 text-lg font-semibold text-cyan-100">{stat.value}</p>
              </div>
            ))}
          </div>

          <div className="mt-7 flex items-center justify-center gap-2 font-mono text-xs text-cyan-100/50">
            <AlertTriangle className="h-3.5 w-3.5" />
            <span>For authorized security testing and educational use only.</span>
          </div>
        </div>
      </div>
    </section>
  );
};

export default ScannerInput;
