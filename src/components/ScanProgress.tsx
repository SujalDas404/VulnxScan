import { useEffect, useState } from "react";
import { Loader2 } from "lucide-react";

interface ScanProgressProps {
  target: string;
  onComplete: () => void;
}

const scanSteps = [
  "Resolving target hostname...",
  "Initiating TCP SYN scan...",
  "Scanning common ports (1-1024)...",
  "Detecting service versions...",
  "Mapping attack vectors...",
  "Calculating risk assessment...",
  "Generating report...",
];

const ScanProgress = ({ target, onComplete }: ScanProgressProps) => {
  const [currentStep, setCurrentStep] = useState(0);
  const [progress, setProgress] = useState(0);
  const [ticks, setTicks] = useState(0);
  const [liveLines, setLiveLines] = useState<string[]>([]);

  useEffect(() => {
    const stepInterval = setInterval(() => {
      setCurrentStep((prev) => {
        if (prev >= scanSteps.length - 1) {
          clearInterval(stepInterval);
          setTimeout(onComplete, 600);
          return prev;
        }
        return prev + 1;
      });
    }, 600);

    const progressInterval = setInterval(() => {
      setProgress((prev) => {
        if (prev >= 100) {
          clearInterval(progressInterval);
          return 100;
        }
        return prev + 2;
      });
    }, 80);

    const ticker = setInterval(() => {
      setTicks((prev) => prev + 1);
    }, 220);

    return () => {
      clearInterval(stepInterval);
      clearInterval(progressInterval);
      clearInterval(ticker);
    };
  }, [onComplete]);

  useEffect(() => {
    const seed = (currentStep + 1) * 117 + ticks * 13;
    const hex = ((seed * 7919) % 65535).toString(16).padStart(4, "0");
    const thread = ((seed * 97) % 4096).toString(16).padStart(3, "0");
    const line = `[${String(ticks).padStart(3, "0")}] thread:${thread} signature:0x${hex}`;
    setLiveLines((prev) => [line, ...prev].slice(0, 6));
  }, [ticks, currentStep]);

  return (
    <div className="max-w-2xl mx-auto px-4 py-12">
      <div className="terminal-panel rounded-xl p-8">
        <div className="flex items-center gap-3 mb-6">
          <Loader2 className="w-5 h-5 text-primary animate-spin" />
          <span className="text-primary font-mono text-sm text-glow tracking-wider">
            ACTIVE RECON :: {target}
          </span>
          <span className="ml-auto text-[10px] text-accent font-mono">SESSION LIVE</span>
        </div>

        <div className="relative h-2 bg-secondary rounded-full mb-4 overflow-hidden">
          <div
            className="absolute inset-y-0 left-0 bg-primary rounded-full transition-all duration-200"
            style={{ width: `${progress}%` }}
          />
          <div className="absolute inset-0 animate-scan-line bg-gradient-to-b from-transparent via-primary/40 to-transparent" />
        </div>

        <div className="mb-8 flex items-center justify-between font-mono text-[10px] text-muted-foreground">
          <span>packet stream: encrypted</span>
          <span>{progress}% complete</span>
        </div>

        <div className="font-mono text-xs space-y-1.5 border border-primary/20 rounded-lg p-4 bg-black/20">
          {scanSteps.slice(0, currentStep + 1).map((step, i) => (
            <div
              key={i}
              className="flex items-center gap-2 animate-fade-in-up"
              style={{ animationDelay: `${i * 0.1}s` }}
            >
              <span className="text-accent">$</span>
              <span className={i <= currentStep - 1 ? "text-muted-foreground" : "text-foreground"}>
                {step}
              </span>
              {i <= currentStep - 1 && (
                <span className="text-accent ml-auto">[OK]</span>
              )}
            </div>
          ))}
        </div>

        <div className="mt-4 rounded-lg border border-accent/20 bg-black/30 p-4">
          <div className="mb-2 flex items-center justify-between">
            <p className="font-mono text-[10px] text-accent uppercase tracking-widest">Live Wiretap</p>
            <div className="flex gap-1.5">
              {[0, 1, 2, 3, 4].map((n) => (
                <span
                  key={n}
                  className="block w-1 rounded-sm bg-accent/60 animate-pulse"
                  style={{ height: `${8 + ((ticks + n) % 5) * 4}px`, animationDelay: `${n * 120}ms` }}
                />
              ))}
            </div>
          </div>
          <div className="space-y-1 font-mono text-[11px] text-muted-foreground">
            {liveLines.map((line, idx) => (
              <p key={`${line}-${idx}`} className="animate-fade-in-up" style={{ animationDuration: "220ms" }}>
                <span className="text-primary mr-1">&gt;</span>
                {line}
              </p>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};

export default ScanProgress;
