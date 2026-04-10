import "dotenv/config";
import dns from "dns/promises";
import express from "express";
import cors from "cors";
import axios from "axios";

// Simple helper to validate targets on the server side as well.
const ipv4Regex =
  /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const domainRegex =
  /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/i;

function parseTarget(value) {
  const raw = (value || "").trim();
  if (!raw) return null;

  if (ipv4Regex.test(raw)) {
    return { raw, host: raw, isIp: true };
  }

  try {
    const withScheme = raw.includes("://") ? raw : `http://${raw}`;
    const parsed = new URL(withScheme);
    const host = parsed.hostname?.trim().toLowerCase();
    if (!host) return null;

    if (ipv4Regex.test(host)) {
      return { raw, host, isIp: true };
    }

    if (domainRegex.test(host)) {
      return { raw, host, isIp: false };
    }
  } catch {
    return null;
  }

  return null;
}

const app = express();
const PORT = process.env.PORT || 3001;

console.log("[Scanner] Running with no-key providers: InternetDB + HackerTarget.");

// Port-to-finding mapping for InternetDB/HackerTarget results
const PORT_FINDINGS = {
  21: { service: "FTP", risk: "critical", attack: "Anonymous login, credential theft", recommendation: "Use SFTP, restrict access" },
  22: { service: "SSH", risk: "medium", attack: "Brute force, key exploitation", recommendation: "Use key-based auth, disable root login" },
  23: { service: "Telnet", risk: "critical", attack: "Plaintext credentials, takeover", recommendation: "Disable Telnet, use SSH" },
  25: { service: "SMTP", risk: "medium", attack: "Email spoofing, open relay", recommendation: "Configure SPF/DKIM, restrict relay" },
  53: { service: "DNS", risk: "medium", attack: "DNS amplification, zone transfer", recommendation: "Restrict zone transfers, DNSSEC" },
  80: { service: "HTTP", risk: "high", attack: "Plaintext traffic, XSS, injection", recommendation: "Enable HTTPS, security headers" },
  110: { service: "POP3", risk: "medium", attack: "Credential interception", recommendation: "Use POP3S, restrict access" },
  143: { service: "IMAP", risk: "medium", attack: "Credential interception", recommendation: "Use IMAPS, restrict access" },
  443: { service: "HTTPS", risk: "low", attack: "SSL/TLS issues", recommendation: "Keep TLS updated, strong ciphers" },
  445: { service: "SMB", risk: "critical", attack: "EternalBlue, credential theft", recommendation: "Disable SMBv1, restrict to VPN" },
  993: { service: "IMAPS", risk: "low", attack: "SSL issues", recommendation: "Keep TLS updated" },
  995: { service: "POP3S", risk: "low", attack: "SSL issues", recommendation: "Keep TLS updated" },
  1433: { service: "MSSQL", risk: "critical", attack: "SQL injection, data exfiltration", recommendation: "Firewall restrict, strong auth" },
  3306: { service: "MySQL", risk: "critical", attack: "SQL injection, data exfiltration", recommendation: "Restrict to localhost, firewall" },
  3389: { service: "RDP", risk: "high", attack: "Brute force, credential theft", recommendation: "Use VPN, strong passwords" },
  5432: { service: "PostgreSQL", risk: "critical", attack: "SQL injection, data exfiltration", recommendation: "Restrict access, strong auth" },
  5900: { service: "VNC", risk: "critical", attack: "Unauthorized access, screen capture", recommendation: "Use VPN, disable if unused" },
  8080: { service: "HTTP-Proxy", risk: "high", attack: "Proxy abuse, cache poisoning", recommendation: "Restrict access, authentication" },
  27017: { service: "MongoDB", risk: "critical", attack: "Unauthenticated access, data theft", recommendation: "Enable auth, restrict to localhost" },
};

const SENSITIVE_PORTS = new Set([21, 22, 23, 25, 110, 143, 3306, 3389, 5432, 5900, 6379, 27017]);
const IMPORTANT_SECURITY_HEADERS = [
  "strict-transport-security",
  "content-security-policy",
  "x-frame-options",
  "x-content-type-options",
  "referrer-policy",
];

const PORT_CVE_HINTS = {
  21: ["CVE-2015-3306"],
  22: ["CVE-2018-15473"],
  80: ["CVE-2021-41773"],
  443: ["CVE-2021-44228"],
  445: ["CVE-2017-0144", "CVE-2020-0796"],
  3389: ["CVE-2019-0708"],
  3306: ["CVE-2016-6662"],
  5432: ["CVE-2018-1058"],
  27017: ["CVE-2019-2386"],
};

const PORT_NVD_KEYWORDS = {
  80: ["apache httpd", "nginx http", "http server"],
  443: ["openssl tls", "nginx tls", "apache tls"],
  22: ["openssh"],
  21: ["vsftpd ftp"],
  3306: ["mysql server"],
  5432: ["postgresql server"],
  3389: ["rdp windows"],
  445: ["smb windows"],
};

const CVE_CATALOG = {
  "CVE-2017-0144": {
    severity: "critical",
    description: "SMBv1 remote code execution flaw (EternalBlue).",
    reference: "https://nvd.nist.gov/vuln/detail/CVE-2017-0144",
  },
  "CVE-2019-0708": {
    severity: "critical",
    description: "Remote Desktop Services RCE flaw (BlueKeep).",
    reference: "https://nvd.nist.gov/vuln/detail/CVE-2019-0708",
  },
  "CVE-2021-44228": {
    severity: "critical",
    description: "Apache Log4j JNDI injection leading to RCE.",
    reference: "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
  },
  "CVE-2016-10033": {
    severity: "high",
    description: "PHPMailer command injection vulnerability.",
    reference: "https://nvd.nist.gov/vuln/detail/CVE-2016-10033",
  },
  "CVE-2020-0796": {
    severity: "critical",
    description: "SMBv3 remote code execution flaw (SMBGhost).",
    reference: "https://nvd.nist.gov/vuln/detail/CVE-2020-0796",
  },
};

function normalizeCveId(value) {
  const raw = String(value || "").trim().toUpperCase();
  const matched = raw.match(/CVE-\d{4}-\d{4,7}/);
  return matched ? matched[0] : raw;
}

function getCveDetails(cveId) {
  const id = normalizeCveId(cveId);
  const known = CVE_CATALOG[id];
  const severity = normalizeSeverityValue(known?.severity) || "medium";
  return {
    id,
    severity,
    description: known?.description || "Details not available from provider metadata.",
    reference: known?.reference || `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}`,
  };
}

function mapCveEntries(rawVulns) {
  return asArray(rawVulns)
    .map((entry) => {
      if (typeof entry === "string") return getCveDetails(entry);

      const id = entry?.id || entry?.cve;
      if (!id) return null;

      const base = getCveDetails(id);
      const severity =
        normalizeSeverityValue(entry?.severity || entry?.cvss_severity || entry?.risk) || base.severity;

      return {
        ...base,
        severity,
        description: String(entry?.description || entry?.summary || base.description),
        reference: String(entry?.reference || entry?.url || base.reference),
      };
    })
    .filter((entry) => Boolean(entry?.id));
}

function getPortHintCves(port) {
  const hints = PORT_CVE_HINTS[Number(port)] || [];
  return mapCveEntries(hints);
}

function mergeUniqueCves(...groups) {
  const out = [];
  const seen = new Set();
  for (const group of groups) {
    for (const cve of asArray(group)) {
      const id = normalizeCveId(cve?.id || cve);
      if (!id || seen.has(id)) continue;
      seen.add(id);
      if (typeof cve === "string") {
        out.push(getCveDetails(cve));
        continue;
      }
      const base = getCveDetails(id);
      out.push({
        ...base,
        ...cve,
        id,
        severity: normalizeSeverityValue(cve?.severity) || base.severity,
        description: String(cve?.description || base.description),
        reference: String(cve?.reference || base.reference),
      });
    }
  }
  return out;
}

const cveDetailCache = new Map();
const nvdSearchCache = new Map();

function cvssScoreToSeverity(score) {
  const n = Number(score);
  if (!Number.isFinite(n)) return "medium";
  if (n >= 9) return "critical";
  if (n >= 7) return "high";
  if (n >= 4) return "medium";
  return "low";
}

function extractCveIdsFromText(text) {
  const matches = String(text || "").toUpperCase().match(/CVE-\d{4}-\d{4,7}/g) || [];
  return [...new Set(matches)];
}

function extractYearHintsFromAttack(text) {
  const years = String(text || "").match(/\b(19|20)\d{2}\b/g) || [];
  return [...new Set(years)];
}

function pickNvdSeverity(cveNode) {
  const metrics = cveNode?.metrics || {};
  const metric =
    asArray(metrics.cvssMetricV31)[0] ||
    asArray(metrics.cvssMetricV30)[0] ||
    asArray(metrics.cvssMetricV2)[0];
  const sev =
    normalizeSeverityValue(metric?.cvssData?.baseSeverity) ||
    normalizeSeverityValue(metric?.baseSeverity);
  if (sev) return sev;
  return cvssScoreToSeverity(metric?.cvssData?.baseScore);
}

function pickNvdDescription(cveNode) {
  const descriptions = asArray(cveNode?.descriptions);
  const en = descriptions.find((d) => String(d?.lang || "").toLowerCase() === "en");
  const first = en || descriptions[0];
  return String(first?.value || "Details not available from provider metadata.");
}

function pickNvdReference(cveNode, fallbackId) {
  const refs = asArray(cveNode?.references);
  const url = String(refs[0]?.url || "").trim();
  if (url) return url;
  return `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(fallbackId)}`;
}

async function fetchCveById(cveId) {
  const id = normalizeCveId(cveId);
  if (!id.startsWith("CVE-")) return null;
  if (cveDetailCache.has(id)) return cveDetailCache.get(id);

  const fallback = getCveDetails(id);
  try {
    const res = await axios.get("https://services.nvd.nist.gov/rest/json/cves/2.0", {
      params: { cveId: id },
      timeout: 12000,
      validateStatus: (status) => status < 500,
    });
    if (res.status !== 200) {
      cveDetailCache.set(id, fallback);
      return fallback;
    }
    const vuln = asArray(res.data?.vulnerabilities)[0];
    const cveNode = vuln?.cve;
    if (!cveNode?.id) {
      cveDetailCache.set(id, fallback);
      return fallback;
    }

    const detailed = {
      id: String(cveNode.id),
      severity: pickNvdSeverity(cveNode),
      description: pickNvdDescription(cveNode),
      reference: pickNvdReference(cveNode, id),
    };
    cveDetailCache.set(id, detailed);
    return detailed;
  } catch {
    cveDetailCache.set(id, fallback);
    return fallback;
  }
}

async function searchNvdCves(keyword, limit = 3) {
  const query = String(keyword || "").trim();
  if (!query) return [];
  if (nvdSearchCache.has(query)) return nvdSearchCache.get(query);

  try {
    const res = await axios.get("https://services.nvd.nist.gov/rest/json/cves/2.0", {
      params: {
        keywordSearch: query,
        resultsPerPage: limit,
      },
      timeout: 12000,
      validateStatus: (status) => status < 500,
    });
    if (res.status !== 200) {
      nvdSearchCache.set(query, []);
      return [];
    }
    const mapped = asArray(res.data?.vulnerabilities)
      .slice(0, limit)
      .map((item) => {
        const cveNode = item?.cve;
        const id = String(cveNode?.id || "").trim();
        if (!id) return null;
        return {
          id,
          severity: pickNvdSeverity(cveNode),
          description: pickNvdDescription(cveNode),
          reference: pickNvdReference(cveNode, id),
        };
      })
      .filter(Boolean);
    nvdSearchCache.set(query, mapped);
    return mapped;
  } catch {
    nvdSearchCache.set(query, []);
    return [];
  }
}

async function enrichResultWithCves(result, hostLevelCves) {
  const attackCves = mapCveEntries(extractCveIdsFromText(result?.attack));
  const yearHints = extractYearHintsFromAttack(result?.attack);
  let combined = mergeUniqueCves(result?.cves, hostLevelCves, attackCves);

  // Fallback: infer CVEs from service + version if direct IDs are unavailable.
  const versionText = String(result?.version || "");
  const serviceText = String(result?.service || "");
  if (combined.length === 0 && /\d/.test(versionText) && serviceText) {
    const nvdMatches = await searchNvdCves(`${serviceText} ${versionText}`, 5);
    combined = mergeUniqueCves(combined, nvdMatches);
  }

  if (combined.length === 0 && serviceText) {
    const nvdMatches = await searchNvdCves(serviceText, 3);
    combined = mergeUniqueCves(combined, nvdMatches);
  }

  if (combined.length === 0 && serviceText && yearHints.length > 0) {
    const yearQueries = yearHints.slice(0, 3).map((year) => `${serviceText} ${year} vulnerability`);
    const yearMatches = await Promise.all(yearQueries.map((query) => searchNvdCves(query, 2)));
    combined = mergeUniqueCves(combined, ...yearMatches);
  }

  if (combined.length === 0) {
    const keywordQueries = asArray(PORT_NVD_KEYWORDS[Number(result?.port)]);
    if (keywordQueries.length > 0) {
      const keywordMatches = await Promise.all(
        keywordQueries.slice(0, 3).map((query) => searchNvdCves(query, 2)),
      );
      combined = mergeUniqueCves(combined, ...keywordMatches);
    }
  }

  const detailed = await Promise.all(
    combined.slice(0, 8).map(async (cve) => {
      const fetched = await fetchCveById(cve.id);
      return {
        ...cve,
        ...fetched,
        id: normalizeCveId(cve.id),
      };
    }),
  );

  return {
    ...result,
    cves: detailed,
  };
}

function getPortFinding(port, product = "") {
  const known = PORT_FINDINGS[port];
  if (known) return { ...known, version: product };
  return {
    service: `Port ${port}`,
    version: product,
    risk: "medium",
    attack: "Unknown service - verify and secure",
    recommendation: "Identify service, apply least privilege",
  };
}

function asArray(value) {
  return Array.isArray(value) ? value : [];
}

function clampScore(value) {
  return Math.max(0, Math.min(100, value));
}

function scoreToSeverity(score) {
  if (score >= 71) return "CRITICAL";
  if (score >= 41) return "HIGH";
  if (score >= 21) return "MODERATE";
  return "LOW";
}

function normalizeSeverityValue(value) {
  const sev = String(value || "").toLowerCase();
  if (sev === "critical") return "critical";
  if (sev === "high") return "high";
  if (sev === "medium") return "medium";
  if (sev === "low") return "low";
  return "";
}

function isVersionLikelyOutdated(versionText) {
  const v = String(versionText || "").toLowerCase();
  if (!v) return false;
  return (
    v.includes("openssh 5.") ||
    v.includes("openssh 6.") ||
    v.includes("apache 2.2") ||
    v.includes("apache 2.0") ||
    v.includes("nginx 1.0") ||
    v.includes("nginx 1.1") ||
    v.includes("mysql 5.5") ||
    v.includes("mysql 5.6") ||
    v.includes("postgresql 9.") ||
    v.includes("openssl 1.0")
  );
}

function extractEvidenceFlags({ results, protocolEvidence = {}, hostVulns = [] }) {
  const ports = new Set(results.map((r) => Number(r.port)).filter((p) => Number.isFinite(p)));
  const vulnerabilities = [];
  for (const cve of asArray(hostVulns)) {
    if (typeof cve === "string" && cve.trim()) {
      vulnerabilities.push({ id: normalizeCveId(cve.trim()), severity: "medium" });
      continue;
    }
    const id = String(cve?.id || cve?.cve || "").trim();
    if (!id) continue;
    vulnerabilities.push({
      id: normalizeCveId(id),
      severity: normalizeSeverityValue(cve?.severity || cve?.cvss_severity || cve?.risk) || "medium",
    });
  }

  for (const r of results) {
    for (const cve of asArray(r?.cves)) {
      vulnerabilities.push({
        id: String(cve?.id || cve?.cve || cve || "").trim(),
        severity: normalizeSeverityValue(cve?.severity || cve?.cvss_severity || cve?.risk),
      });
    }
  }

  const missingHeaderCount = asArray(protocolEvidence?.missingSecurityHeaders)
    .map((h) => String(h || "").toLowerCase().trim())
    .filter((h) => IMPORTANT_SECURITY_HEADERS.includes(h)).length;

  return {
    ports,
    vulnerabilities,
    httpOpen: ports.has(80),
    httpsOpen: ports.has(443),
    httpRedirectsToHttps:
      typeof protocolEvidence?.httpRedirectsToHttps === "boolean"
        ? protocolEvidence.httpRedirectsToHttps
        : null,
    hstsMissing:
      typeof protocolEvidence?.hstsMissing === "boolean"
        ? protocolEvidence.hstsMissing
        : null,
    missingHeaderCount,
    tlsVersion: String(protocolEvidence?.tlsVersion || ""),
    weakCipherDetected: Boolean(protocolEvidence?.weakCipherDetected),
    invalidCertificate: Boolean(protocolEvidence?.invalidCertificate),
    directoryListingEnabled: Boolean(protocolEvidence?.directoryListingEnabled),
    defaultCredentialsDetected: Boolean(protocolEvidence?.defaultCredentialsDetected),
    openDatabaseExternallyAccessible:
      typeof protocolEvidence?.openDatabaseExternallyAccessible === "boolean"
        ? protocolEvidence.openDatabaseExternallyAccessible
        : [1433, 3306, 5432, 6379, 27017].some((p) => ports.has(p)),
    debugModeExposed: Boolean(protocolEvidence?.debugModeExposed),
    outdatedServiceCount: results.filter((r) => isVersionLikelyOutdated(r?.version)).length,
  };
}

function calculateSecurityRisk({ results, protocolEvidence = {}, hostVulns = [] }) {
  const flags = extractEvidenceFlags({ results, protocolEvidence, hostVulns });
  let score = 0;
  const reasons = [];

  for (const port of flags.ports) {
    if (SENSITIVE_PORTS.has(port)) {
      score += 5;
      reasons.push(`Sensitive service port ${port} is exposed (+5).`);
    }
  }

  if (flags.httpOpen) {
    if (flags.httpRedirectsToHttps === true) {
      score += 5;
      reasons.push("HTTP is exposed but redirects to HTTPS (+5).");
    } else if (flags.httpRedirectsToHttps === false) {
      score += 20;
      reasons.push("HTTP is exposed without redirect to HTTPS (+20).");
    }
  }

  if (!flags.httpsOpen) {
    score += 25;
    reasons.push("HTTPS is not available (+25).");
  }

  if (flags.httpsOpen && flags.hstsMissing === true) {
    score += 5;
    reasons.push("HSTS header is missing on HTTPS (+5).");
  }

  if (flags.missingHeaderCount > 0) {
    const capped = Math.min(flags.missingHeaderCount * 5, 15);
    score += capped;
    reasons.push(`Important security headers are missing (${flags.missingHeaderCount}) (+${capped}).`);
  }

  const tls = flags.tlsVersion.toLowerCase();
  if (tls && (tls.includes("1.0") || tls.includes("1.1"))) {
    score += 20;
    reasons.push(`Legacy TLS version detected (${flags.tlsVersion}) (+20).`);
  }

  if (flags.weakCipherDetected) {
    score += 25;
    reasons.push("Weak TLS cipher suite detected (+25).");
  }

  if (flags.invalidCertificate) {
    score += 15;
    reasons.push("Invalid TLS certificate detected (+15).");
  }

  if (flags.outdatedServiceCount > 0) {
    const add = flags.outdatedServiceCount * 20;
    score += add;
    reasons.push(`Potentially outdated service versions detected (${flags.outdatedServiceCount}) (+${add}).`);
  }

  for (const vuln of flags.vulnerabilities) {
    const sev = normalizeSeverityValue(vuln.severity) || "medium";
    if (sev === "critical") {
      score += 60;
      reasons.push(`Known critical CVE detected (${vuln.id || "unspecified"}) (+60).`);
    } else if (sev === "high") {
      score += 40;
      reasons.push(`Known high CVE detected (${vuln.id || "unspecified"}) (+40).`);
    } else if (sev === "medium") {
      score += 20;
      reasons.push(`Known medium CVE detected (${vuln.id || "unspecified"}) (+20).`);
    } else if (sev === "low") {
      score += 10;
      reasons.push(`Known low CVE detected (${vuln.id || "unspecified"}) (+10).`);
    }
  }

  if (flags.directoryListingEnabled) {
    score += 25;
    reasons.push("Directory listing is enabled (+25).");
  }

  if (flags.defaultCredentialsDetected) {
    score += 50;
    reasons.push("Default credentials were detected (+50).");
  }

  if (flags.openDatabaseExternallyAccessible) {
    score += 40;
    reasons.push("Database service appears externally accessible (+40).");
  }

  if (flags.debugModeExposed) {
    score += 30;
    reasons.push("Debug mode or debug endpoint appears exposed (+30).");
  }

  const hasConcreteFinding =
    flags.vulnerabilities.length > 0 ||
    flags.directoryListingEnabled ||
    flags.defaultCredentialsDetected ||
    flags.openDatabaseExternallyAccessible ||
    flags.debugModeExposed ||
    flags.weakCipherDetected ||
    flags.invalidCertificate ||
    flags.outdatedServiceCount > 0 ||
    (flags.httpOpen && flags.httpRedirectsToHttps === false) ||
    !flags.httpsOpen ||
    (flags.httpsOpen && flags.hstsMissing === true) ||
    flags.missingHeaderCount > 0;

  if (!hasConcreteFinding) {
    score = Math.min(score, 19);
    reasons.push("No directly exploitable weakness confirmed; score constrained to LOW.");
  }

  score = clampScore(score);
  const severity = scoreToSeverity(score);
  const reasoning = reasons.length
    ? reasons.join(" ")
    : "No material vulnerabilities were detected from available evidence.";

  return { score, severity, reasoning };
}

async function resolveToIp(target) {
  if (ipv4Regex.test(target)) return target;
  try {
    const addrs = await dns.resolve4(target);
    if (addrs?.length) return addrs[0];
  } catch (err) {
    // Some environments reject direct DNS A queries (e.g. queryA ECONNREFUSED).
    // Fallback to OS-level resolution for better compatibility.
    console.warn("[DNS] resolve4 failed, falling back to lookup:", err?.message);
  }

  const lookedUp = await dns.lookup(target, { family: 4, all: true });
  if (!Array.isArray(lookedUp) || lookedUp.length === 0) return null;
  return lookedUp[0]?.address || null;
}

async function fetchInternetDB(ip) {
  const res = await axios.get(
    `https://internetdb.shodan.io/${ip}`,
    {
      timeout: 10000,
      validateStatus: (status) => status < 500,
    }
  );
  if (res.status === 404) return null;
  if (res.status !== 200) throw new Error(`InternetDB returned ${res.status}`);
  return res.data;
}

async function fetchHackerTargetNmap(target) {
  const res = await axios.get("https://api.hackertarget.com/nmap/", {
    params: { q: target },
    timeout: 20000,
    validateStatus: (status) => status < 500,
  });

  if (res.status !== 200) throw new Error(`HackerTarget returned ${res.status}`);

  const body = String(res.data || "").trim();
  if (!body) return null;

  const lowered = body.toLowerCase();
  if (
    lowered.includes("error") ||
    lowered.includes("no records found") ||
    lowered.includes("api count exceeded") ||
    lowered.includes("invalid host")
  ) {
    return null;
  }

  return body;
}

function extractInternetDbHostVulns(data) {
  return mapCveEntries(data?.vulns);
}

function mapInternetDBToResults(data) {
  const results = [];
  const ports = data?.ports || [];
  const hostCves = mapCveEntries(data?.vulns);
  const cves = hostCves;
  const hasVulns = cves.length > 0;
  for (const port of ports) {
    const finding = getPortFinding(port, "");
    const portCves = getPortHintCves(port);
    const combinedCves = mergeUniqueCves(hostCves, portCves);
    results.push({
      port,
      service: finding.service,
      version: finding.version,
      state: "open",
      risk: hasVulns ? "high" : finding.risk,
      attack: combinedCves.length > 0 ? `Known CVEs: ${combinedCves.slice(0, 5).map((cve) => cve.id).join(", ")}` : finding.attack,
      recommendation: finding.recommendation,
      cves: combinedCves,
    });
  }
  return results;
}

function mapHackerTargetToResults(output) {
  const results = [];
  const lines = String(output || "").split(/\r?\n/);

  for (const line of lines) {
    const match = line.match(/^(\d+)\/tcp\s+open\s+(\S+)\s*(.*)$/i);
    if (!match) continue;

    const port = Number(match[1]);
    const parsedService = match[2] || "";
    const parsedVersion = (match[3] || "").trim();
    const finding = getPortFinding(port, parsedVersion);

    results.push({
      port,
      service: finding.service.startsWith("Port ") ? parsedService.toUpperCase() : finding.service,
      version: finding.version || parsedVersion,
      state: "open",
      risk: finding.risk,
      attack: finding.attack,
      recommendation: finding.recommendation,
      cves: getPortHintCves(port),
    });
  }

  return results.sort((a, b) => a.port - b.port);
}

app.use(cors());
app.use(express.json());

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * POST /api/scan
 * Body: { target: string }
 *
 * Uses free no-key providers for lookups.
 * when no data is available.
 */
app.post("/api/scan", async (req, res) => {
  const { target } = req.body || {};
  const parsedTarget = typeof target === "string" ? parseTarget(target) : null;
  if (!parsedTarget) {
    return res.status(400).json({ error: "Invalid target. Use an IPv4, domain, or URL." });
  }

  // Resolve target to IP for InternetDB (it accepts IPs only)
  let resolvedIp = null;
  try {
    resolvedIp = parsedTarget.isIp
      ? parsedTarget.host
      : await resolveToIp(parsedTarget.host);
  } catch (err) {
    console.warn("[Scan] Could not resolve target to IP:", err?.message);
  }

  // Real scan: InternetDB, then HackerTarget no-key fallback
  let results = [];
  let hostVulns = [];
  let source = null;

  if (resolvedIp) {

    try {
      const internetDbData = await fetchInternetDB(resolvedIp);
      if (internetDbData) {
        results = mapInternetDBToResults(internetDbData);
        hostVulns = extractInternetDbHostVulns(internetDbData);
        if (results.length > 0) source = "internetdb";
      }
    } catch (err) {
      console.warn("[InternetDB] Lookup failed:", err?.message);
    }

  }

  // Fallback to HackerTarget Nmap API (no key, independent of InternetDB data)
  if (!source) {
    try {
      const nmapOutput = await fetchHackerTargetNmap(parsedTarget.host);
      if (nmapOutput) {
        results = mapHackerTargetToResults(nmapOutput);
        if (results.length > 0) source = "hackertarget";
      }
    } catch (err) {
      console.warn("[HackerTarget] Lookup failed:", err?.message);
    }
  }

  if (source && results.length > 0) {
    const hostLevelCves = mapCveEntries(hostVulns);
    results = await Promise.all(
      results.map((result) => enrichResultWithCves(result, hostLevelCves)),
    );

    const riskAssessment = calculateSecurityRisk({
      results,
      protocolEvidence: {},
      hostVulns: hostLevelCves,
    });
    return res.json({
      results,
      source,
      realScan: true,
      score: riskAssessment.score,
      severity: riskAssessment.severity,
      reasoning: riskAssessment.reasoning,
      risk_assessment: riskAssessment,
    });
  }

  // No real data
  const errorMsg = !resolvedIp
    ? "Could not resolve target to IP address. Check the URL/domain or try an IP like 8.8.8.8."
    : "No scan data found for this target from InternetDB or HackerTarget. Try 8.8.8.8, 1.1.1.1, or scanme.nmap.org.";
  return res.status(404).json({
    error: errorMsg,
    results: [],
  });
});

app.get("/api/health", (_req, res) => {
  res.json({ status: "ok" });
});

if (!process.env.VERCEL) {
  app.listen(PORT, () => {
    console.log(`Scanner API listening on http://localhost:${PORT}`);
  });
}

export default app;
