import type { DeepTlsResponseV1, PqEvidence, PqProbe } from "./types";
export const PQ_GROUPS = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM512", "MLKEM768", "MLKEM1024"] as const;
export const TLS13_CIPHERS = ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_CCM_SHA256", "TLS_AES_128_CCM_8_SHA256"] as const;
export const PQ_PROFILES: readonly string[] = ["default", "X25519", ...PQ_GROUPS, ...TLS13_CIPHERS];
export function isPqGroup(group: string | null): boolean {
  return group !== null && PQ_GROUPS.some(value => value.toLowerCase() === group.toLowerCase());
}
export type PqVerdict = "pq-key-exchange" | "not-ready" | "unknown";
export function endpointPqVerdict(evidence?: PqEvidence): PqVerdict {
  if (!evidence) return "unknown";
  if (evidence.probes.some(probe => probe.status === "negotiated" && isPqGroup(probe.group))) return "pq-key-exchange";
  const classical = evidence.probes.some(probe => probe.profile === "X25519" && probe.status === "negotiated");
  const allRejected = PQ_GROUPS.every(group => evidence.probes.some(probe => probe.profile === group && probe.status === "rejected"));
  return classical && allRejected ? "not-ready" : "unknown";
}
export function aggregatePqVerdict(endpoints: readonly DeepTlsResponseV1[], incomplete: boolean) {
  const states = endpoints.map(endpoint => endpointPqVerdict(endpoint.pq));
  if (states.includes("pq-key-exchange") && states.includes("not-ready")) return "Mixed readiness";
  if (states.length === 0 || incomplete || states.includes("unknown")) return "Incomplete / unable to verify all endpoints";
  return states.every(state => state === "pq-key-exchange") ? "Partially PQ ready — key exchange verified" : "Not PQ ready — tested PQ groups rejected";
}
export function isPqEvidence(value: unknown): value is PqEvidence {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const entry = value as Record<string, unknown>;
  if (Object.keys(entry).length !== 2 || typeof entry.engine !== "string" || !entry.engine || entry.engine.length > 128
    || !Array.isArray(entry.probes) || entry.probes.length !== PQ_PROFILES.length) return false;
  const seen = new Set<string>();
  for (const item of entry.probes) {
    if (!item || typeof item !== "object" || Array.isArray(item)) return false;
    const p = item as PqProbe;
    if (Object.keys(p).length !== 8 || !PQ_PROFILES.includes(p.profile) || seen.has(p.profile)) return false;
    seen.add(p.profile);
    if (![p.protocol, p.cipher, p.group, p.signature].every(field => field === null || (typeof field === "string" && field.length > 0 && field.length <= 128))) return false;
    if (p.status === "negotiated") {
      if (p.reason !== "negotiated" || p.protocol !== "TLSv1.3" || !TLS13_CIPHERS.some(c => c === p.cipher)
        || !["trusted", "untrusted", "unknown"].includes(p.verification ?? "")) return false;
      if ((isPqGroup(p.profile) || p.profile === "X25519") && p.group?.toLowerCase() !== p.profile.toLowerCase()) return false;
      if (TLS13_CIPHERS.some(c => c === p.profile) && p.cipher !== p.profile) return false;
    } else {
      if (p.status !== "rejected" && p.status !== "unknown") return false;
      if (p.status === "rejected" ? !["handshake-rejected", "protocol-rejected"].includes(p.reason) : p.reason !== "unavailable") return false;
      if ([p.protocol, p.cipher, p.group, p.signature, p.verification].some(field => field !== null)) return false;
    }
  }
  return true;
}
