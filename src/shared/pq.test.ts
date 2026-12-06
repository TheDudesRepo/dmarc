import { describe, expect, it } from "vitest";
import { aggregatePqVerdict, endpointPqVerdict, isPqEvidence, PQ_PROFILES } from "./pq";
import type { PqEvidence, PqProbe } from "./types";
const make = (profile: string, status: PqProbe["status"]): PqProbe => ({
  profile, status, reason: status === "negotiated" ? "negotiated" : status === "rejected" ? "handshake-rejected" : "unavailable",
  protocol: status === "negotiated" ? "TLSv1.3" : null, cipher: status === "negotiated" ? "TLS_AES_256_GCM_SHA384" : null,
  group: status === "negotiated" ? profile : null, signature: status === "negotiated" ? "rsa_pss_rsae_sha256" : null,
  verification: status === "negotiated" ? "trusted" : null,
});
const evidence = (overrides: Record<string, PqProbe["status"]>): PqEvidence => ({
  engine: "OpenSSL 3.5.5", probes: PQ_PROFILES.map(profile => make(profile, overrides[profile] ?? "rejected")),
});
describe("PQ verdicts", () => {
  it("distinguishes hybrid from classical-only and unknown", () => {
    expect(endpointPqVerdict(evidence({ X25519MLKEM768: "negotiated" }))).toBe("pq-key-exchange");
    expect(endpointPqVerdict(evidence({ X25519: "negotiated" }))).toBe("not-ready");
    expect(endpointPqVerdict(evidence({ X25519: "negotiated", MLKEM768: "unknown" }))).toBe("unknown");
    expect(endpointPqVerdict(evidence({}))).toBe("unknown");
    expect(endpointPqVerdict()).toBe("unknown");
    expect(aggregatePqVerdict([], false)).toContain("unable to verify");
  });
  it("rejects mismatched forced group", () => {
    const valid = evidence({ X25519MLKEM768: "negotiated" });
    expect(isPqEvidence(valid)).toBe(true);
    valid.probes.find(item => item.profile === "X25519MLKEM768")!.group = "X25519";
    expect(isPqEvidence(valid)).toBe(false);
  });
});
