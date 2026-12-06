import assert from "node:assert/strict";
import { test } from "node:test";
import { PROFILES, buildPqArguments, parsePqHandshake, scanPostQuantum } from "../src/pq-probe.mjs";
const hybrid = PROFILES.find(p => p.id === "X25519MLKEM768");
const evidence = "CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nCiphersuite: TLS_AES_256_GCM_SHA384\nSignature type: rsa_pss_rsae_sha256\nVerification: OK\nNegotiated TLS1.3 group: X25519MLKEM768\nDONE\n";
test("positive evidence requires exact group and suite", () => {
  const result = parsePqHandshake(hybrid, { output: evidence, ok: true });
  assert.equal(result.status, "negotiated");
  assert.equal(result.group, hybrid.id);
  assert.equal(result.signature, "rsa_pss_rsae_sha256");
  assert.equal(result.cipher, "TLS_AES_256_GCM_SHA384");
  assert.equal(parsePqHandshake(hybrid, { output: evidence.replace(hybrid.id, "X25519"), ok: true }).status, "unknown");
  assert.equal(parsePqHandshake(hybrid, { output: evidence, ok: false }).status, "unknown");
});
test("remote alert differs from local error or timeout", () => {
  assert.equal(parsePqHandshake(hybrid, { output: "ssl/tls alert handshake failure", ok: false }).status, "rejected");
  assert.equal(parsePqHandshake(hybrid, { output: "group not supported", ok: false }).status, "unknown");
  assert.equal(parsePqHandshake(hybrid, { output: "ssl/tls alert handshake failure", ok: false, interrupted: true }).status, "unknown");
});
test("fixed profile uses pinned IPv6 authority and SNI", () => {
  const args = buildPqArguments({ hostname: "example.com", address: "2606:4700::1111", proxyPort: 12345 }, hybrid);
  assert.equal(args[args.indexOf("-connect") + 1], "[2606:4700::1111]:443");
  assert.equal(args[args.indexOf("-proxy") + 1], "127.0.0.1:12345");
  assert.equal(args[args.indexOf("-servername") + 1], "example.com");
  assert.throws(() => buildPqArguments({}, { id: "untrusted" }));
});
test("cipher probe must negotiate requested suite", () => {
  const profile = PROFILES.find(p => p.id === "TLS_AES_128_GCM_SHA256");
  assert.equal(parsePqHandshake(profile, { output: evidence, ok: true }).status, "unknown");
  assert.equal(parsePqHandshake(profile, { output: evidence.replace("TLS_AES_256_GCM_SHA384", profile.id), ok: true }).status, "negotiated");
});
test("fixed scan count and concurrency", async () => {
  let active = 0, peak = 0;
  const result = await scanPostQuantum({ hostname: "example.com", address: "93.184.216.34", proxyPort: 12345 }, {
    run: async args => {
      if (args[0] === "version") return { ok: true, output: "OpenSSL 3.5.5\n" };
      active++; peak = Math.max(peak, active);
      await new Promise(resolve => setImmediate(resolve)); active--;
      return { ok: false, output: "proxy failure" };
    },
  });
  assert.equal(result.probes.length, 13);
  assert.equal(peak, 3);
  assert.ok(result.probes.every(probe => probe.status === "unknown"));
});
