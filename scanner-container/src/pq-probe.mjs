import { execFile } from "node:child_process";

export const PQ_GROUPS = Object.freeze(["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM512", "MLKEM768", "MLKEM1024"]);
export const TLS13_CIPHERS = Object.freeze(["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_CCM_SHA256", "TLS_AES_128_CCM_8_SHA256"]);
export const PROFILES = Object.freeze([
  { id: "default" }, { id: "X25519", group: "X25519" },
  ...PQ_GROUPS.map(group => ({ id: group, group })),
  ...TLS13_CIPHERS.map(cipher => ({ id: cipher, cipher })),
]);

function runOpenSSL(args, signal) {
  return new Promise(resolve => {
    if (signal?.aborted) return resolve({ output: "", ok: false, interrupted: true });
    const child = execFile("/usr/bin/openssl", args, {
      env: { PATH: "/usr/bin:/bin", LANG: "C", LC_ALL: "C", HOME: "/home/scanner" },
      timeout: 2500, killSignal: "SIGKILL", maxBuffer: 32768, encoding: "utf8", signal,
    }, (error, stdout, stderr) => resolve({
      output: stdout + "\n" + stderr, ok: !error,
      interrupted: Boolean(error?.killed || error?.name === "AbortError" || error?.code === "ERR_CHILD_PROCESS_STDIO_MAXBUFFER"),
    }));
    child.stdin?.on("error", () => {});
    child.stdin?.end();
  });
}

export function buildPqArguments({ hostname, address, proxyPort }, profile) {
  if (!PROFILES.includes(profile)) throw new Error("unknown fixed PQ profile");
  const authority = (address.includes(":") ? "[" + address + "]" : address) + ":443";
  return ["s_client", "-connect", authority, "-proxy", "127.0.0.1:" + proxyPort,
    "-servername", hostname, "-verify_hostname", hostname, "-tls1_3", "-brief", "-no_ign_eof",
    ...(profile.group ? ["-groups", profile.group] : []),
    ...(profile.cipher ? ["-ciphersuites", profile.cipher] : [])];
}

const empty = (profile, status = "unknown", reason = "unavailable") => ({
  profile: profile.id, status, reason, protocol: null, cipher: null, group: null, signature: null, verification: null,
});

export function parsePqHandshake(profile, { output, ok, interrupted }) {
  if (interrupted) return empty(profile);
  const field = name => {
    const line = output.split(/\r?\n/u).find(value => value.startsWith(name + ": "));
    return line?.slice(name.length + 2).trim().slice(0, 128) || null;
  };
  if (!ok || !/^CONNECTION ESTABLISHED$/mu.test(output)) {
    // Only explicit remote TLS alerts count as rejection, never a local unsupported group or timeout.
    if (/ssl\/tls alert protocol version|SSL alert number 70\b/iu.test(output)) return empty(profile, "rejected", "protocol-rejected");
    if (/ssl\/tls alert handshake failure|ssl\/tls alert insufficient security|SSL alert number (?:40|71)\b/iu.test(output)) return empty(profile, "rejected", "handshake-rejected");
    return empty(profile);
  }
  const protocol = field("Protocol version");
  const cipher = field("Ciphersuite");
  const tempKey = field("Peer Temp Key")?.split(/,\s*/u);
  const group = field("Negotiated TLS1.3 group") ?? (tempKey?.[0] === "ECDH" ? tempKey[1] ?? null : tempKey?.[0] ?? null);
  if (protocol !== "TLSv1.3" || !TLS13_CIPHERS.includes(cipher)
    || (profile.group && group?.toLowerCase() !== profile.group.toLowerCase())
    || (profile.cipher && cipher !== profile.cipher)) return empty(profile);
  return { profile: profile.id, status: "negotiated", reason: "negotiated", protocol, cipher, group,
    signature: field("Signature type"), verification: field("Verification") === "OK" ? "trusted" :
      field("Verification error") ? "untrusted" : "unknown" };
}

/** Bounded fixed probes, at most three concurrent children, before testssl phases.
 * Every outbound connection goes through the existing validated IP CONNECT proxy. */
export async function scanPostQuantum(target, { signal, run = runOpenSSL } = {}) {
  const version = await run(["version"], signal);
  const engine = version.ok ? version.output.match(/^OpenSSL [^\r\n]{1,100}/mu)?.[0] ?? "OpenSSL (version unknown)" : "OpenSSL (unavailable)";
  const probes = [];
  for (let index = 0; index < PROFILES.length; index += 3) {
    probes.push(...await Promise.all(PROFILES.slice(index, index + 3).map(async profile => {
      if (signal?.aborted) return empty(profile);
      try { return parsePqHandshake(profile, await run(buildPqArguments(target, profile), signal)); }
      catch { return empty(profile); }
    })));
  }
  return { engine, probes };
}
