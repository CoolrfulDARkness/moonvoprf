import { createHash, randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..", "..");

export function resolveBundlePath() {
  const envPath = process.env.MOONVOPRF_JS || process.env.MOONOPAQUE_JS;
  if (envPath) {
    const p = path.resolve(process.cwd(), envPath);
    if (!existsSync(p)) {
      throw new Error(`Configured JS bundle path does not exist: ${p}`);
    }
    return p;
  }

  const candidates = [
    path.join(repoRoot, "_build", "js", "release", "build", "opaque", "js_api", "js_api.js"),
    path.join(repoRoot, "_build", "js", "debug", "build", "opaque", "js_api", "js_api.js"),
  ];
  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return candidate;
    }
  }
  throw new Error(
    [
      "Could not locate compiled MoonBit JS ESM bundle.",
      "Build it first with:",
      "  moon build opaque/js_api --target js --release",
      "Or set MOONVOPRF_JS=/path/to/js_api.js",
    ].join("\n"),
  );
}

export async function loadMoonVoprfApi() {
  const bundlePath = resolveBundlePath();
  const api = await import(pathToFileURL(bundlePath).href);
  return { api, bundlePath };
}

function randHex(bytes = 32) {
  return randomBytes(bytes).toString("hex");
}

function sha256Hex(hex) {
  return createHash("sha256").update(Buffer.from(hex, "hex")).digest("hex");
}

function parseApiResult(raw) {
  if (typeof raw !== "string") {
    return { ok: false, error: "InvalidBridgeResponse" };
  }
  if (raw.startsWith("OK:")) {
    return { ok: true, fields: raw.slice(3).split("|") };
  }
  if (raw.startsWith("ERR:")) {
    return { ok: false, error: raw.slice(4) };
  }
  return { ok: false, error: raw };
}

function readJsonBody(req, maxBytes = 64 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(Object.assign(new Error("Payload too large"), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      const rawText = Buffer.concat(chunks).toString("utf8");
      if (!rawText) {
        resolve({ rawText: "", body: {} });
        return;
      }
      try {
        const body = JSON.parse(rawText);
        if (typeof body !== "object" || body === null || Array.isArray(body)) {
          reject(Object.assign(new Error("JSON body must be an object"), { statusCode: 400 }));
          return;
        }
        resolve({ rawText, body });
      } catch {
        reject(Object.assign(new Error("Malformed JSON body"), { statusCode: 400 }));
      }
    });
    req.on("error", reject);
  });
}

function sendJson(res, statusCode, payload) {
  const json = JSON.stringify(payload);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(json),
    "Cache-Control": "no-store",
  });
  res.end(json);
}

/**
 * Starts the zero-dependency HTTP Privacy Pass + OPAQUE-3DH server on 127.0.0.1.
 *
 * Security invariants demonstrated:
 * 1. OPAQUE-3DH server stores only RegistrationRecord; plaintext passwords never
 *    cross the HTTP wire or touch server state.
 * 2. Unknown usernames receive an RFC 9807 Fake KE2 indistinguishable in HTTP
 *    status, JSON schema, and byte length from a real KE2 (anti-enumeration).
 * 3. Privacy Pass Type 0x0001 tokens are blindly issued with a DLEQ proof and
 *    redeemed against a stateful MoonBit NonceRegistry that returns 200 OK once
 *    and 409 Conflict (DuplicateToken) on any replay.
 */
export async function startAuthServer(options = {}) {
  const host = options.host ?? "127.0.0.1";
  const port = options.port ?? 0;
  const opaqueSuite = options.opaqueSuite ?? "ristretto255";
  const ppSuite = options.ppSuite ?? "p384";
  const serverId = options.serverId ?? "auth.moonvoprf.local";
  const context = options.context ?? "moonvoprf-http-auth-demo-v1";
  const issuerName = options.issuerName ?? "quota.moonvoprf.local";
  const originInfo = options.originInfo ?? "/api/ai-quota";
  const redemptionCtxHex = options.redemptionCtxHex ?? randHex(32);

  const { api, bundlePath } = await loadMoonVoprfApi();

  // Initialize OPAQUE-3DH server keypair + OPRF seed
  const setupRes = parseApiResult(api.server_setup_from_seed(opaqueSuite, randHex(32)));
  if (!setupRes.ok || setupRes.fields.length !== 3) {
    throw new Error(`Failed to initialize OPAQUE ServerSetup: ${setupRes.error}`);
  }
  const [oprfSeedHex, serverSkHex, serverPkHex] = setupRes.fields;

  // Initialize stateful Privacy Pass Issuer + NonceRegistry inside MoonBit
  const ppInitRes = parseApiResult(
    api.pp_issuer_init(ppSuite, randHex(32), "moonvoprf-http-ai-quota-v1"),
  );
  if (!ppInitRes.ok || ppInitRes.fields.length !== 3) {
    throw new Error(`Failed to initialize Privacy Pass Issuer: ${ppInitRes.error}`);
  }
  const [ppIssuerHandle, ppPublicKeyHex, ppTokenKeyIdHex] = ppInitRes.fields;

  // In-memory state for this server instance (bounded to prevent memory leaks)
  const MAX_OBSERVED_BODIES = 64;
  const MAX_PENDING_LOGINS = 1024;
  const PENDING_LOGIN_TTL_MS = 5 * 60 * 1000;
  const EXPECTED_RECORD_HEX_LEN = opaqueSuite === "p256" ? 258 : 384; // 129 B for P-256, 192 B for R255/X25519
  const HEX_RE = /^[0-9a-fA-F]+$/;

  const users = new Map(); // username -> { recordHex, credId, clientId }
  const pendingLogins = new Map(); // loginSessionId -> { serverHandle, username, createdAt }
  const establishedSessions = new Map(); // sessionId -> { username, sessionKeyHex }
  const observedRequestBodies = []; // bounded ring buffer of raw bodies for audit assertions in tests

  function prunePendingLogins() {
    const now = Date.now();
    for (const [id, entry] of pendingLogins) {
      if (now - entry.createdAt > PENDING_LOGIN_TTL_MS) {
        pendingLogins.delete(id);
      }
    }
    while (pendingLogins.size >= MAX_PENDING_LOGINS) {
      const oldestKey = pendingLogins.keys().next().value;
      if (oldestKey === undefined) break;
      pendingLogins.delete(oldestKey);
    }
  }

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || "/", `http://${host}`);
      const pathname = url.pathname;
      const method = req.method || "GET";

      if (method === "GET" && pathname === "/health") {
        return sendJson(res, 200, {
          status: "ok",
          opaque_suite: opaqueSuite,
          privacypass_suite: ppSuite,
          server_id: serverId,
          context,
        });
      }

      if (method === "GET" && pathname === "/privacypass/public-key") {
        return sendJson(res, 200, {
          suite: ppSuite,
          issuer_name: issuerName,
          redemption_context_hex: redemptionCtxHex,
          origin_info: originInfo,
          public_key_hex: ppPublicKeyHex,
          token_key_id_hex: ppTokenKeyIdHex,
        });
      }

      if (method !== "POST") {
        return sendJson(res, 405, { error: "MethodNotAllowed" });
      }

      const { rawText, body } = await readJsonBody(req);
      if (observedRequestBodies.length >= MAX_OBSERVED_BODIES) {
        observedRequestBodies.shift();
      }
      observedRequestBodies.push({ method, pathname, rawText });

      // -----------------------------------------------------------------------
      // OPAQUE-3DH Registration (RFC 9807 §5)
      // -----------------------------------------------------------------------
      if (pathname === "/opaque/register/start") {
        const { username, registration_request_hex } = body;
        if (typeof username !== "string" || username.length === 0) {
          return sendJson(res, 400, { error: "MissingUsername" });
        }
        if (typeof registration_request_hex !== "string" || registration_request_hex.length === 0) {
          return sendJson(res, 400, { error: "MissingRegistrationRequest" });
        }
        if (users.has(username)) {
          return sendJson(res, 409, { error: "UserAlreadyRegistered" });
        }

        const resp = parseApiResult(
          api.server_register_response(
            opaqueSuite,
            oprfSeedHex,
            serverSkHex,
            serverPkHex,
            registration_request_hex,
            username,
          ),
        );
        if (!resp.ok) {
          return sendJson(res, 400, { error: resp.error });
        }
        return sendJson(res, 200, {
          registration_response_hex: resp.fields[0],
          client_id: username,
          server_id: serverId,
          context,
        });
      }

      if (pathname === "/opaque/register/finish") {
        const { username, registration_record_hex } = body;
        if (typeof username !== "string" || username.length === 0) {
          return sendJson(res, 400, { error: "MissingUsername" });
        }
        if (
          typeof registration_record_hex !== "string" ||
          registration_record_hex.length !== EXPECTED_RECORD_HEX_LEN ||
          !HEX_RE.test(registration_record_hex)
        ) {
          return sendJson(res, 400, { error: "InvalidRegistrationRecord" });
        }
        if (users.has(username)) {
          return sendJson(res, 409, { error: "UserAlreadyRegistered" });
        }

        users.set(username, {
          recordHex: registration_record_hex,
          credId: username,
          clientId: username,
        });
        return sendJson(res, 201, {
          registered: true,
          username,
          record_bytes: registration_record_hex.length / 2,
        });
      }

      // -----------------------------------------------------------------------
      // OPAQUE-3DH Login (RFC 9807 §6, including §6.3.2.2 Fake KE2 anti-enum)
      // -----------------------------------------------------------------------
      if (pathname === "/opaque/login/start") {
        const { username, ke1_hex } = body;
        if (typeof username !== "string" || username.length === 0) {
          return sendJson(res, 400, { error: "MissingUsername" });
        }
        if (typeof ke1_hex !== "string" || ke1_hex.length === 0) {
          return sendJson(res, 400, { error: "MissingKE1" });
        }

        const user = users.get(username);
        const rawKe2 = user
          ? api.server_login_start(
              opaqueSuite,
              context,
              oprfSeedHex,
              serverSkHex,
              serverPkHex,
              user.recordHex,
              user.credId,
              user.clientId,
              serverId,
              ke1_hex,
              randHex(32),
              randHex(32),
              randHex(32),
            )
          : api.server_login_fake(
              opaqueSuite,
              context,
              oprfSeedHex,
              serverSkHex,
              serverPkHex,
              username,
              username,
              serverId,
              ke1_hex,
              randHex(32),
            );

        const ke2Res = parseApiResult(rawKe2);
        if (!ke2Res.ok) {
          return sendJson(res, 400, { error: ke2Res.error });
        }
        const [serverHandle, ke2Hex] = ke2Res.fields;
        const loginSessionId = randHex(16);
        prunePendingLogins();
        pendingLogins.set(loginSessionId, { serverHandle, username, createdAt: Date.now() });

        // Identical HTTP 200 response schema for known & unknown users!
        return sendJson(res, 200, {
          login_session_id: loginSessionId,
          ke2_hex: ke2Hex,
          client_id: username,
          server_id: serverId,
          context,
        });
      }

      if (pathname === "/opaque/login/finish") {
        const { login_session_id, ke3_hex } = body;
        if (typeof login_session_id !== "string" || typeof ke3_hex !== "string") {
          return sendJson(res, 400, { authenticated: false, error: "MissingLoginFinishFields" });
        }
        const pending = pendingLogins.get(login_session_id);
        if (!pending) {
          return sendJson(res, 401, { authenticated: false, error: "UnknownLoginSession" });
        }
        pendingLogins.delete(login_session_id);

        const finRes = parseApiResult(api.server_login_finish(pending.serverHandle, ke3_hex));
        if (!finRes.ok) {
          return sendJson(res, 401, { authenticated: false, error: finRes.error });
        }

        const [sessionKeyHex] = finRes.fields;
        const sessionId = randHex(16);
        establishedSessions.set(sessionId, {
          username: pending.username,
          sessionKeyHex,
        });
        return sendJson(res, 200, {
          authenticated: true,
          username: pending.username,
          session_id: sessionId,
          session_key_sha256: sha256Hex(sessionKeyHex),
        });
      }

      // -----------------------------------------------------------------------
      // RFC 9578 Privacy Pass Blind Issuance & Single-Use AI Quota Redemption
      // -----------------------------------------------------------------------
      if (pathname === "/privacypass/issue") {
        const { token_request_hex } = body;
        if (typeof token_request_hex !== "string" || token_request_hex.length === 0) {
          return sendJson(res, 400, { error: "MissingTokenRequest" });
        }
        const issueRes = parseApiResult(
          api.pp_issuer_issue(ppIssuerHandle, token_request_hex, randHex(32)),
        );
        if (!issueRes.ok) {
          return sendJson(res, 400, { error: issueRes.error });
        }
        const [tokenResponseHex, dleqProofHex] = issueRes.fields;
        return sendJson(res, 200, {
          token_response_hex: tokenResponseHex,
          dleq_proof_hex: dleqProofHex,
        });
      }

      if (pathname === "/api/ai-quota") {
        let tokenHex = body.token_hex;
        if (typeof tokenHex !== "string" || tokenHex.length === 0) {
          const authHeader = req.headers.authorization || "";
          if (authHeader.startsWith("PrivateToken ")) {
            tokenHex = authHeader.slice("PrivateToken ".length).trim();
          }
        }
        if (typeof tokenHex !== "string" || tokenHex.length === 0) {
          return sendJson(res, 401, { granted: false, error: "MissingPrivacyPassToken" });
        }

        const redeemRes = parseApiResult(
          api.pp_gateway_redeem(
            ppIssuerHandle,
            tokenHex,
            issuerName,
            redemptionCtxHex,
            originInfo,
          ),
        );
        if (!redeemRes.ok) {
          if (redeemRes.error === "DuplicateToken") {
            return sendJson(res, 409, {
              granted: false,
              error: "DuplicateToken",
              detail: "Privacy Pass token nonce was already redeemed",
            });
          }
          return sendJson(res, 401, {
            granted: false,
            error: redeemRes.error,
          });
        }

        const [spentCount, nonceHex] = redeemRes.fields;
        const prompt = typeof body.prompt === "string" ? body.prompt : "";
        return sendJson(res, 200, {
          granted: true,
          route: originInfo,
          spent_nonces: Number(spentCount),
          nonce_hex: nonceHex,
          response: `Anonymous AI quota granted (prompt_len=${prompt.length})`,
        });
      }

      return sendJson(res, 404, { error: "NotFound" });
    } catch (err) {
      const status = typeof err?.statusCode === "number" ? err.statusCode : 500;
      return sendJson(res, status, { error: err?.message || "InternalServerError" });
    }
  });

  server.keepAliveTimeout = 60_000;
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => {
      server.off("error", reject);
      resolve();
    });
  });

  const address = server.address();
  const baseUrl = `http://${host}:${address.port}`;

  return {
    server,
    baseUrl,
    port: address.port,
    bundlePath,
    opaqueSuite,
    ppSuite,
    serverId,
    context,
    getEstablishedSession(sessionId) {
      return establishedSessions.get(sessionId) ?? null;
    },
    getObservedRequestBodies() {
      return observedRequestBodies;
    },
    close() {
      return new Promise((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
    },
  };
}

const isDirectMain =
  process.argv[1] &&
  path.resolve(fileURLToPath(import.meta.url)) === path.resolve(process.argv[1]);

if (isDirectMain) {
  const port = Number(process.env.PORT || 8787);
  const opaqueSuite = process.env.OPAQUE_SUITE || "ristretto255";
  const ppSuite = process.env.PP_SUITE || "p384";
  const handle = await startAuthServer({ host: "127.0.0.1", port, opaqueSuite, ppSuite });
  console.log(`moonvoprf HTTP Auth & Privacy Pass Demo listening on ${handle.baseUrl}`);
  console.log(`  OPAQUE suite       : ${handle.opaqueSuite}`);
  console.log(`  Privacy Pass suite : ${handle.ppSuite}`);
  console.log(`  MoonBit JS bundle  : ${handle.bundlePath}`);
  console.log("  Endpoints:");
  console.log("    GET  /health");
  console.log("    POST /opaque/register/start");
  console.log("    POST /opaque/register/finish");
  console.log("    POST /opaque/login/start");
  console.log("    POST /opaque/login/finish");
  console.log("    GET  /privacypass/public-key");
  console.log("    POST /privacypass/issue");
  console.log("    POST /api/ai-quota");
}
