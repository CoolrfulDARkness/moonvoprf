import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { performance } from "node:perf_hooks";
import { loadMoonVoprfApi, startAuthServer } from "./server.mjs";

function randHex(bytes = 32) {
  return randomBytes(bytes).toString("hex");
}

function sha256Hex(hex) {
  return createHash("sha256").update(Buffer.from(hex, "hex")).digest("hex");
}

function flipLastBitHex(hex) {
  const buf = Buffer.from(hex, "hex");
  assert.ok(buf.length > 0, "cannot flip bit on empty hex");
  buf[buf.length - 1] ^= 0x01;
  return buf.toString("hex");
}

function parseOk(raw, expectedFields, step) {
  assert.equal(typeof raw, "string", `${step}: expected string`);
  assert.ok(raw.startsWith("OK:"), `${step}: expected OK:, got ${raw}`);
  const fields = raw.slice(3).split("|");
  assert.equal(
    fields.length,
    expectedFields,
    `${step}: expected ${expectedFields} fields, got ${fields.length}`,
  );
  return fields;
}

async function httpJson(url, method, payload) {
  const init = {
    method,
    headers: { Accept: "application/json", Connection: "close" },
  };
  if (payload !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(payload);
  }
  const resp = await fetch(url, init);
  const body = await resp.json();
  return { status: resp.status, body };
}

async function runSuiteOverHttp(api, opaqueSuite, ppSuite) {
  const t0 = performance.now();
  const effectivePpSuite = ppSuite ?? "p384";
  const srv = await startAuthServer({
    host: "127.0.0.1",
    port: 0,
    opaqueSuite,
    ...(ppSuite ? { ppSuite } : {}),
  });

  let checks = 0;
  const username = "alice@moonvoprf.dev";
  const secretPassword = `ultra-secret-password-${opaqueSuite}-${effectivePpSuite}-#9807!`;
  const wrongPassword = "completely-wrong-password";

  try {
    console.log(
      `\n[HTTP E2E Suite: OPAQUE=${opaqueSuite}, PrivacyPass=${effectivePpSuite}] Server listening at ${srv.baseUrl}`,
    );

    // 0. Health check
    const health = await httpJson(`${srv.baseUrl}/health`, "GET");
    assert.equal(health.status, 200);
    assert.equal(health.body.status, "ok");
    assert.equal(health.body.opaque_suite, opaqueSuite);
    assert.equal(health.body.privacypass_suite, effectivePpSuite);

    // =========================================================================
    // 1. OPAQUE-3DH Registration + Valid Login over real HTTP
    // =========================================================================
    const [regHandle, regReqHex] = parseOk(
      api.client_register_start(opaqueSuite, secretPassword, randHex(32)),
      2,
      "client_register_start",
    );
    const regStart = await httpJson(`${srv.baseUrl}/opaque/register/start`, "POST", {
      username,
      registration_request_hex: regReqHex,
    });
    assert.equal(regStart.status, 200);
    assert.ok(regStart.body.registration_response_hex);

    const [recordHex, regExportKey] = parseOk(
      api.client_register_finish(
        opaqueSuite,
        regHandle,
        regStart.body.registration_response_hex,
        regStart.body.client_id,
        regStart.body.server_id,
        randHex(32),
      ),
      2,
      "client_register_finish",
    );

    const regFinish = await httpJson(`${srv.baseUrl}/opaque/register/finish`, "POST", {
      username,
      registration_record_hex: recordHex,
    });
    assert.equal(regFinish.status, 201);
    assert.equal(regFinish.body.registered, true);
    assert.equal(regFinish.body.username, username);

    // Valid 3DH Login
    const [cLoginHandle, ke1Hex] = parseOk(
      api.client_login_start(opaqueSuite, srv.context, secretPassword, randHex(32)),
      2,
      "client_login_start(valid)",
    );
    const loginStart = await httpJson(`${srv.baseUrl}/opaque/login/start`, "POST", {
      username,
      ke1_hex: ke1Hex,
    });
    assert.equal(loginStart.status, 200);
    const realKe2Hex = loginStart.body.ke2_hex;
    assert.ok(realKe2Hex.length > 0);

    const [ke3Hex, clientSessionKey, loginExportKey] = parseOk(
      api.client_login_finish(
        opaqueSuite,
        loginStart.body.context,
        cLoginHandle,
        loginStart.body.client_id,
        loginStart.body.server_id,
        realKe2Hex,
      ),
      3,
      "client_login_finish(valid)",
    );
    assert.equal(loginExportKey, regExportKey, "export_key must match registration");

    const loginFinish = await httpJson(`${srv.baseUrl}/opaque/login/finish`, "POST", {
      login_session_id: loginStart.body.login_session_id,
      ke3_hex: ke3Hex,
    });
    assert.equal(loginFinish.status, 200);
    assert.equal(loginFinish.body.authenticated, true);
    assert.equal(loginFinish.body.username, username);
    assert.equal(
      loginFinish.body.session_key_sha256,
      sha256Hex(clientSessionKey),
      "HTTP wire session_key_sha256 must match client session_key",
    );

    const serverSession = srv.getEstablishedSession(loginFinish.body.session_id);
    assert.ok(serverSession, "server must retain established session");
    assert.equal(
      serverSession.sessionKeyHex,
      clientSessionKey,
      "client and server OPAQUE session_key must be byte-for-byte identical",
    );

    // Verify plaintext password NEVER appeared in ANY HTTP request body
    for (const obs of srv.getObservedRequestBodies()) {
      assert.equal(
        obs.rawText.includes(secretPassword),
        false,
        `Plaintext password leaked in ${obs.method} ${obs.pathname}`,
      );
    }
    checks += 1;
    console.log(
      `  1. OPAQUE Register + Login   PASS | session_key identical (${clientSessionKey.length / 2} B), plaintext password 0 bytes on wire`,
    );

    // =========================================================================
    // 2. OPAQUE Wrong Password Rejection + Unknown User Anti-Enumeration Fake KE2
    // =========================================================================
    const [badCHandle, badKe1Hex] = parseOk(
      api.client_login_start(opaqueSuite, srv.context, wrongPassword, randHex(32)),
      2,
      "client_login_start(wrong pw)",
    );
    const badStart = await httpJson(`${srv.baseUrl}/opaque/login/start`, "POST", {
      username,
      ke1_hex: badKe1Hex,
    });
    assert.equal(badStart.status, 200);
    assert.equal(
      api.client_login_finish(
        opaqueSuite,
        badStart.body.context,
        badCHandle,
        badStart.body.client_id,
        badStart.body.server_id,
        badStart.body.ke2_hex,
      ),
      "ERR:InvalidEnvelopeTag",
    );
    const badFinish = await httpJson(`${srv.baseUrl}/opaque/login/finish`, "POST", {
      login_session_id: badStart.body.login_session_id,
      ke3_hex: ke3Hex,
    });
    assert.equal(badFinish.status, 401);
    assert.equal(badFinish.body.authenticated, false);
    assert.equal(badFinish.body.error, "InvalidClientMac");

    // Unknown user -> indistinguishable Fake KE2 (same HTTP 200 + same KE2 length)
    const ghostUser = "nonexistent-ghost@moonvoprf.dev";
    const [ghostCHandle, ghostKe1Hex] = parseOk(
      api.client_login_start(opaqueSuite, srv.context, "guessed-password", randHex(32)),
      2,
      "client_login_start(ghost)",
    );
    const ghostStart = await httpJson(`${srv.baseUrl}/opaque/login/start`, "POST", {
      username: ghostUser,
      ke1_hex: ghostKe1Hex,
    });
    assert.equal(ghostStart.status, 200);
    assert.equal(
      ghostStart.body.ke2_hex.length,
      realKe2Hex.length,
      "Fake KE2 hex length must match real KE2 length",
    );
    assert.equal(
      api.client_login_finish(
        opaqueSuite,
        ghostStart.body.context,
        ghostCHandle,
        ghostStart.body.client_id,
        ghostStart.body.server_id,
        ghostStart.body.ke2_hex,
      ),
      "ERR:InvalidEnvelopeTag",
    );
    const ghostFinish = await httpJson(`${srv.baseUrl}/opaque/login/finish`, "POST", {
      login_session_id: ghostStart.body.login_session_id,
      ke3_hex: ke3Hex,
    });
    assert.equal(ghostFinish.status, 401);
    assert.equal(ghostFinish.body.authenticated, false);
    assert.equal(ghostFinish.body.error, "InvalidClientMac");
    checks += 1;
    console.log(
      `  2. Wrong PW + Fake KE2       PASS | Fake KE2 (${ghostStart.body.ke2_hex.length / 2} B) === Real KE2 -> HTTP 401 InvalidClientMac`,
    );

    // =========================================================================
    // 3. Privacy Pass AI Quota: Blind Issue -> DLEQ Verify -> 200 OK -> 409 Replay
    // =========================================================================
    const pkResp = await httpJson(`${srv.baseUrl}/privacypass/public-key`, "GET");
    assert.equal(pkResp.status, 200);
    assert.equal(pkResp.body.suite, effectivePpSuite);
    const {
      issuer_name: issuerName,
      redemption_context_hex: redemptionCtxHex,
      origin_info: originInfo,
      public_key_hex: issuerPkHex,
    } = pkResp.body;

    // 3a. Tampered DLEQ proof check over HTTP
    const [tamperReqHandle, tamperReqHex] = parseOk(
      api.pp_client_request(
        effectivePpSuite,
        issuerPkHex,
        issuerName,
        redemptionCtxHex,
        originInfo,
        randHex(32),
        randHex(32),
      ),
      3,
      "pp_client_request(tamper)",
    );
    const tamperIssue = await httpJson(`${srv.baseUrl}/privacypass/issue`, "POST", {
      token_request_hex: tamperReqHex,
    });
    assert.equal(tamperIssue.status, 200);
    assert.equal(
      api.pp_client_finalize(
        tamperReqHandle,
        flipLastBitHex(tamperIssue.body.token_response_hex),
      ),
      "ERR:InvalidProof",
    );

    // 3b. Honest blind issuance -> unblind + DLEQ verify -> redeem -> replay
    const clientNonceHex = randHex(32);
    const [ppReqHandle, tokenRequestHex] = parseOk(
      api.pp_client_request(
        effectivePpSuite,
        issuerPkHex,
        issuerName,
        redemptionCtxHex,
        originInfo,
        clientNonceHex,
        randHex(32),
      ),
      3,
      "pp_client_request(honest)",
    );
    const issueHttp = await httpJson(`${srv.baseUrl}/privacypass/issue`, "POST", {
      token_request_hex: tokenRequestHex,
    });
    assert.equal(issueHttp.status, 200);
    assert.ok(issueHttp.body.token_response_hex);
    const expectedProofHexLen = effectivePpSuite === "p384" ? 192 : 128;
    assert.equal(
      issueHttp.body.dleq_proof_hex.length,
      expectedProofHexLen,
      `DLEQ proof must be ${expectedProofHexLen / 2} bytes for ${effectivePpSuite}`,
    );

    const [tokenHex, authHex, tokenNonceHex] = parseOk(
      api.pp_client_finalize(ppReqHandle, issueHttp.body.token_response_hex),
      3,
      "pp_client_finalize",
    );
    assert.equal(tokenNonceHex, clientNonceHex);
    assert.ok(authHex.length >= 64);

    // Forged authenticator must fail HTTP 401 without burning genuine nonce
    const forgedRedeem = await httpJson(`${srv.baseUrl}/api/ai-quota`, "POST", {
      token_hex: flipLastBitHex(tokenHex),
      prompt: "forged request",
    });
    assert.equal(forgedRedeem.status, 401);
    assert.equal(forgedRedeem.body.granted, false);
    assert.equal(forgedRedeem.body.error, "InvalidAuthenticator");

    // Genuine first redemption -> HTTP 200 OK
    const redeem1 = await httpJson(`${srv.baseUrl}/api/ai-quota`, "POST", {
      token_hex: tokenHex,
      prompt: "Explain RFC 9578 Privacy Pass in one sentence.",
    });
    assert.equal(redeem1.status, 200);
    assert.equal(redeem1.body.granted, true);
    assert.equal(redeem1.body.spent_nonces, 1);
    assert.equal(redeem1.body.nonce_hex, clientNonceHex);

    // Exact replay -> HTTP 409 Conflict (DuplicateToken)
    const redeem2 = await httpJson(`${srv.baseUrl}/api/ai-quota`, "POST", {
      token_hex: tokenHex,
      prompt: "Replay attempt using the exact same token.",
    });
    assert.equal(redeem2.status, 409);
    assert.equal(redeem2.body.granted, false);
    assert.equal(redeem2.body.error, "DuplicateToken");

    checks += 1;
    console.log(
      `  3. Privacy Pass AI Quota     PASS | DLEQ verified -> 1st HTTP 200 OK -> Replay HTTP 409 DuplicateToken`,
    );
    console.log(`  Suite elapsed: ${(performance.now() - t0).toFixed(1)} ms`);
    return checks;
  } finally {
    await srv.close();
  }
}

async function main() {
  const { api, bundlePath } = await loadMoonVoprfApi();
  console.log("====================================================================");
  console.log("  moonvoprf Real HTTP E2E Smoke Test (Node.js " + process.version + ")");
  console.log("  RFC 9807 OPAQUE-3DH + RFC 9578 Privacy Pass AI Quota Gateway");
  console.log("  Bundle: " + bundlePath);
  console.log("====================================================================");

  const totalStart = performance.now();
  let totalChecks = 0;
  for (const [opaqueSuite, ppSuite] of [
    ["ristretto255", undefined],
    ["ristretto255", "ristretto255"],
    ["p256", "p256"],
  ]) {
    totalChecks += await runSuiteOverHttp(api, opaqueSuite, ppSuite);
  }

  console.log("\n====================================================================");
  console.log(
    `  HTTP E2E SMOKE PASSED (${totalChecks}/${totalChecks} suites/scenarios in ${(performance.now() - totalStart).toFixed(1)} ms)`,
  );
  console.log("====================================================================");
}

main().catch((err) => {
  console.error("\n[HTTP E2E SMOKE FAILED]");
  console.error(err);
  process.exit(1);
});
