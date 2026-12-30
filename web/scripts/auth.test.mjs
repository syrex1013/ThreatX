import ts from "typescript";

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import vm from "node:vm";

const output = ts.transpileModule(readFileSync(new URL("../src/lib/auth.ts", import.meta.url), "utf8"), {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
}).outputText;

test("HTTPS marks the session cookie Secure while local HTTP remains usable", () => {
  for (const protocol of ["https:", "http:"]) {
    const storage = new Map();
    const document = { cookie: "" };
    const exports = {};
    vm.runInNewContext(output, {
      exports,
      process: { env: {} },
      document,
      window: { location: { protocol } },
      localStorage: { setItem: (k, v) => storage.set(k, v) },
    });
    exports.auth.setToken("synthetic-session");
    assert.equal(storage.get("threatx_token"), "synthetic-session");
    assert.equal(document.cookie.includes("; Secure"), protocol === "https:");
    assert.ok(document.cookie.includes("SameSite=Lax"));
  }
});

test("the route-guard cookie is a marker and never carries the session token", () => {
  const storage = new Map();
  const document = { cookie: "" };
  const exports = {};
  vm.runInNewContext(output, {
    exports,
    process: { env: {} },
    document,
    window: { location: { protocol: "https:" } },
    localStorage: { setItem: (k, v) => storage.set(k, v) },
  });
  exports.auth.setToken("synthetic.session.token");
  assert.equal(storage.get("threatx_token"), "synthetic.session.token");
  assert.ok(document.cookie.startsWith("threatx_token=1;"), document.cookie);
  assert.ok(!document.cookie.includes("synthetic"), document.cookie);
});

function jwtPayload(obj) {
  const header = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(obj)).toString("base64url");
  return `${header}.${body}.sig`;
}

test("expired JWT is cleared and getToken returns null", () => {
  const storage = new Map([["threatx_token", jwtPayload({ sub: "administrator", exp: 1 })]]);
  const exports = {};
  vm.runInNewContext(output, {
    exports,
    process: { env: {} },
    document: { cookie: "" },
    window: { location: { protocol: "http:" } },
    localStorage: {
      getItem: (k) => storage.get(k) ?? null,
      setItem: (k, v) => storage.set(k, v),
      removeItem: (k) => storage.delete(k),
    },
  });
  assert.equal(exports.auth.getToken(), null);
  assert.equal(storage.has("threatx_token"), false);
});
