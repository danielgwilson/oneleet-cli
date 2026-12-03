import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const packageRoot = path.resolve(__dirname, "..");
const cliPath = path.join(packageRoot, "dist", "cli.js");
const tenantId = "00000000-0000-4000-8000-000000000001";
const fakeCookie = "synthetic-cookie-do-not-leak";
const id = (n) => `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const person = (n, name, email, status = "CURRENT") => ({ id: id(n), name, status, user: { email } });
const account = (n, fields) => ({ id: id(n), isActive: true, isIgnored: false, isSnoozed: false, ...fields });

const members = [
  person(101, "Ada Example", "ada@example.test"),
  person(102, "Sam Twin", "shared@example.test"),
  person(103, "Sam Twin", "shared@example.test"),
  person(104, "Grace Example", "grace@example.test"),
  person(105, "Former Example", "former@example.test", "FORMER"),
];
const accounts = () => [
  account(201, { email: "Ada@Example.test", name: "Ada Example" }),
  account(202, { email: "ada@example.test", tenantMemberId: id(101) }),
  account(203, { email: "ada@example.test", isIgnored: true }),
  account(204, { email: "ada@example.test", isSnoozed: true }),
  account(205, { email: "shared@example.test", name: "Sam Twin" }),
  account(206, { username: "grace-dev", name: "Grace  example" }),
  account(207, { username: "formerdev", name: "Former Example" }),
  account(208, { username: "nobody" }),
];

async function withServer(run, command = "link-accounts") {
  const rows = accounts();
  const patches = [];
  const server = http.createServer(async (request, response) => {
    const { pathname } = new URL(request.url || "/", "http://127.0.0.1");
    if (request.method === "GET" && pathname === `/api/v1/tenants/${tenantId}/members`) return writeJson(response, { rows: members });
    if (request.method === "GET" && pathname === `/api/v1/tenants/${tenantId}/vendor-accounts`) return writeJson(response, { rows });
    const match = request.method === "PATCH" && pathname.match(/^\/api\/v1\/vendor-accounts\/(.+)$/);
    if (match) {
      const body = JSON.parse(await readRequestBody(request));
      patches.push([match[1], body]);
      Object.assign(rows.find((row) => row.id === match[1]), body);
      return writeJson(response, { ok: true });
    }
    response.writeHead(404).end();
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const home = await mkdtemp(path.join(os.tmpdir(), "oneleet-cli-link-accounts-"));
  try {
    const env = fixtureEnv(`http://127.0.0.1:${server.address().port}`, home);
    await run((...args) => runCli(["people", command, ...args, "--json"], env), patches);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await rm(home, { recursive: true, force: true });
  }
}

test("link-accounts previews exact email matches without writing or naming anyone", async () => {
  await withServer(async (run, patches) => {
    const result = await run();
    assert.equal(result.code, 0, result.stderr || result.stdout);
    const { data } = JSON.parse(result.stdout);
    assert.equal(data.dryRun, true);
    assert.deepEqual(data.summary, { unlinkedCount: 5, linkableCount: 1, matchedByEmail: 1, matchedByName: 0, needsReviewCount: 4 });
    assert.deepEqual(patches, []);
    assert.equal(/example\.test|Ada|grace-dev/i.test(result.stdout), false);
  });
});

test("link-accounts --write needs the confirmation, then links only the email match", async () => {
  await withServer(async (run, patches) => {
    assert.notEqual((await run("--write")).code, 0);
    assert.deepEqual(patches, []);
    const result = await run("--write", "--confirm", "link-accounts");
    assert.equal(result.code, 0, result.stderr || result.stdout);
    assert.equal(JSON.parse(result.stdout).data.linkedCount, 1);
    assert.deepEqual(patches, [[id(201), { tenantMemberId: id(101) }]]);
    assert.equal(JSON.parse((await run()).stdout).data.summary.linkableCount, 0);
  });
});

test("link-accounts --match-names adds unique names but not shared or former ones", async () => {
  await withServer(async (run, patches) => {
    const result = await run("--match-names", "--write", "--confirm", "link-accounts");
    assert.equal(result.code, 0, result.stderr || result.stdout);
    assert.deepEqual(patches, [
      [id(201), { tenantMemberId: id(101) }],
      [id(206), { tenantMemberId: id(104) }],
    ]);
  });
});

test("review-account links or ignores one account, and refuses unclear requests", async () => {
  await withServer(async (run, patches) => {
    assert.notEqual((await run("nobody")).code, 0);
    assert.notEqual((await run("nobody", "--person", "shared@example.test")).code, 0);
    assert.equal(JSON.parse((await run("nobody", "--ignore", "Shared inbox")).stdout).data.dryRun, true);
    assert.deepEqual(patches, []);
    await run("grace-dev", "--person", "GRACE@example.test", "--write", "--confirm", "grace-dev");
    await run("nobody", "--ignore", "Shared inbox", "--write", "--confirm", "nobody");
    assert.deepEqual(patches, [
      [id(206), { tenantMemberId: id(104) }],
      [id(208), { isIgnored: true, ignoreReason: "Shared inbox" }],
    ]);
    assert.notEqual((await run("nobody", "--ignore", "again")).code, 0);
  }, "review-account");
});

function readRequestBody(request) {
  return new Promise((resolve, reject) => {
    let body = "";
    request.setEncoding("utf8");
    request.on("data", (chunk) => {
      body += chunk;
    });
    request.on("error", reject);
    request.on("end", () => resolve(body));
  });
}

function writeJson(response, body) {
  response.writeHead(200, { "content-type": "application/json" });
  response.end(JSON.stringify(body));
}

function fixtureEnv(serverUrl, tempConfigHome) {
  return {
    ONELEET_APP_COOKIE: fakeCookie,
    ONELEET_TENANT_ID: tenantId,
    ONELEET_API_BASE_URL: serverUrl,
    ONELEET_ALLOW_UNSAFE_API_BASE_URL: "1",
    ONELEET_APP_BASE_URL: "http://127.0.0.1/oneleet-app-fixture",
    XDG_CONFIG_HOME: tempConfigHome,
    HOME: tempConfigHome,
    PATH: process.env.PATH || "",
  };
}

function runCli(args, env) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cliPath, ...args], {
      cwd: packageRoot,
      env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, stdout, stderr }));
  });
}
