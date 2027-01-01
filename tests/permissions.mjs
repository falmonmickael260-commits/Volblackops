import { readFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import assert from "node:assert/strict";
let account,
  handle,
  writes = 0;
const db = {
  async rpc(fn, params) {
    if (fn === "bo_display") {
      assert.equal(account.role, "player");
      return { data: { players: [
        { pseudo: "DEMO", stock: 12, is_self: false },
        { pseudo: "SELF", stock: 31, is_self: true },
      ] } };
    }
    assert.equal(account.role, "admin");
    assert.equal(fn, "bo_request");
    assert.equal(params.op, "reserves");
    return { data: { players: [
      { pseudo: "DEMO", current_stock: 0, last_event: null, has_login: false },
      { pseudo: "SELF", current_stock: 31, id: "fixture", has_login: true },
    ] } };
  },
  from(table) {
    const query = {
      select() {
        return query;
      },
      eq() {
        return query;
      },
      maybeSingle() {
        return query;
      },
      insert() {
        assert.equal(table, "ombre_views");
        writes++;
        return query;
      },
      throwOnError() {
        return {
          data:
            table === "blackops_sessions"
              ? { account_id: "fixture", expires_at: "2099-01-01" }
              : table === "blackops_accounts"
                ? account
                : [],
        };
      },
      order() {
        return { data: [] };
      },
    };
    return query;
  },
};
const src = readFileSync("supabase/functions/blackops-api/index.ts", "utf8");
new Function(
  "Deno",
  "db",
  stripTypeScriptTypes(src.slice(src.indexOf("const cors"))),
)({ serve: (f) => (handle = f) }, db);
for (const [role, pseudo, is_primary_admin, status] of [
  ["player", "LEWIS", true, 403],
  ["admin", "OTHER", true, 403],
  ["admin", "LEWIS", false, 403],
  ["admin", "LEWIS", true, 200],
]) {
  account = { role, pseudo, is_primary_admin, id: "fixture" };
  const get = (path) =>
    handle(
      new Request("https://test.local/blackops-api/" + path, {
        headers: { Authorization: "Bearer fixture" },
      }),
    );
  const r = await get("ombre");
  assert.equal(r.status, status);
  assert.equal(!!(await r.json()).watermark, status === 200);
  const { players, total } = await (await get("players")).json();
  const [entry, self] = players;
  assert.equal(entry.stock, role === "admin" ? 0 : 12);
  assert.equal(self.stock, 31);
  assert(self.is_self);
  assert.equal(total, entry.stock + self.stock);
  assert.deepEqual(await (await get("family-total")).json(), { total });
  if (role === "player") assert.equal((await get("admin/overview")).status, 403);
  assert.equal("has_login" in entry, role === "admin");
  assert.equal("last_event" in entry, role === "admin");
  assert.equal((await get("admin/codes")).status, 404);
}
assert.equal(writes, 1);
assert.equal(
  (await handle(new Request("https://test.local/blackops-api/ombre"))).status,
  401,
);
console.log("Ombre et retrait des codes OK");

for (const [route, op, fields] of [
  ["reset", "reset", { id: "fixture" }],
  ["create", "create", { pseudo: "EXAMPLE" }],
  ["admin/members", "create", { pseudo: "EXAMPLE" }],
]) {
  let received;
  db.rpc = async (fn, body) => {
    received = { fn, ...body };
    return { data: { id: "fixture", code: "0042" } };
  };
  const res = await handle(new Request("https://test.local/functions/v1/blackops-api/" + route, {
    method: "POST",
    headers: { authorization: "Bearer fixture" },
    body: JSON.stringify({ ...fields, pin: "untrusted", role: "admin" }),
  }));
  assert.equal(received.fn, "bo_request");
  assert.equal(received.op, op);
  assert.deepEqual(received.b, fields);
  assert.equal((await res.json()).code, "0042");
  assert.equal(res.headers.get("cache-control"), "no-store");
}
console.log("Création, remplacement et transmission du code OK");
