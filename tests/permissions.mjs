import { readFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import assert from "node:assert/strict";
let account,
  handle,
  writes = 0;
const db = {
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
  assert.equal((await get("admin/codes")).status, 404);
}
assert.equal(writes, 1);
assert.equal(
  (await handle(new Request("https://test.local/blackops-api/ombre"))).status,
  401,
);
console.log("Ombre et retrait des codes OK");
