const { chromium } = require("playwright-core"),
  assert = require("node:assert");
(async () => {
  let browser = await chromium.launch({
    executablePath: process.env.CHROMIUM_PATH || "/usr/bin/chromium",
    args: ["--no-sandbox"],
  });
  try {
    for (let w of [320, 375, 412, 1366]) {
      let page = await browser.newPage({ viewport: { width: w, height: 820 } });
      page.setDefaultTimeout(3000);
      page.on("pageerror", (e) => console.log("ERROR", e.message));
      let user = {
        pseudo: "LEWIS",
        id: "a",
        role: "admin",
        is_primary_admin: true,
        current_stock: 100000,
        is_active: true,
      };
      let players = [
        user,
        {
          pseudo: "LONGMEMBER12345678901234",
          id: "b",
          role: "player",
          is_active: true,
          current_stock: 25000,
        },
      ];
      const actions = [];
      await page.addInitScript(() => {
        Object.defineProperty(navigator, "clipboard", {
          value: { writeText: async (value) => { window.copiedText = value; } },
          configurable: true,
        });
      });
      await page.route("**/*", (route) => {
        if (route.request().method() === "POST")
          actions.push([
            route.request().url().split("/").pop(),
            route.request().postDataJSON(),
          ]);

        if (route.request().url() === "https://test.local/")
          return route.fulfill({
            path: require("node:path").resolve("index.html"),
            contentType: "text/html",
          });
        if (route.request().url().endsWith("/reset"))
          return route.fulfill({ json: { id: "b", code: "0042" } });
        if (route.request().url().endsWith("/create"))
          return route.fulfill({ json: { id: "c", code: "0321" } });
        return route.fulfill({
          json: {
            token: "fixture",
            items: [{ kind: "Connexion", at: new Date(), actor: "b" }],
            account: user,
            players,
            stock: 42,
            total: 125000,
            events: [
              {
                created_at: new Date(),
                account_id: "b",
                changed_by: "a",
                previous_stock: 40,
                new_stock: 42,
                delta: 2,
              },
            ],
            alerts: [
              {
                kind: "Appareil en attente",
                decision: "pending",
                id: 12,
                detail: "iPhone · Safari",
                actor: "b",
                unread: true,
                at: new Date(),
              },
            ],
            today: 4,
            newCount: 1,
            unread: 1,
            watermark: "TEST",
            audit: [
              { at: new Date(), reserve: 125000 },
              { at: new Date(), reserve: 124000 },
            ],
          },
        });
      });
      await page.goto("https://test.local/");
      async function check(id) {
        await page.waitForSelector("body:not([aria-busy])");
        let size = await page.evaluate(
          () => document.documentElement.scrollWidth,
        );
        assert(size <= w, id + " overflow at " + w);
      }
      await check("login");
      assert.equal(await page.locator("body.marked").count(), 0);
      const verifyMark = async () =>
        assert(
          await page.evaluate(() => {
            const style = getComputedStyle(document.body, "::after");
            return (
              style.backgroundImage.includes("data:image/png") &&
              style.pointerEvents === "none" &&
              style.position === "fixed"
            );
          }),
        );

      await page.fill("#code", "0000");
      await page.click("#loginForm button");
      await page.waitForSelector("#bell");
      for (let id of [
        "home",
        "board",
        "members",
        "journal",
        "alerts",
        "ombre",
      ]) {
        await page.click('[data-page="' + id + '"]');
        await page.waitForSelector("#" + id);
        await check(id);
        if (id === "members") {
          assert.equal(await page.locator("#directory .remove").count(), 1);
          await page.click('#directory [data-id="a"]');
          assert.equal(await page.locator('#profile [data-op="reset"]').count(), 0);
          await page.click('#profile [data-op="back"]');
          await page.click('#directory [data-id="b"] small');
          await page.waitForSelector("#timeline .event");
          await check("profile");
          const reset = '#profile [data-op="reset"]';
          page.once("dialog", (d) => d.dismiss());
          await page.click(reset);
          assert(!actions.some(([k]) => k === "reset"));
          page.once("dialog", (d) => d.accept());
          await page.click(reset);
          await page.waitForSelector("#secret[open]");
          await check("new code");
          assert.deepStrictEqual(actions.filter(([k]) => k === "reset"), [
            ["reset", { id: "b" }],
          ]);
          assert.equal(await page.innerText("#pin"), "0042");
          assert((await page.innerText("#pinMember")).includes(players[1].pseudo));
          assert(await page.$eval("#secret", (d) => d.scrollWidth <= d.clientWidth));
          await page.click("#copyPin");
          assert.equal(await page.evaluate(() => window.copiedText), "0042");
          await page.click("#secret form button");
          await page.waitForFunction(() => !document.getElementById("pin").textContent);
          page.once("dialog", (d) => d.accept());
          await page.click('#profile [data-op="approve"]');
          await check("approve");
          assert(actions.some(([k, v]) => k === "approve" && v.request === 12));
          await page.click('#profile [data-op="back"]');
          page.once("dialog", (d) => d.accept());
          await page.click("#directory .remove");
          await check("disable");
          assert(actions.some(([k, v]) => k === "disable" && v.id === "b"));
          page.once("dialog", (d) => d.accept("EXEMPLE"));
          await page.click("#add");
          await page.waitForSelector("#secret[open]");
          await check("create");
          assert.equal(await page.innerText("#pin"), "0321");
          assert((await page.innerText("#pinMember")).includes("EXEMPLE"));
          await page.evaluate(() => Object.defineProperty(navigator, "clipboard", {value: null}));
          await page.click("#copyPin");
          assert((await page.innerText("#copyStatus")).includes("Sélectionne"));
          await page.keyboard.press("Escape");
          await page.waitForFunction(() => !document.getElementById("pin").textContent);
          assert(
            actions.some(([k, v]) => k === "create" && v.pseudo === "EXEMPLE"),
          );
        }
        assert.equal(await page.locator("body.marked").count(), 0);
      }
      assert((await page.innerText("#adminOutput")).includes("TEST"));
      user.role = "player";
      await page.reload();
      await page.waitForSelector("#home");
      assert.equal(await page.locator("#bell").count(), 0);
      await verifyMark();
      console.log(w, "OK");
      await page.close();
    }
    const phone = async () => {
      const page = await browser.newPage({
        userAgent:
          "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Version/18.0 Mobile/15E148 Safari/604.1",
      });
      await page.route("**/*", (route) =>
        route.fulfill({
          path: require("node:path").resolve("index.html"),
          contentType: "text/html",
        }),
      );
      await page.goto("https://test.local/");
      const id = await page.evaluate(() => deviceId());
      await page.reload();
      assert.equal(await page.evaluate(() => deviceId()), id);
      await page.close();
      return id;
    };
    assert.notEqual(await phone(), await phone());
    console.log("Identical iPhone user agents, distinct browser IDs OK");
  } finally {
    await browser.close();
  }
})();
