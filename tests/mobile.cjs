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
      await page.route("**/*", (route) => {
        if (route.request().url() === "https://test.local/")
          return route.fulfill({
            path: require("node:path").resolve("index.html"),
            contentType: "text/html",
          });
        return route.fulfill({
          json: {
            token: "fixture",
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
                kind: "Nouvel appareil",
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
      }
      assert((await page.innerText("#adminOutput")).includes("TEST"));
      user.role = "player";
      await page.reload();
      await page.waitForSelector("#home");
      assert.equal(await page.locator("#bell").count(), 0);
      console.log(w, "OK");
      await page.close();
    }
  } finally {
    await browser.close();
  }
})();
