// Run: node --test src/lib/preview.test.ts
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { previewLink } from "./preview.ts";

test("previewLink carries the token", () => {
  const link = previewLink({ url: "http://h:7801/preview/sbx_a/80/", token: "preview:sbx_a:80:1.ab+/&#" });
  assert.equal(new URL(link).searchParams.get("sbx_preview"), "preview:sbx_a:80:1.ab+/&#");
  assert.equal(new URL(link).pathname, "/preview/sbx_a/80/");
});

test("every value put into an API path is encoded", () => {
  const src = new URL("../", import.meta.url);
  const bad: string[] = [];
  for (const file of readdirSync(src, { recursive: true, encoding: "utf8" })) {
    if (!/\.tsx?$/.test(file) || file.endsWith(".test.ts")) continue;
    for (const line of readFileSync(new URL(file, src), "utf8").split("\n")) {
      // `verb` is a fixed union, not data.
      if (line.includes("`/api/") && /[/=]\$\{(?!encodeURIComponent\(|verb\})/.test(line)) bad.push(`${file}: ${line.trim()}`);
    }
  }
  assert.deepEqual(bad, []);
});
