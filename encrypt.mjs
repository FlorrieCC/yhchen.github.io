#!/usr/bin/env node
import { readFileSync, writeFileSync } from "node:fs";
import { pbkdf2Sync, randomBytes, createCipheriv } from "node:crypto";

const password = process.argv[2] || process.env.SITE_PASSWORD;
if (!password) {
  console.error("Usage: node encrypt.mjs <password> [source.html] [output.html]");
  process.exit(1);
}

const sourcePath = process.argv[3] || "index.source.html";
const outputPath = process.argv[4] || "index.html";
const iterations = 250000;

const sourceHtml = readFileSync(sourcePath, "utf8");
const titleMatch = sourceHtml.match(/<title>([\s\S]*?)<\/title>/i);
const bodyMatch = sourceHtml.match(/<body[^>]*>([\s\S]*?)<\/body>/i);

if (!bodyMatch) {
  console.error(`Could not find <body>...</body> in ${sourcePath}`);
  process.exit(1);
}

const payload = JSON.stringify({
  title: titleMatch ? titleMatch[1].trim() : "",
  html: bodyMatch[1].trim(),
});

const salt = randomBytes(16);
const iv = randomBytes(12);
const key = pbkdf2Sync(password, salt, iterations, 32, "sha256");
const cipher = createCipheriv("aes-256-gcm", key, iv);
const encrypted = Buffer.concat([
  cipher.update(payload, "utf8"),
  cipher.final(),
  cipher.getAuthTag(),
]);

const bundle = {
  v: 1,
  iterations,
  salt: salt.toString("base64"),
  iv: iv.toString("base64"),
  data: encrypted.toString("base64"),
};

const outputHtml = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="robots" content="noindex, nofollow">
  <title>Protected Page</title>
  <link rel="stylesheet" href="style.css">
</head>
<body>
  <main class="gate-wrap">
    <section class="gate-card" aria-labelledby="gate-title">
      <h1 id="gate-title">Protected Page</h1>
      <p class="gate-desc">Please enter the password to view this page.</p>
      <form id="unlock-form" class="gate-form">
        <label class="sr-only" for="password">Password</label>
        <input id="password" name="password" type="password" autocomplete="current-password" placeholder="Password" required autofocus>
        <button id="unlock-btn" type="submit">Unlock</button>
      </form>
      <p id="gate-error" class="gate-error" role="alert" aria-live="polite"></p>
    </section>
  </main>
  <script>
    const PAYLOAD = ${JSON.stringify(bundle)};

    function fromBase64(b64) {
      const bin = atob(b64);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return bytes;
    }

    async function decryptContent(password) {
      const enc = new TextEncoder();
      const keyMaterial = await crypto.subtle.importKey(
        "raw",
        enc.encode(password),
        "PBKDF2",
        false,
        ["deriveKey"]
      );
      const key = await crypto.subtle.deriveKey(
        {
          name: "PBKDF2",
          salt: fromBase64(PAYLOAD.salt),
          iterations: PAYLOAD.iterations,
          hash: "SHA-256",
        },
        keyMaterial,
        { name: "AES-GCM", length: 256 },
        false,
        ["decrypt"]
      );
      const plaintext = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: fromBase64(PAYLOAD.iv) },
        key,
        fromBase64(PAYLOAD.data)
      );
      return JSON.parse(new TextDecoder().decode(plaintext));
    }

    const form = document.getElementById("unlock-form");
    const input = document.getElementById("password");
    const btn = document.getElementById("unlock-btn");
    const err = document.getElementById("gate-error");

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      err.textContent = "";
      if (!window.crypto || !window.crypto.subtle) {
        err.textContent = "This page requires HTTPS or localhost to unlock.";
        return;
      }
      btn.disabled = true;
      btn.textContent = "Unlocking...";
      try {
        const result = await decryptContent(input.value);
        if (result.title) document.title = result.title;
        document.body.innerHTML = result.html;
      } catch {
        err.textContent = "Incorrect password.";
        input.focus();
        input.select();
        btn.disabled = false;
        btn.textContent = "Unlock";
      }
    });
  </script>
</body>
</html>
`;

writeFileSync(outputPath, outputHtml, "utf8");
console.log(`Encrypted ${sourcePath} -> ${outputPath}`);
