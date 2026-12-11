"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { chromium } = require(process.env.LAMO_PLAYWRIGHT_MODULE || "playwright");

async function exercise({ url, node, port, fingerprint, app, domain }) {
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
    const errors = [];
    page.on("pageerror", error => errors.push(error.message));
    await page.goto(url);
    const nodes = page.getByRole("region", { name: "Nodos", exact: true });
    const newNode = nodes.getByRole("button", { name: "Nuevo nodo" });
    await newNode.click();
    const form = nodes.getByRole("form", { name: "Conectar servidor por SSH" });
    assert(await form.evaluate(element => element.scrollWidth <= element.clientWidth));
    await form.getByLabel("Nombre del nodo").fill(node);
    await form.getByLabel("IP o dominio").fill("127.0.0.1");
    await form.getByLabel("Usuario SSH").fill("demo-admin");
    await form.getByLabel("Puerto SSH").fill(String(port));
    const check = () => form.getByRole("button", { name: /Comprobar conexión|Reintentar conexión/ }).click();
    const trust = form.getByLabel("Huella del servidor");
    await check();
    await trust.waitFor();
    await trust.fill("SHA256:" + "A".repeat(43));
    await check();
    await form.getByText("La huella indicada no coincide", { exact: false }).waitFor();
    assert.equal(await form.getByRole("button", { name: "Añadir a la flota" }).count(), 0);

    const screenshots = process.env.LAMO_TEST_SCREENSHOTS;
    if (screenshots) await form.screenshot({ path: path.join(screenshots, "node-enrollment-mobile.png") });
    await page.setViewportSize({ width: 1440, height: 960 });
    await trust.fill(fingerprint);
    await check();
    await form.getByText("Disponible", { exact: true }).waitFor();
    if (screenshots) await form.screenshot({ path: path.join(screenshots, "node-enrollment-desktop.png") });
    await form.getByRole("button", { name: "Añadir a la flota" }).click();
    await form.getByText("La telemetría de la flota ya está disponible.", { exact: false }).waitFor({ timeout: 30000 });
    await form.getByRole("button", { name: "Ver en la flota" }).click();
    await nodes.getByRole("row", { name: new RegExp(node) }).getByText("Conectado", { exact: true }).waitFor();

    const applications = page.getByRole("region", { name: "Aplicaciones", exact: true });
    await applications.getByRole("button", { name: "Nueva aplicación" }).click();
    const setup = page.locator("#app-setup");
    await setup.locator('select[name="node"]').selectOption(node);
    await setup.getByLabel("Nombre de la app").fill(app);
    await setup.getByLabel("Repositorio GitHub (SSH)").fill(`git@github.com:example/${app}.git`);
    await setup.getByRole("button", { name: "Comprobar repositorio" }).click();
    const detected = setup.getByText("Dockerfile detectado", { exact: false });
    const sourceError = setup.locator("#setup-error:visible, #deploy-key:visible");
    await detected.or(sourceError).first().waitFor({ timeout: 30000 });
    assert(await detected.isVisible(), await sourceError.allTextContents());
    await setup.getByLabel("Dominio público").fill(domain);
    await setup.getByLabel("Ruta de health check").fill("/health");
    await setup.getByRole("button", { name: "Registrar y desplegar" }).click();
    const operation = applications.getByRole("region", { name: `Registrar y desplegar · ${app}` });
    const ended = operation.locator("#operation-status").filter({ hasText: /pendiente de verificación|Falló|Resultado sin confirmar|Completado/ });
    await ended.waitFor({ timeout: 75000 });
    assert.match(await ended.textContent(), /pendiente de verificación/,
      await operation.locator("#operation-guidance").textContent());
    assert.equal(await operation.getByRole("link", { name: `https://${domain}` }).getAttribute("href"), `https://${domain}`);
    assert.deepEqual(errors, []);
    console.log("The browser enrolled the node after retrying its fingerprint and deployed a sample app to it");
  } finally {
    await browser.close();
  }
}

exercise(JSON.parse(fs.readFileSync(0, "utf8"))).catch(error => {
  console.error(error);
  process.exitCode = 1;
});
