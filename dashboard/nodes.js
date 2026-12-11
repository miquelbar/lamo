"use strict";

const nodeSetup = document.getElementById("node-setup");
const nodeSetupFields = nodeSetup.elements;
let checkedNode = false;
let registeredNode = null;
let enrollmentBusy = false;
let trackNewNode = 0;

function nodeStep(step, label, colour = "muted", current = false) {
  const state = byId(`node-${step}-state`);
  state.textContent = label;
  state.className = colour;
  if (current) state.parentElement.setAttribute("aria-current", "step");
  else state.parentElement.removeAttribute("aria-current");
}

function nodeMessage(message, error = false) {
  const status = byId("node-setup-status");
  if (status.textContent !== message) status.textContent = message;
  status.classList.toggle("bad", error);
}

function syncNodeEnrollment() {
  byId("new-node").hidden = !accessToken || fleet.revision < 0 || fleet.demo;
  if (!registeredNode) return;
  const node = fleet.nodes.find(item => item.name === registeredNode.name);
  byId("view-new-node").hidden = !node;
  byId("refresh-new-node").hidden = node?.status === "online";
  if (!node) return;
  const address = registeredNode.host.includes(":") ? `[${registeredNode.host}]` : registeredNode.host;
  const connection = `${registeredNode.user}@${address}:${registeredNode.port}`;
  if (node.status === "online") {
    nodeMessage(`${node.name} añadido. SSH ${connection}. La telemetría de la flota ya está disponible.`);
  } else {
    const next = registeredNode.bover
      ? "Revisa la incidencia del nodo y vuelve a comprobar su estado."
      : "Instala o actualiza Bover y comprueba su acceso por sudo antes de desplegar.";
    nodeMessage(`${node.name} añadido. SSH ${connection}. ${next}`);
  }
}

function awaitingNewNode() {
  return Date.now() < trackNewNode && !fleet.nodes.some(node => node.name === registeredNode?.name);
}

function syncNodeSetupControls() {
  for (const name of ["name", "host", "user", "port", "runtime", "fingerprint"]) {
    nodeSetupFields.namedItem(name).disabled =
      enrollmentBusy || Boolean(registeredNode) || (name === "fingerprint" && byId("node-trust").hidden);
  }
  byId("close-node-setup").disabled = enrollmentBusy;
  byId("new-node").disabled = enrollmentBusy;
  byId("check-node").hidden = Boolean(registeredNode);
  byId("check-node").disabled = enrollmentBusy;
  byId("register-node").hidden = !checkedNode || Boolean(registeredNode);
  byId("register-node").disabled = enrollmentBusy;
}

function resetNodeVerification() {
  checkedNode = false;
  byId("check-node").textContent = "Comprobar conexión";
  nodeStep("ssh", "Pendiente");
  nodeStep("bover", "Pendiente");
  nodeStep("registry", "Pendiente");
  nodeMessage("Usaremos la configuración SSH de este equipo.");
}

function showNodeTrust(visible) {
  byId("node-trust").hidden = !visible;
  const field = nodeSetupFields.namedItem("fingerprint");
  field.required = visible;
  if (!visible) field.value = "";
}

function toggleNodeSetup(open) {
  if (enrollmentBusy) return;
  nodeSetup.hidden = !open;
  byId("new-node").setAttribute("aria-expanded", String(open));
  if (open) {
    nodeSetup.reset();
    registeredNode = null;
    trackNewNode = 0;
    byId("view-new-node").hidden = true;
    byId("refresh-new-node").hidden = true;
    showNodeTrust(false);
    resetNodeVerification();
    syncNodeSetupControls();
    nodeSetupFields.namedItem("name").focus();
  } else {
    byId("new-node").focus();
  }
}

async function submitNodeSetup(action) {
  if (enrollmentBusy || registeredNode || (action === "add" && !checkedNode) || !nodeSetup.reportValidity()) return;
  const fields = Object.fromEntries(new FormData(nodeSetup));
  fields.port = Number(fields.port);
  fields.fingerprint = fields.fingerprint?.trim() ?? "";
  enrollmentBusy = true;
  syncNodeSetupControls();
  const step = action === "check" ? "ssh" : "registry";
  nodeStep(step, action === "check" ? "Comprobando…" : "Guardando…", "blue", true);
  nodeMessage(action === "check" ? "Comprobando el servidor…" : "Confirmando la conexión y guardando el nodo…");
  try {
    const response = await panelFetch("/api/nodes", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...fields, action }),
    });
    let result;
    try { result = await response.json(); } catch { result = {}; }
    if (!response.ok) throw new Error(result.error || "No se pudo completar el alta desde el panel.");
    if (result.status === "fingerprint_required") {
      checkedNode = false;
      showNodeTrust(true);
      nodeStep("ssh", "Falta la huella", "warn", true);
      nodeStep("bover", "Pendiente");
      nodeStep("registry", "Pendiente");
      nodeMessage("Es la primera conexión a este servidor.");
      return;
    }
    nodeStep("ssh", "Verificado", "good");
    nodeStep("bover", result.bover ? "Disponible" : "Requiere revisión", result.bover ? "good" : "warn");
    if (result.status === "verified") {
      checkedNode = true;
      nodeStep("registry", "Listo para añadir");
      nodeMessage(result.bover ? "Puedes añadir el nodo y comprobar su telemetría en la flota." :
        "Puedes añadir el nodo. Revisa la instalación de Bover y sus permisos antes de desplegar.");
    } else if (result.status === "registered") {
      registeredNode = { ...fields, name: result.name, bover: result.bover };
      trackNewNode = Date.now() + 120000;
      nodeStep("registry", "Añadido", "good");
      nodeMessage(`${result.name} añadido. Esperando la primera comprobación de la flota…`);
      syncNodeEnrollment();
      fetchFleet();
    }
  } catch (error) {
    checkedNode = false;
    nodeStep(step, "Falló", "bad", true);
    nodeMessage(error instanceof TypeError ? "No se pudo contactar con el panel. Comprueba que Lamo siga abierto." : error.message, true);
  } finally {
    byId("check-node").textContent = checkedNode ? "Volver a comprobar" : "Reintentar conexión";
    enrollmentBusy = false;
    syncNodeSetupControls();
    if (!byId("node-trust").hidden && !checkedNode && !registeredNode) nodeSetupFields.namedItem("fingerprint").focus();
  }
}

document.addEventListener("DOMContentLoaded", () => {
  byId("new-node").addEventListener("click", () => toggleNodeSetup(nodeSetup.hidden));
  byId("close-node-setup").addEventListener("click", () => toggleNodeSetup(false));
  nodeSetup.addEventListener("input", event => {
    if (["host", "port"].includes(event.target.name)) showNodeTrust(false);
    resetNodeVerification();
    syncNodeSetupControls();
  });
  nodeSetup.addEventListener("submit", event => {
    event.preventDefault();
    submitNodeSetup("check");
  });
  byId("register-node").addEventListener("click", () => submitNodeSetup("add"));
  byId("view-new-node").addEventListener("click", () => {
    const search = byId("node-search");
    search.value = registeredNode.name;
    search.dispatchEvent(new Event("input"));
    search.focus();
  });
  byId("refresh-new-node").addEventListener("click", () => {
    trackNewNode = Date.now() + 120000;
    fetchFleet(true);
  });
});
