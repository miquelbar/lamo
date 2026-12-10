"use strict";

const operationNames = {
  prepare: "Comprobar repositorio",
  create: "Registrar y desplegar",
  deploy: "Desplegar",
  rollback: "Volver a la versión anterior",
  logs: "Logs del contenedor",
  verify: "Comprobar URL",
};
const stepNames = {
  connect: "Conectar al nodo",
  source: "Autorizar el repositorio en GitHub",
  inspect: "Revisar la rama y detectar el tipo de build",
  register: "Registrar la aplicación",
  git: "Obtener el código y confirmar la revisión",
  build: "Construir y arrancar el contenedor",
  health: "Comprobar la salud del contenedor",
  route: "Activar la ruta en Caddy",
  finalize: "Confirmar la revisión activa",
  public: "Comprobar la URL pública por HTTPS",
  logs: "Leer los logs del contenedor",
};
const recoveryGuidance = {
  connect: "Comprueba la conexión SSH, la clave del servidor y el permiso para ejecutar Bover. Actualiza Bover en el nodo si desconoce esta operación.",
  source: "Revisa la URL SSH y el acceso de la deploy key al repositorio.",
  inspect: "Revisa que la rama exista y tenga un Dockerfile o docker-compose.yml en su raíz.",
  register: "Revisa el nombre, el dominio y si ya se usan en ese nodo.",
  git: "Comprueba el acceso de la deploy key y que la rama siga disponible.",
  build: "Abre el registro y corrige el error de construcción o de arranque antes de reintentar.",
  health: "Revisa que el contenedor escuche en el puerto indicado y que la ruta de salud devuelva HTTP 200.",
  route: "Revisa el estado de Caddy y el error de configuración en el registro.",
  finalize: "Consulta el registro y actualiza la flota para confirmar qué revisión quedó activa.",
  public: "Comprueba que el DNS apunte al nodo, que el certificado sea válido y que la ruta responda correctamente. Puedes repetir solo esta comprobación.",
  logs: "Comprueba que la app tenga un contenedor activo.",
};
let operationId = "";
let preparedId = "";
let pendingSourceId = "";
let operationRequest = false;
let operationPoll = false;
let lastFinishedOperation = "";

function storedOperation(key, value) {
  try {
    if (value !== undefined) sessionStorage.setItem("lamo-" + key, JSON.stringify(value));
    else return JSON.parse(sessionStorage.getItem("lamo-" + key));
  } catch {
    return null;
  }
}

function setupControl(name) {
  return byId("app-setup").elements.namedItem(name);
}

function showSetup(open, focus = true) {
  byId("app-setup").hidden = !open;
  byId("new-app").setAttribute("aria-expanded", String(open));
  if (focus) (open ? setupControl("node") : byId("new-app")).focus();
}

function syncOperationNodes() {
  const selector = setupControl("node");
  const names = fleet.nodes.filter(node => node.status === "online").map(node => node.name);
  const selected = selector.value || storedOperation("source-draft")?.node;
  if (JSON.stringify(names) !== JSON.stringify(Array.from(selector.options, option => option.value))) {
    selector.replaceChildren(...names.map(name => new Option(name, name)));
    if (names.includes(selected)) selector.value = selected;
  }
  selector.disabled = names.length === 0;
  byId("new-app").hidden = Boolean(fleet.demo) || !names.length;
  if (fleet.demo && !byId("app-setup").hidden) showSetup(false, false);
}

function appOperationButtons(app, key) {
  return `<span class="operation-actions app-actions">
    <button type="button" data-operation="deploy" data-operation-app="${escape(key)}">Desplegar</button>
    ${app.slot ? `<button type="button" data-operation="logs" data-operation-app="${escape(key)}">Ver logs</button>` : ""}
    ${app.rollback ? `<button type="button" data-operation="rollback" data-operation-app="${escape(key)}">Volver a la versión anterior</button>` : ""}
  </span>`;
}

function setupMessage(message) {
  const error = byId("setup-error");
  error.textContent = message || "";
  error.hidden = !message;
}

function sourceDraft() {
  return Object.fromEntries(["node", "name", "repo", "branch", "domain", "port", "healthcheck", "service"]
    .map(name => [name, setupControl(name).value.trim()]));
}

function enableSettings(enabled) {
  byId("app-settings").hidden = !enabled;
  for (const name of ["domain", "port", "healthcheck"]) setupControl(name).disabled = !enabled;
  setupControl("service").disabled = !enabled || byId("compose-service").hidden;
}

function renderSource(job) {
  if (job.id !== pendingSourceId) return;
  if (job.status === "blocked" && job.prepared) {
    byId("deploy-key-text").textContent = job.prepared.key;
    byId("deploy-key-link").href = job.prepared.settings_url;
    byId("deploy-key").hidden = false;
  }
  if (job.status === "success" && job.prepared && preparedId !== job.id) {
    preparedId = job.id;
    const saved = storedOperation("source-draft") ?? {};
    const builder = job.prepared.builder === "compose" ? "Docker Compose" : "Dockerfile";
    const services = job.prepared.services;
    byId("compose-service").hidden = !services.length;
    const selector = setupControl("service");
    const options = services.map(name => new Option(name, name));
    if (options.length > 1) options.unshift(new Option("Seleccionar un servicio", ""));
    selector.replaceChildren(...options);
    if (services.includes(saved.service)) selector.value = saved.service;
    byId("detected-source").textContent = `${builder} detectado · Revisión ${(job.prepared.commit ?? "").slice(0, 12)}`;
    setupControl("domain").value = saved.domain || "";
    setupControl("port").value = saved.port || job.prepared.port;
    setupControl("healthcheck").value = saved.port ? saved.healthcheck || "/" : job.prepared.healthcheck;
    enableSettings(true);
    storedOperation("source-draft", sourceDraft());
  }
  if (job.status === "failed") setupMessage(job.error);
  byId("check-source").disabled = job.status === "running";
}

function renderOperation(job) {
  byId("operation-panel").hidden = false;
  byId("operation-title").textContent = `${operationNames[job.action]} · ${job.name}`;
  const terminal = job.status !== "running";
  const labels = {
    running: "En curso", success: "Completado", failed: "Falló", blocked: "Requiere autorización",
    warning: "La URL está pendiente de verificación", uncertain: "Resultado sin confirmar",
  };
  const publicAttempt = job.public_attempt ? ` · Intento HTTPS ${Math.min(job.public_attempt + 1, 3)} de 3` : "";
  const recovery = job.recovery?.status === "recovering" ? " · Bover está reintentando la recarga de Caddy"
    : job.recovery?.status === "recovered" ? " · Bover recuperó la recarga de Caddy"
    : job.recovery?.status === "protected" ? " · La versión anterior sigue sirviendo tráfico" : "";
  const message = `${job.node} · ${labels[job.status]}${job.status === "running" ? publicAttempt : ""}${recovery}`;
  const status = byId("operation-status");
  if (status.textContent !== message) status.textContent = message;
  status.className = `operation-state ${job.status === "success" ? "good" : job.status === "failed" ? "bad" : ""}`;
  const steps = byId("operation-steps");
  const current = job.steps.indexOf(job.step);
  const markup = job.steps.map((step, index) => {
    const tone = job.status === "success" || index < current ? "good" : index > current ? "neutral"
      : job.status === "failed" ? "bad" : terminal ? "warn" : "blue";
    const text = { good: "Correcto", neutral: "Pendiente", bad: "Falló", warn: "Requiere revisión", blue: "En curso" }[tone];
    const label = job.action === "rollback" && step === "git" ? "Identificar la revisión anterior"
      : job.action === "rollback" && step === "build" ? "Arrancar el slot retenido" : stepNames[step];
    return `<li${index === current && !terminal ? ' aria-current="step"' : ""}><span>${label}</span>${pill("unknown", text).replace("neutral", tone)}</li>`;
  }).join("");
  if (steps.innerHTML !== markup) steps.innerHTML = markup;
  const guidance = byId("operation-guidance");
  const next = job.status === "uncertain" ? "Actualiza la flota y comprueba la revisión activa antes de volver a ejecutar la operación."
    : job.status === "blocked" ? "Añade la clave pública desde el formulario y vuelve a comprobar el repositorio."
    : recoveryGuidance[job.step];
  guidance.textContent = job.error ? `${job.error} ${next ?? ""}` : "";
  guidance.hidden = !job.error;
  const retry = byId("retry-operation");
  retry.hidden = !["failed", "warning"].includes(job.status);
  retry.textContent = job.status === "warning" ? "Volver a comprobar URL" : "Reintentar operación";
  byId("operation-release").hidden = !job.release;
  if (job.release) {
    const link = byId("operation-url");
    link.href = job.release.url;
    link.textContent = job.release.url;
    const parts = [
      job.release.commit && `Revisión ${job.release.commit.slice(0, 12)}`,
      job.release.slot && `Slot ${job.release.slot}`,
      job.release.http_status ? `HTTP ${job.release.http_status} en ${job.release.path}` : "Comprobación HTTPS pendiente",
    ].filter(Boolean);
    byId("operation-revision").textContent = parts.join(" · ");
  }
  const log = byId("operation-log");
  const logText = (job.log || "").split("\n").filter(line =>
    !/^LAMO_(?:STEP |SOURCE |RELEASE |DASHBOARD_CONNECTED)/.test(line)).join("\n");
  if (log.textContent !== logText) {
    const follow = log.scrollHeight - log.scrollTop - log.clientHeight < 28;
    log.textContent = logText || "Esperando salida de Bover…";
    if (follow) log.scrollTop = log.scrollHeight;
  }
}

async function operationFetch(path, data) {
  const options = data === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(data),
  };
  const response = await panelFetch(path, options);
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || "No se pudo completar la solicitud.");
  return result;
}

async function pollOperations() {
  if (!accessToken || fleet.demo || document.hidden || operationPoll) return;
  operationPoll = true;
  try {
    const jobs = await operationFetch("/api/operations");
    if (!jobs.length) return;
    if (!jobs.some(job => job.id === operationId)) operationId = jobs.find(job => job.status === "running")?.id ?? jobs[0].id;
    const history = byId("operation-history");
    const list = jobs.map(job => [job.id, `${operationNames[job.action]} · ${job.name} · ${clock.format(job.started * 1000)}`]);
    if (JSON.stringify(Array.from(history.options, option => [option.value, option.text])) !== JSON.stringify(list)) {
      history.replaceChildren(...list.map(([id, label]) => new Option(label, id)));
    }
    history.value = operationId;
    const requested = operationId;
    const source = jobs.find(job => job.id === pendingSourceId);
    if (source) renderSource(source);
    const job = await operationFetch(`/api/operations/${requested}`);
    if (operationId === requested) {
      renderOperation(job);
      if (job.status !== "running" && lastFinishedOperation !== job.id && ["create", "deploy", "rollback"].includes(job.action)) {
        lastFinishedOperation = job.id;
        fetchFleet(true);
      }
    }
  } catch {
    // A retried poll will recover once the local panel is reachable again.
  } finally {
    operationPoll = false;
  }
}

async function startOperation(request, button, onStart) {
  if (operationRequest) return;
  operationRequest = true;
  const error = request.action === "prepare" || request.action === "create" ? setupMessage : message => {
    const notice = byId("operation-guidance");
    byId("operation-panel").hidden = false;
    notice.textContent = message;
    notice.hidden = false;
  };
  button.disabled = true;
  let accepted = false;
  try {
    const job = await operationFetch("/api/operations", request);
    accepted = true;
    operationId = job.id;
    storedOperation("operation", operationId);
    onStart?.(job);
    renderOperation(job);
    if (job.action === "logs") byId("operation-details").open = true;
    if (job.action !== "prepare") {
      byId("operation-title").scrollIntoView({ block: "nearest" });
      byId("operation-title").focus({ preventScroll: true });
    }
  } catch (failure) {
    error(failure.message || "No se pudo conectar con el panel.");
  } finally {
    operationRequest = false;
    button.disabled = request.action === "prepare" && accepted;
  }
}

document.addEventListener("DOMContentLoaded", () => {
  const form = byId("app-setup");
  const saved = storedOperation("source-draft") ?? {};
  operationId = storedOperation("operation") || "";
  pendingSourceId = storedOperation("pending-source") || "";
  for (const name of ["name", "repo", "branch", "domain", "port", "healthcheck"]) {
    if (saved[name]) setupControl(name).value = saved[name];
  }
  if (pendingSourceId) showSetup(true, false);
  byId("new-app").addEventListener("click", () => showSetup(form.hidden));
  byId("close-setup").addEventListener("click", () => showSetup(false));
  form.addEventListener("input", event => {
    if (["node", "name", "repo", "branch"].includes(event.target.name)) {
      preparedId = pendingSourceId = "";
      storedOperation("pending-source", "");
      setupMessage("");
      byId("deploy-key").hidden = true;
      byId("check-source").disabled = false;
      enableSettings(false);
      setupControl("port").value = "";
    }
    storedOperation("source-draft", sourceDraft());
  });
  form.addEventListener("submit", event => {
    event.preventDefault();
    setupMessage("");
    preparedId = "";
    byId("deploy-key").hidden = true;
    enableSettings(false);
    const { node, name, repo, branch } = sourceDraft();
    storedOperation("source-draft", sourceDraft());
    startOperation({ action: "prepare", node, name, repo, branch }, byId("check-source"), job => {
      pendingSourceId = job.id;
      storedOperation("pending-source", job.id);
    });
  });
  byId("create-app").addEventListener("click", event => {
    if (!preparedId) return;
    const { domain, port, healthcheck, service } = sourceDraft();
    if (!domain || !(+port >= 1 && +port <= 65535) || !healthcheck.startsWith("/")) {
      setupMessage("Indica el dominio, un puerto entre 1 y 65535 y una ruta de health check que comience por /.");
      return;
    }
    if (!setupControl("service").disabled && !service) {
      setupMessage("Selecciona el servicio de Compose que recibirá el tráfico.");
      setupControl("service").focus();
      return;
    }
    setupMessage("");
    startOperation({ action: "create", source: preparedId, domain, port: Number(port), healthcheck, service }, event.currentTarget, () => {
      preparedId = pendingSourceId = "";
      storedOperation("pending-source", "");
      enableSettings(false);
      showSetup(false, false);
    });
  });
  byId("operation-history").addEventListener("change", event => {
    operationId = event.target.value;
    storedOperation("operation", operationId);
    pollOperations();
  });
  byId("retry-operation").addEventListener("click", event =>
    startOperation({ action: "retry", operation: operationId }, event.currentTarget, job => {
      if (job.action === "prepare") {
        pendingSourceId = job.id;
        storedOperation("pending-source", job.id);
        setupMessage("");
      }
    }));
  document.addEventListener("click", event => {
    const button = event.target.closest("[data-operation]");
    if (!button) return;
    const [node, name] = JSON.parse(button.dataset.operationApp);
    const action = button.dataset.operation;
    if (action === "rollback" && !window.confirm(`¿Volver a la versión anterior de ${name} en ${node}?`)) return;
    startOperation({ action, node, name }, button);
  });
  pollOperations();
  setInterval(pollOperations, 1500);
});
