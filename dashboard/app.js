"use strict";

const byId = id => document.getElementById(id);
const numbers = new Intl.NumberFormat("es-ES", { maximumFractionDigits: 1 });
const whole = new Intl.NumberFormat("es-ES", { maximumFractionDigits: 0 });
const clock = new Intl.DateTimeFormat("es-ES", { hour: "2-digit", minute: "2-digit" });
const windows = { "1h": [3600, "1 h"], "24h": [86400, "24 h"], "7d": [604800, "7 d"] };
const metrics = ["CPU", "RAM", "Disco"];
const dateTime = new Intl.DateTimeFormat("es-ES", { dateStyle: "short", timeStyle: "short" });
const pages = { maintenance: 0, node: 0, app: 0, infra: 0, incident: 0 };
const pageSizes = { maintenance: 8, node: 12, app: 12, infra: 12, incident: 6 };
const colours = ["#ffbd62", "#8ebdfc", "#74dfba"];
const statuses = {
  online: ["Conectado", "good"], healthy: ["Saludable", "good"], running: ["En ejecución", "blue"],
  warning: ["Degradado", "warn"], down: ["Detenido", "bad"], unreachable: ["Sin conexión", "bad"],
  partial: ["Sin telemetría", "warn"], unknown: ["Sin datos", "neutral"], absent: ["Sin instalar", "neutral"],
};
let fleet = { nodes: [], at: null, revision: -1 };
let activeWindow = "24h";
let activeMetric = 0;
let activeChartApp = "";
let order = { key: "name", direction: 1 };
let openApps = new Set();
const openInfra = new Set();
let autoTimer;
let requestInFlight = false;
let chartValue = { points: [], average: null, stamp: null };
let pointerX = null;
let securityActivity = null;
let securityRequest = null;
let securityKey = "";
let securityVisible = false;
let securityIP = "";
const openAlerts = new Set();
const accessPattern = /^[A-Za-z0-9_-]{43}$/;
const initialAccess = new URLSearchParams(location.hash.slice(1)).get("access");
let accessToken = accessPattern.test(initialAccess ?? "") ? initialAccess : null;
try {
  if (accessToken) sessionStorage.setItem("lamo-access", accessToken);
  else {
    const saved = sessionStorage.getItem("lamo-access");
    if (accessPattern.test(saved ?? "")) accessToken = saved;
  }
} catch {
  // Without tab storage the access link works until the page reloads.
}
if (initialAccess !== null) history.replaceState(null, "", "/");

async function panelFetch(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { ...options.headers, Authorization: `Bearer ${accessToken}` },
    redirect: "error",
  });
  if (response.status === 401) {
    accessToken = null;
    try { sessionStorage.removeItem("lamo-access"); } catch { /* Tab storage can be disabled. */ }
    status("Abre el enlace que imprime Lamo en la terminal para acceder al panel.");
  }
  return response;
}

const escape = value => String(value ?? "").replace(/[&<>"']/g, char =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[char]);
const fmt = value => value == null ? "—" : whole.format(value);
const percent = value => value == null ? "—" : `${numbers.format(value)} %`;
const bytes = value => {
  if (value == null) return "—";
  if (value >= 1024 ** 3) return `${numbers.format(value / 1024 ** 3)} GiB`;
  return `${numbers.format(value / 1024 ** 2)} MiB`;
};
const formatMetric = (value, metric) => metric === 0 ? percent(value) : bytes(value);
const countLabel = (count, singular, plural) => `${fmt(count)} ${count === 1 ? singular : plural}`;
const keyOf = app => JSON.stringify([app.node, app.name]);
const target = (kind, name) => `${kind}-${Array.from(name, char => char.codePointAt(0).toString(16)).join("-")}`;
const getApps = () => fleet.nodes.flatMap(node => (node.apps ?? []).map(app => ({ ...app, node: node.name, at: node.at })));
const mean = values => values.length ? values.reduce((sum, value) => sum + value, 0) / values.length : null;
const pill = (value, label) => {
  const [text, tone] = Object.hasOwn(statuses, value) ? statuses[value] : statuses.unknown;
  return `<span class="pill ${tone}"><span class="dot" aria-hidden="true"></span>${label ?? text}</span>`;
};
const refreshSelect = byId("interval");
const refreshButton = byId("refresh");

function paginate(kind, rows) {
  const size = pageSizes[kind];
  const last = Math.max(0, Math.ceil(rows.length / size) - 1);
  pages[kind] = Math.min(pages[kind], last);
  const current = pages[kind];
  const start = current * size;
  const pager = byId(kind + "-pager");
  const focused = document.activeElement?.dataset.pager === kind ? document.activeElement.dataset.step : null;
  pager.innerHTML = last ? `<span>${fmt(start + 1)}–${fmt(Math.min(start + size, rows.length))} de ${fmt(rows.length)}</span>
    <button type="button" data-pager="${kind}" data-step="-1" ${current === 0 ? "disabled" : ""}>Anterior</button>
    <button type="button" data-pager="${kind}" data-step="1" ${current === last ? "disabled" : ""}>Siguiente</button>` : "";
  if (focused) {
    const button = pager.querySelector(`[data-step="${focused}"]:not(:disabled)`) ?? pager.querySelector("button:not(:disabled)");
    button?.focus({ preventScroll: true });
  }
  return rows.slice(start, start + size);
}

function auditStale(app) {
  return Boolean(app.audit && app.deployed && app.audit.at < app.deployed);
}

function dateLabel(value) {
  return Number.isFinite(value) ? dateTime.format(value * 1000) : "—";
}

function auditLabel(app, showAge = true) {
  if (!app.audit) return "Sin auditoría";
  if (app.audit.status === "error") return "Error de escaneo";
  return `${fmt(app.audit.critical)} crít. · ${fmt(app.audit.high)} altas${showAge && auditStale(app) ? " · anterior" : ""}`;
}

function summary(apps) {
  const observed = fleet.nodes.filter(node => node.apps !== null).length;
  const connected = fleet.nodes.filter(node => ["online", "partial"].includes(node.status)).length;
  const healthy = apps.filter(app => app.status === "healthy").length;
  const traffic = apps.filter(app => app.traffic);
  const errors = traffic.reduce((total, app) => total + app.traffic.server, 0);
  byId("kpi-nodes").textContent = fleet.at ? `${connected} / ${fleet.nodes.length}` : "—";
  byId("hint-nodes").textContent = countLabel(fleet.nodes.length, "nodo en inventario", "nodos en inventario");
  byId("kpi-apps").textContent = observed || (fleet.at && !fleet.nodes.length) ? fmt(apps.length) : "—";
  byId("hint-apps").textContent = observed ? `${healthy} saludables · ${observed}/${fleet.nodes.length} nodos` : "Esperando datos de apps";
  byId("kpi-http").textContent = traffic.length ? fmt(traffic.reduce((total, app) => total + app.traffic.requests, 0)) : "—";
  byId("kpi-errors").textContent = traffic.length ? fmt(errors) : "—";
  byId("kpi-errors").disabled = !errors;
  byId("kpi-errors").classList.toggle("alert", errors > 0);
  const coverage = traffic.length && traffic.length !== apps.length ? ` · ${traffic.length}/${apps.length} apps` : "";
  byId("hint-http").textContent = traffic.length ? `Últimas 24 h${coverage}` : "Sin muestras de Caddy";
  byId("hint-errors").textContent = traffic.length
    ? `${fmt(traffic.reduce((total, app) => total + app.traffic.client, 0))} respuestas 4xx · 24 h`
    : "Sin muestras de Caddy";
  const drops = fleet.nodes.map(node => node.crowdsec?.dropped).filter(Number.isFinite);
  byId("kpi-dropped").textContent = drops.length ? fmt(drops.reduce((sum, count) => sum + count, 0)) : "—";
  byId("hint-dropped").textContent = drops.length ? `CrowdSec · ${drops.length}/${fleet.nodes.length} nodos` : "CrowdSec · Sin contador";
  const bans = fleet.nodes.map(node => node.fail2ban?.active).filter(Number.isFinite);
  byId("kpi-ssh-bans").textContent = bans.length ? fmt(bans.reduce((sum, count) => sum + count, 0)) : "—";
  byId("hint-ssh-bans").textContent = bans.length ? `Fail2ban · ${bans.length}/${fleet.nodes.length} nodos` : "Fail2ban · Sin contador";
  byId("subtitle").textContent = fleet.error ? "Inventario no disponible"
    : !fleet.at ? "Consultando el inventario de Lamo…"
    : fleet.nodes.length ? `${countLabel(fleet.nodes.length, "nodo", "nodos")} en el inventario de Lamo`
    : "Inventario sin nodos registrados";
}

function incidents(apps) {
  const issues = [];
  for (const node of fleet.nodes) {
    const nodeLink = "#" + target("node", node.name);
    const infraLink = "#" + target("infra", node.name);
    if (node.status !== "online") {
      issues.push([node.name, node.error ?? "Sin telemetría de este nodo.", nodeLink, node.status === "unreachable" ? "bad" : "warn"]);
      continue;
    }
    if (["down", "warning", "unknown"].includes(node.caddy)) {
      issues.push([node.name, `Caddy · ${statuses[node.caddy][0]}`, nodeLink, node.caddy === "down" ? "bad" : "warn"]);
    }
    const warning = maintenanceWarning(node);
    if (warning) issues.push([node.name, warning, "#maintenance", "warn"]);
    if (node.host?.disk >= 85) issues.push([node.name, `Disco raíz al ${percent(node.host.disk)}`, nodeLink, "warn"]);
    if (node.crowdsec?.engine === "down" || node.crowdsec?.bouncer === "down") {
      issues.push([node.name, "CrowdSec o su firewall está detenido", "#crowdsec", "warn", null, node.name]);
    }
    if (node.fail2ban?.status === "down") {
      issues.push([node.name, "Fail2ban está detenido", infraLink, "warn"]);
    }
  }
  for (const app of apps) {
    const link = "#" + target("app", keyOf(app));
    const flags = [];
    if (["down", "warning", "unknown"].includes(app.status)) flags.push(statuses[app.status][0]);
    if (hasOperatorBlock(app)) flags.push("Posible bloqueo de operadores en España");
    if (app.traffic?.server) flags.push(`${fmt(app.traffic.server)} errores 5xx en 24 h`);
    const failed = app.attempt?.status === "FAILED";
    if (failed) flags.push("Falló el último despliegue");
    if (app.audit?.critical > 0 && app.audit.status !== "error" && !auditStale(app)) {
      flags.push(countLabel(app.audit.critical, "CVE crítica", "CVEs críticas"));
    }
    const missingMount = app.volumes.some(volume => !volume.ready);
    if (missingMount) flags.push("Montaje LUKS2 sin verificar");
    if (app.volumes.some(volume => volume.ready && volume.declared === false)) flags.push("LUKS2 montado sin declaración");
    if (flags.length) {
      issues.push([app.name, [app.node, ...flags].join(" · "), link,
        app.status === "down" || failed || missingMount ? "bad" : "warn", keyOf(app)]);
    }
  }
  issues.sort((a, b) => Number(b[3] === "bad") - Number(a[3] === "bad"));
  byId("incident-count").textContent = fleet.error ? "Estado sin confirmar"
    : !fleet.at ? "Comprobando la flota…"
    : countLabel(issues.length, "incidencia detectada", "incidencias detectadas");
  byId("incident-list").innerHTML = paginate("incident", issues).map(([title, detail, href, tone, key, crowdNode]) =>
    `<a class="incident" href="${href}" ${href === "#maintenance" ? `data-maintenance="${escape(title)}"` : ""} ${key ? `data-incident-app="${escape(key)}"` : ""} ${crowdNode ? `data-crowd-node="${escape(crowdNode)}"` : ""}>
      <span class="dot ${tone}" aria-hidden="true"></span><span><strong>${escape(title)}</strong><small>${escape(detail)}</small></span></a>`
  ).join("") || (fleet.at && fleet.nodes.length && !fleet.error
    ? '<p class="incident-empty"><span class="good">Sin incidencias detectadas.</span></p>'
    : '<p class="incident-empty">El estado estará disponible al recibir datos de los nodos.</p>');
}

function options(select, initial, values) {
  const previous = select.value;
  select.replaceChildren(new Option(initial, ""), ...values.map(([value, name]) => new Option(name, value)));
  select.value = values.some(([value]) => value === previous) ? previous : "";
}

function filteredNodes(kind) {
  const query = byId(kind + "-search").value.trim().toLocaleLowerCase("es");
  return fleet.nodes.filter(node => [node.name, ...(kind === "infra" ? node.domains ?? [] : [])]
    .some(value => value.toLocaleLowerCase("es").includes(query)));
}

function maintenanceWarning(node) {
  const m = node.maintenance;
  if (!m) return "";
  return [
    m.failed && "Error de APT", m.degraded && "Arranque degradado",
    m.missing && "Historial incompleto", m.reboot && (m.schedule ? `Reinicio programado · ${dateLabel(m.schedule)}` : "Reinicio pendiente"),
    m.queued && countLabel(m.queued, "aviso en cola", "avisos en cola"),
    node.at - m.at > 900 && "Muestra antigua",
  ].filter(Boolean).join(" · ");
}

function maintenanceLink(node) {
  const m = node.maintenance;
  if (!m) return "—";
  const warning = maintenanceWarning(node);
  return `<a data-maintenance="${escape(node.name)}" href="#maintenance">${m.security == null ? "Seguridad sin datos" :
    countLabel(m.security, "parche de seguridad pendiente", "parches de seguridad pendientes")}</a>
    <span class="subline">Última actualización · ${dateLabel(m.last)}</span>
    ${warning ? pill("warning", warning) : ""}`;
}

function fillMaintenance() {
  const node = fleet.nodes.find(n => n.name === byId("maintenance-node").value);
  const m = node?.maintenance;
  const panel = byId("maintenance-detail");
  const info = byId("maintenance-time");
  const search = byId("maintenance-search");
  const type = byId("maintenance-type");
  const clear = byId("maintenance-clear");
  clear.hidden = !(search.value || type.value);
  search.disabled = type.disabled = !m;
  if (!m) {
    paginate("maintenance", []);
    info.textContent = "Historial del sistema";
    panel.textContent = !fleet.at ? "Esperando datos del nodo…" : !node ? "Selecciona un nodo disponible." :
      node.error ?? "Sin muestras. Comprueba bover-upgrades-notify.timer en el nodo.";
    return;
  }
  const warning = maintenanceWarning(node);
  const query = search.value.trim().toLocaleLowerCase("es");
  const rows = m.events.filter(e => (!type.value || type.value === e.action || (type.value === "Eliminación" && e.action === "Purga"))
    && [e.action, e.origin, e.detail].join(" ").toLocaleLowerCase("es").includes(query));
  info.textContent = `${rows.length} de ${m.events.length} eventos recientes · Muestra del ${dateLabel(m.at)}`;
  const hints = [
    m.failed && "Consulta apt-daily-upgrade.service.",
    m.degraded && "Comprueba Caddy y las aplicaciones activas.",
    m.missing && "Comprueba el acceso de Bover a los registros de APT y dpkg.",
    node.at - m.at > 900 && "Comprueba bover-upgrades-notify.timer.",
    m.queued && "Comprueba la conexión de Telegram.",
  ].filter(Boolean);
  panel.innerHTML = `${warning ? `<p class="maintenance-warning">${pill(m.failed || m.degraded ? "down" : "warning", warning)}
      ${hints.join(" ")}</p>` : ""}
    <dl class="maintenance-summary">
      <div><dt>Último arranque</dt><dd>${dateLabel(m.started)}<small>Kernel ${escape(m.kernel ?? "—")}</small></dd></div>
      <div><dt>Última actualización</dt><dd>${dateLabel(m.last)}<small>${m.reboot ? "Paquetes del sistema" : "Sin reinicio pendiente"}</small></dd></div>
      <div><dt>Parches de seguridad pendientes</dt><dd>${m.security == null ? "Sin datos" : fmt(m.security)}
        <small>${m.security == null ? "Comprueba los índices de APT" : "Consulta del " + dateLabel(m.checked)}</small></dd></div>
    </dl>
    ${detailTable("Historial del nodo", ["Fecha", "Operación", "Paquete o evento", "Origen"],
      paginate("maintenance", rows).map(e => [dateLabel(e.at), escape(e.action), escape(e.detail), escape(e.origin)]),
      m.events.length ? "No hay coincidencias. Cambia el tipo de evento o la búsqueda." : "Sin eventos registrados.")}`;
}

function resetMaintenance() {
  pages.maintenance = 0;
  fillMaintenance();
}

function fillNodes() {
  const load = (value, label) => !Number.isFinite(value) || value < 0 || value > 100 ? "—" :
    `<span class="load"><meter min="0" max="100" low="75" high="90" optimum="0" value="${value}" aria-label="${label}"></meter>${percent(value)}</span>`;
  const uptime = seconds => seconds == null ? "—" : seconds >= 86400
    ? `${Math.floor(seconds / 86400)} d ${Math.floor(seconds / 3600) % 24} h`
    : `${Math.floor(seconds / 3600)} h ${Math.floor(seconds / 60) % 60} min`;
  byId("node-rows").innerHTML = paginate("node", filteredNodes("node")).map(node => {
    const host = node.host ?? {};
    const caddy = node.caddy === "healthy" ? pill("healthy", "Responde") : pill(node.caddy);
    return `<tr id="${target("node", node.name)}"><th scope="row"><span class="row-title">${escape(node.name)}</span>
      <span class="subline">${escape(node.error ?? (host.cores ? countLabel(host.cores, "vCPU", "vCPU") : ""))}</span></th>
      <td>${pill(node.status)}</td><td>${load(host.cpu, "CPU")}</td><td>${load(host.ram, "RAM")}</td>
      <td>${load(host.disk, "Disco raíz")}</td><td>${fmt(node.apps?.length)}</td><td>${caddy}</td><td>${uptime(host.uptime)}</td><td>${maintenanceLink(node)}</td></tr>`;
  }).join("") || `<tr><td class="empty" colspan="9">${fleet.at ? (fleet.nodes.length ? "Ningún nodo coincide con la búsqueda." : "No hay nodos en el inventario.") : "Esperando el inventario…"}</td></tr>`;
}

function volumeState(volume) {
  const mounted = volume.ready ? pill("healthy", "Montado") : pill("warning", "Sin verificar");
  return `${mounted}${volume.declared === false ? '<span class="subline">Sin declaración en Bover</span>' : ""}`;
}

function volumeLine(volume) {
  return `${escape(volume.source)}${volume.mapper ? ` · ${escape(volume.mapper)}` : ""} · ${volumeState(volume)}`;
}

function detailTable(title, columns, rows, empty) {
  return `<section class="infra-block" aria-label="${title}"><h3>${title}</h3>
    ${rows.length ? `<div class="infra-table" role="region" aria-label="Tabla de ${title.toLowerCase()}" tabindex="0">
      <table aria-label="${title}"><thead><tr>${columns.map(column => `<th scope="col">${column}</th>`).join("")}</tr></thead>
      <tbody>${rows.map(([head, ...cells]) =>
        `<tr><th scope="row">${escape(head)}</th>${cells.map(cell => `<td>${cell}</td>`).join("")}</tr>`
      ).join("")}</tbody></table></div>` : `<p>${empty}</p>`}</section>`;
}

function nodeVolumes(node) {
  const byMount = new Map((node.host_volumes ?? []).map(volume =>
    [JSON.stringify([volume.source, volume.mapper]), { ...volume, apps: [] }]));
  for (const app of node.apps ?? []) {
    for (const volume of app.volumes) {
      const key = JSON.stringify([volume.source, volume.mapper]);
      const previous = byMount.get(key);
      const preferred = previous?.declared ? previous : volume;
      byMount.set(key, { ...preferred, apps: [...(previous?.apps ?? []), app.name] });
    }
  }
  return [...byMount.values()];
}

function fillInfra() {
  byId("infra-rows").innerHTML = paginate("infra", filteredNodes("infra")).map(node => {
    const id = target("infra", node.name);
    const volumes = nodeVolumes(node);
    const domainRows = (node.apps ?? []).flatMap(app =>
      app.domains.map(domain => [domain, escape(app.name),
        domain === app.domain ? "Principal" : "Redirección al principal"]));
    domainRows.sort(([left], [right]) => left.localeCompare(right));
    const volumeRows = volumes.map(volume =>
      [volume.mapper || "Sin mapper", escape(volume.source), escape(volume.apps.join(", ") || "Host"), volumeState(volume)]);
    const securityRows = [
      ["CrowdSec", `Motor ${pill(node.crowdsec?.engine)} · Firewall ${pill(node.crowdsec?.bouncer)}`,
        `${fmt(node.crowdsec?.dropped)} paquetes bloqueados · <a href="#crowdsec" data-crowd-node="${escape(node.name)}">Ver detalle</a>`],
      ["Fail2ban · SSH", pill(node.fail2ban?.status),
        `${fmt(node.fail2ban?.active)} activos · ${fmt(node.fail2ban?.total)} acumulados`],
    ];
    return `<details class="infra-node" id="${id}" ${openInfra.has(id) ? "open" : ""}>
      <summary>${escape(node.name)}<span>${node.apps === null ? "Sin telemetría" :
        `${countLabel(node.domains.length, "dominio", "dominios")} · ${countLabel(new Set(volumes.map(volume => volume.mapper || volume.source)).size, "volumen LUKS2", "volúmenes LUKS2")}`}</span></summary>
      <div class="infra-detail">${node.apps === null ? `<p>${escape(node.error ?? "Sin telemetría del nodo.")}</p>` : `
        <div class="infra-block"><p><strong>Caddy</strong> · ${node.caddy === "healthy" ? pill("healthy", "API de administración accesible") : pill(node.caddy)}</p></div>
        ${detailTable("Dominios configurados", ["Dominio", "Aplicación", "Tipo"], domainRows, "Sin dominios configurados.")}
        ${detailTable("Protección de red", ["Servicio", "Estado", "Bloqueos"], securityRows, "")}
        ${detailTable("Volúmenes LUKS2", ["Mapper", "Montaje", "Aplicaciones", "Estado"], volumeRows,
          node.host_volumes === null ? "No se pudo consultar la lista de montajes." : "Sin montajes detectados ni volúmenes declarados.")}`}
      </div></details>`;
  }).join("") || `<p class="infra-detail">${fleet.nodes.length ? "Ningún nodo coincide con la búsqueda." : "Sin datos de infraestructura."}</p>`;
}

function fillCrowdSec() {
  const panel = byId("crowdsec-detail");
  const selector = byId("crowdsec-node");
  const node = fleet.nodes.find(item => item.name === selector.value);
  const crowd = node?.crowdsec;
  byId("crowdsec-updated").textContent = node?.at ? `Muestra de las ${clock.format(node.at * 1000)}` : "Protección del nodo";
  if (!crowd) {
    panel.innerHTML = `<p>${escape(node?.error ?? (fleet.at ? "Sin datos de CrowdSec." : "Esperando datos del nodo…"))}</p>`;
    return;
  }
  const origins = crowd.origins ?? [];
  const totalByOrigin = origins.reduce((sum, row) => sum + (row.dropped ?? 0), 0);
  const rows = origins.map(row => {
    const share = totalByOrigin && row.dropped != null ? row.dropped / totalByOrigin * 100 : null;
    const portion = share == null ? "—"
      : `<span class="crowdsec-share"><meter max="100" value="${share}" aria-label="Proporción de paquetes bloqueados"></meter>${percent(share)}</span>`;
    return [row.origin, fmt(row.dropped), fmt(row.active), portion];
  });
  const missing = crowd.bouncer === "absent" ? "Firewall de CrowdSec sin instalar."
    : "El nodo no ha devuelto el desglose por origen.";
  panel.innerHTML = `<div class="crowdsec-status"><p><strong>Motor</strong> · ${pill(crowd.engine)}</p>
      <p><strong>Firewall</strong> · ${pill(crowd.bouncer)}</p></div>
    <dl class="crowdsec-counts">
      <div><dt>Paquetes procesados</dt><dd>${fmt(crowd.processed)}</dd></div>
      <div><dt>Paquetes bloqueados</dt><dd>${fmt(crowd.dropped)}</dd></div>
    </dl>
    ${detailTable("Bloqueos por origen", ["Origen", "Paquetes bloqueados", "Decisiones activas (IP)", "Proporción del desglose"], rows, missing)}`;
}

function alertDate(value) {
  const time = Date.parse(value);
  return Number.isFinite(time) ? dateLabel(time / 1000) : "—";
}

function renderCrowdActivity() {
  const output = byId("crowdsec-results");
  if (!securityActivity || securityActivity.error) {
    output.innerHTML = `<p role="status">${escape(securityActivity?.error ?? "Consultando alertas de CrowdSec…")}</p>`;
    return;
  }
  const { alerts, top, addresses, active_count, limited, active_limited, limit } = securityActivity;
  const topRows = top.map(row => [
    row.ip,
    fmt(row.alerts), fmt(row.events), fmt(row.bans),
    row.active ? `Activa${row.active.remaining ? " · " + escape(row.active.remaining) : ""}` : "—",
    `${row.targets.map(escape).join(", ") || "Sin destino registrado"}
      ${row.scenarios.length ? `<span class="subline">${row.scenarios.map(escape).join(", ")}</span>` : ""}`,
    `<button type="button" class="security-address" data-security-ip="${escape(row.ip)}">Ver alertas</button>`,
  ]);
  const search = byId("crowdsec-search").value.trim().toLocaleLowerCase("es");
  const alertRows = alerts.filter(row => (!securityIP || row.ip === securityIP) && (
    !search || [row.ip, row.scenario, ...row.targets.flatMap(target => [target.app, target.domain, target.service])]
      .some(value => value?.toLocaleLowerCase("es").includes(search))
  )).map(row => {
    const key = row.id ?? `${row.ip}-${row.at}`;
    const targets = [...new Set(row.targets.map(target => target.app || target.domain || target.service).filter(Boolean))];
    const attributes = [
      row.country && ["País", escape(row.country)],
      row.network && ["Red", escape(row.network)],
      row.id != null && ["Alerta", fmt(row.id)],
      ...row.targets.map(target => [
        target.app ? escape(target.app) : escape(target.domain || target.service || "Destino"),
        [target.app && target.domain, target.service, target.method, target.path, target.status && `HTTP ${target.status}`]
          .filter(Boolean).map(escape).join(" · ") || "—",
      ]),
    ].filter(Boolean);
    const context = attributes.length ? `<details class="security-detail" data-alert-key="${escape(key)}" ${openAlerts.has(String(key)) ? "open" : ""}>
      <summary>Ver contexto</summary><dl>${attributes.map(([label, value]) => `<dt>${label}</dt><dd>${value}</dd>`).join("")}</dl></details>` : "";
    return [
      row.ip, alertDate(row.at), escape(row.scenario || "Sin escenario"),
      targets.map(escape).join(", ") || "Sin destino registrado", fmt(row.events),
      `${row.bans ? countLabel(row.bans, "decisión de bloqueo", "decisiones de bloqueo") : "—"}${context}`,
    ];
  });
  const scope = limited ? ` · Muestra de las ${fmt(limit)} alertas más recientes` : "";
  output.innerHTML = `<div class="security-labels">
    <p><strong>${countLabel(alerts.length, "alerta", "alertas")}</strong>${scope}</p>
    <p><strong>${countLabel(addresses, "IP o rango con decisión de bloqueo", "IPs o rangos con decisión de bloqueo")}</strong></p>
    <p><strong>${active_count == null ? "—" : (active_limited ? "≥ " : "") + fmt(active_count)}</strong> IPs o rangos con bloqueo local activo</p>
  </div>
  ${detailTable("IPs bloqueadas con más alertas", ["IP o rango", "Alertas", "Eventos", "Bloqueos registrados", "Bloqueo activo", "Destino y escenario", "Acción"],
    topRows, "No hay IPs con decisiones de bloqueo en la muestra.")}
  ${securityIP ? `<p class="security-filter">Alertas de <strong>${escape(securityIP)}</strong>
    <button type="button" data-security-clear>Ver todas</button></p>` : ""}
  <div id="crowdsec-alerts">${detailTable("Alertas recientes", ["IP o rango", "Fecha", "Escenario", "App o destino", "Eventos", "Decisión y contexto"],
    alertRows, "No hay alertas para este filtro.")}</div>`;
}

async function loadCrowdActivity(force = false) {
  const node = byId("crowdsec-node").value;
  if (!securityVisible || !node || !accessToken) return;
  const window = byId("crowdsec-window").value;
  const query = new URLSearchParams({ node, window });
  const key = query.toString();
  if (!force && securityKey === key) return;
  if (securityKey !== key) {
    securityIP = "";
    byId("crowdsec-search").value = "";
    securityActivity = null;
    openAlerts.clear();
    renderCrowdActivity();
  }
  securityKey = key;
  securityRequest?.abort();
  const controller = new AbortController();
  securityRequest = controller;
  try {
    const response = await panelFetch(`/api/crowdsec?${query}`, { signal: controller.signal });
    if (!response.ok) throw new Error("crowdsec");
    const result = await response.json();
    if (securityRequest !== controller) return;
    securityActivity = result;
    renderCrowdActivity();
  } catch (error) {
    if (controller.signal.aborted) return;
    securityActivity = { error: "No se pudo consultar la actividad de CrowdSec. Actualiza el panel para reintentar." };
    renderCrowdActivity();
  }
}

function auditTable(audit) {
  if (!audit?.cves?.length) return "";
  const rank = { CRITICAL: 0, HIGH: 1 };
  const labels = { CRITICAL: "Crítica", HIGH: "Alta" };
  const severity = item => rank[item.severity] ?? 2;
  const rows = [...audit.cves].sort((a, b) => severity(a) - severity(b) ||
    String(a.id).localeCompare(String(b.id)) || String(a.package).localeCompare(String(b.package)));
  return `<div class="infra-table audit-table" role="region" aria-label="Tabla de vulnerabilidades" tabindex="0">
    <table aria-label="Vulnerabilidades de la última auditoría"><thead><tr>
      <th scope="col">CVE</th><th scope="col">Severidad</th><th scope="col">Paquete</th><th scope="col">Instalada</th><th scope="col">Corregida en</th>
    </tr></thead><tbody>${rows.map((entry, index) =>
      `<tr ${index > 0 && rows[index - 1].id !== entry.id ? "data-new-cve" : ""}>
        <th scope="row">${escape(entry.id)}</th><td class="${entry.severity === "CRITICAL" ? "bad" : "warn"}">${escape(labels[entry.severity] ?? entry.severity ?? "—")}</td>
        <td>${escape(entry.package)}</td><td>${escape(entry.installed ?? "—")}</td><td>${escape(entry.fixed ?? "—")}</td></tr>`
    ).join("")}</tbody></table></div>${audit.critical + audit.high > rows.length ?
      `<p>${fmt(rows.length)} de ${fmt(audit.critical + audit.high)} hallazgos de la última auditoría.</p>` : ""}`;
}

function hasOperatorBlock(app) {
  return app.operators?.domains.some(row => row.blocked > 0);
}

function operatorDetail(report) {
  if (!report || (!report.domains.length && report.complete)) return "";
  const domains = report.domains.map(row => {
    const status = row.blocked
      ? `<span class="warn">${fmt(row.blocked)} de ${fmt(row.total)} IP en listas · ${row.operators.map(escape).join(", ")}</span>`
      : report.complete ? "Sin coincidencias" : "Sin datos completos";
    return `<p>${escape(row.domain)} · ${status}</p>`;
  }).join("");
  return `<p><strong>Cloudflare · Operadores en España</strong> · ${dateLabel(report.at)} · Fuente: hayahora.futbol</p>
    ${domains}${report.complete ? "" : '<p class="warn">Faltan datos recientes de DNS o de operadores.</p>'}`;
}

function fillApps(revealKey) {
  const focused = document.activeElement?.dataset.app;
  const search = byId("search").value.trim().toLocaleLowerCase("es");
  const node = byId("node-filter").value;
  const apps = getApps().filter(app => (!node || app.node === node) &&
    [app.name, app.node, ...app.domains].some(value => value.toLocaleLowerCase("es").includes(search)));
  const averages = app => app.history[activeWindow]?.average ?? [];
  const sortValue = app => order.key === "name" ? app.name : /^[012]$/.test(order.key)
    ? averages(app)[Number(order.key)] : order.key === "deployed" ? app.deployed
    : order.key === "cves" ? (app.audit && app.audit.status !== "error" ? app.audit.critical * 100000 + app.audit.high : null)
    : app.traffic?.[order.key];
  apps.sort((a, b) => {
    const left = sortValue(a);
    const right = sortValue(b);
    if (left == null || right == null) return Number(left == null) - Number(right == null);
    return order.direction * (typeof left === "string" ? left.localeCompare(right) : left - right);
  });
  if (typeof revealKey === "string") {
    const index = apps.findIndex(app => keyOf(app) === revealKey);
    if (index >= 0) pages.app = Math.floor(index / pageSizes.app);
  }
  document.querySelectorAll("[data-sort]").forEach(button => {
    if (button.dataset.sort === order.key) button.parentElement.setAttribute("aria-sort", order.direction === 1 ? "ascending" : "descending");
    else button.parentElement.removeAttribute("aria-sort");
  });
  byId("app-period").textContent = `Consumo medio · ${windows[activeWindow][1]}. Tráfico de Caddy · 24 h.`;
  byId("app-rows").innerHTML = paginate("app", apps).map(app => {
    const key = keyOf(app);
    const id = target("app", key);
    const open = openApps.has(key);
    const traffic = app.traffic;
    return `<tr id="${id}"><td><button class="app-choice" type="button" data-app="${escape(key)}" aria-expanded="${open}" aria-controls="${id}-detail">${escape(app.name)}</button>
      <span class="subline">${escape(app.node)}${app.domain ? " · " + escape(app.domain) : ""}</span></td>
      <td>${pill(app.status)}${hasOperatorBlock(app) ? '<span class="subline warn">Posible bloqueo de operadores</span>' : ""}</td>
      ${metrics.map((_, metric) => `<td>${formatMetric(averages(app)[metric], metric)}</td>`).join("")}
      <td>${fmt(traffic?.requests)}</td><td>${fmt(traffic?.client)}</td><td>${traffic?.server
        ? `<button type="button" class="error-count bad" data-errors="${escape(key)}" aria-label="Ver ${fmt(traffic.server)} errores 5xx de ${escape(app.name)}">${fmt(traffic.server)}</button>`
        : fmt(traffic?.server)}</td>
      <td>${dateLabel(app.deployed)}${app.attempt?.status === "FAILED" ? '<span class="subline bad">Último intento fallido</span>' : ""}</td>
      <td class="${app.audit?.critical && !auditStale(app) ? "warn" : ""}">${auditLabel(app)}</td></tr>
      <tr class="detail" id="${id}-detail" ${open ? "" : "hidden"}><td colspan="10">
        <p><strong>Contenedor</strong> · ${escape(app.container)}${app.slot ? " · Slot " + escape(app.slot) : ""}</p>
        <p><strong>Dominios</strong> · ${app.domains.map(escape).join(", ") || "Sin dominios"}</p>
        ${operatorDetail(app.operators)}
        <p><strong>Despliegue activo</strong> · ${dateLabel(app.deployed)}${app.commit ? " · " + escape(String(app.commit).slice(0, 12)) : ""}</p>
        ${app.attempt ? `<p><strong>Último intento</strong> · ${escape(deployLabel(app.attempt.status))} · ${dateLabel(app.attempt.finished ?? app.attempt.started)}
          ${Number.isFinite(app.attempt.duration) ? " · " + numbers.format(app.attempt.duration) + " s" : ""}</p>` : ""}
        <p><strong>Última auditoría de Bover</strong> · ${auditLabel(app, false)}${app.audit ? " · " + dateLabel(app.audit.at) : ""}
          ${auditStale(app) ? " · Auditoría anterior al despliegue activo" : ""}
          ${app.audit?.behind > 0 ? " · " + countLabel(app.audit.behind, "commit pendiente", "commits pendientes") : ""}</p>
        ${auditTable(app.audit)}
        <p><strong>Tráfico Caddy</strong> · ${traffic ? `Muestra de las 24 h previas a las ${clock.format(traffic.at * 1000)}` : "Sin muestras recientes"}</p>
        ${app.volumes.map(volume => `<p><strong>LUKS2</strong> · ${volumeLine(volume)}</p>`).join("")}
        <button type="button" data-chart="${escape(key)}">Ver consumo en el gráfico</button>
        ${fleet.at && !fleet.demo ? appOperationButtons(app, key) : ""}
      </td></tr>`;
  }).join("") || `<tr><td class="empty" colspan="10">${node || search ? "Ninguna aplicación coincide con los filtros." :
    fleet.at ? "No hay aplicaciones detectadas en los nodos con telemetría." : "Esperando datos de aplicaciones…"}</td></tr>`;
  if (focused) byId("app-rows").querySelector(`[data-app="${CSS.escape(focused)}"]`)?.focus({ preventScroll: true });
}

function deployLabel(status) {
  return ({ SUCCESS: "Correcto", FAILED: "Fallido", IN_PROGRESS: "En curso", ROLLBACK: "Rollback", SKIPPED: "Omitido" })[status] ?? status;
}

function updateChart() {
  const apps = getApps().filter(app => !activeChartApp || keyOf(app) === activeChartApp);
  const series = apps.map(app => app.history[activeWindow]?.series ?? []);
  const average = mean(apps.map(app => app.history[activeWindow]?.average?.[activeMetric]).filter(Number.isFinite));
  const points = Array.from({ length: 24 }, (_, i) =>
    mean(series.map(rows => rows[i]?.[activeMetric]).filter(Number.isFinite)));
  const stamp = Math.max(...apps.map(app => app.at ?? 0), 0);
  chartValue = { points, average, stamp };
  byId("chart-subtitle").textContent = activeChartApp ? "Consumo medio por intervalo" : "Media de las apps con muestras";
  byId("chart-foot").textContent = average == null ? "Histórico de Bover" :
    `Media del periodo ${formatMetric(average, activeMetric)} · ${countLabel(apps.filter(app => Number.isFinite(app.history[activeWindow]?.average?.[activeMetric])).length, "app con muestras", "apps con muestras")}`;
  renderChart();
}

function renderChart() {
  const canvas = byId("chart");
  const { points, average, stamp } = chartValue;
  const { width, height } = canvas.getBoundingClientRect();
  if (!width || !height) return;
  const ratio = window.devicePixelRatio || 1;
  canvas.width = Math.round(width * ratio);
  canvas.height = Math.round(height * ratio);
  const ctx = canvas.getContext("2d");
  ctx.scale(ratio, ratio);
  byId("chart-point").hidden = true;
  const present = points.filter(Number.isFinite);
  byId("chart-empty").hidden = Boolean(present.length);
  byId("chart-empty").textContent = fleet.at ? "Sin muestras de esta métrica en el periodo." : "Esperando las primeras muestras…";
  canvas.setAttribute("aria-label", `${metrics[activeMetric]} · ${windows[activeWindow][1]} · Media ${formatMetric(average, activeMetric)}`);
  if (!present.length) return;
  const left = width < 400 ? 55 : 65;
  const right = width - 18;
  const top = 14;
  const bottom = height - 31;
  const max = Math.max(...present);
  const power = Math.max(1, 10 ** Math.floor(Math.log10(Math.max(1, max) / 4)));
  const tick = Math.ceil(Math.max(1, max) / (power * 4)) * power;
  const x = index => left + index / (points.length - 1) * (right - left);
  const y = value => bottom - value / (tick * 4) * (bottom - top);
  ctx.strokeStyle = "#304159";
  ctx.fillStyle = "#a4b4cb";
  ctx.font = "11px -apple-system, system-ui, sans-serif";
  ctx.textBaseline = "middle";
  ctx.textAlign = "right";
  for (let i = 0; i <= 4; i++) {
    const position = y(i * tick);
    ctx.beginPath();
    ctx.moveTo(left, position);
    ctx.lineTo(right, position);
    ctx.stroke();
    ctx.fillText(formatMetric(i * tick, activeMetric), left - 8, position);
  }
  const duration = windows[activeWindow][0];
  const stampAt = index => (stamp - duration + (index + 0.5) * duration / points.length) * 1000;
  const date = new Intl.DateTimeFormat("es-ES", { day: "numeric", month: "short" });
  const formatX = index => (activeWindow === "7d" ? date : clock).format(stampAt(index));
  for (const index of width < 400 ? [0, 11, 23] : [0, 6, 12, 18, 23]) {
    ctx.textAlign = index === 23 ? "right" : index === 0 ? "left" : "center";
    ctx.fillText(formatX(index), x(index), height - 13);
  }
  const colour = colours[activeMetric];
  const segments = [];
  let segment = [];
  points.forEach((value, index) => {
    if (value != null) segment.push([x(index), y(value)]);
    else if (segment.length) {
      segments.push(segment);
      segment = [];
    }
  });
  if (segment.length) segments.push(segment);
  ctx.lineWidth = 2;
  for (const run of segments) {
    const [startX, startY] = run[0];
    ctx.beginPath();
    ctx.moveTo(startX, bottom);
    run.forEach(([px, py]) => ctx.lineTo(px, py));
    ctx.lineTo(run.at(-1)[0], bottom);
    ctx.closePath();
    ctx.fillStyle = colour + "1b";
    ctx.fill();
    ctx.beginPath();
    ctx.moveTo(startX, startY);
    run.slice(1).forEach(([px, py]) => ctx.lineTo(px, py));
    ctx.strokeStyle = colour;
    ctx.stroke();
    if (run.length === 1) {
      ctx.beginPath();
      ctx.arc(startX, startY, 3, 0, Math.PI * 2);
      ctx.fillStyle = colour;
      ctx.fill();
    }
  }
  if (pointerX != null && pointerX >= left && pointerX <= right) {
    const index = Math.round((pointerX - left) / (right - left) * (points.length - 1));
    ctx.beginPath();
    ctx.setLineDash([3, 4]);
    ctx.moveTo(x(index), top);
    ctx.lineTo(x(index), bottom);
    ctx.strokeStyle = "#98aac4";
    ctx.stroke();
    ctx.setLineDash([]);
    if (points[index] != null) {
      ctx.beginPath();
      ctx.arc(x(index), y(points[index]), 4, 0, Math.PI * 2);
      ctx.fillStyle = colour;
      ctx.fill();
    }
    byId("chart-point").textContent = `${formatX(index)} · ${points[index] == null ? "Sin muestra" : formatMetric(points[index], activeMetric)}`;
    byId("chart-point").hidden = false;
  }
}

function render() {
  const apps = getApps();
  byId("demo").hidden = !fleet.demo;
  summary(apps);
  incidents(apps);
  options(byId("node-filter"), "Todos los nodos", fleet.nodes.map(node => [node.name, node.name]));
  options(byId("chart-app"), "Todas las apps", apps.map(app => [keyOf(app), `${app.name} · ${app.node}`]));
  activeChartApp = byId("chart-app").value;
  syncOperationNodes();
  syncNodeEnrollment();
  fillNodes();
  fillApps();
  fillInfra();
  const maintenance = byId("maintenance-node");
  const previous = maintenance.value;
  maintenance.replaceChildren(...fleet.nodes.map(node => new Option(node.name, node.name)));
  if (previous && !fleet.nodes.some(node => node.name === previous)) {
    const unavailable = new Option(previous + " · No disponible", previous);
    unavailable.disabled = true;
    maintenance.prepend(unavailable);
  }
  if (previous) maintenance.value = previous;
  maintenance.disabled = !fleet.nodes.length;
  fillMaintenance();
  const crowdSelect = byId("crowdsec-node");
  const selectedNode = crowdSelect.value;
  crowdSelect.replaceChildren(...fleet.nodes.map(node => new Option(node.name, node.name)));
  if (fleet.nodes.some(node => node.name === selectedNode)) crowdSelect.value = selectedNode;
  crowdSelect.disabled = fleet.nodes.length === 0;
  fillCrowdSec();
  loadCrowdActivity(true);
  updateChart();
}

function status(error) {
  byId("error").hidden = !error;
  byId("error").textContent = error || "";
  const updated = byId("updated");
  const time = fleet.at ? new Date(fleet.at * 1000) : null;
  updated.dateTime = time?.toISOString() ?? "";
  const [done, total] = fleet.progress ?? [0, 0];
  const label = fleet.refreshing ? (total ? `Consultando ${done}/${total} nodos` : "Actualizando…") : time ? `Datos de las ${clock.format(time)}` : "";
  if (updated.textContent !== label) updated.textContent = label;
  refreshButton.disabled = Boolean(fleet.refreshing);
}

async function fetchFleet(refresh = false) {
  if (requestInFlight) return;
  if (!accessToken) {
    status("Abre el enlace que imprime Lamo en la terminal para acceder al panel.");
    return;
  }
  requestInFlight = true;
  try {
    if (refresh) {
      const response = await panelFetch("/api/refresh", { method: "POST" });
      if (!response.ok) throw new Error("refresh");
    }
    const response = await panelFetch("/api/status");
    if (!response.ok) throw new Error("status");
    const next = await response.json();
    if (fleet.revision !== next.revision) {
      const data = await panelFetch("/api/fleet");
      if (!data.ok) throw new Error("fleet");
      fleet = await data.json();
      render();
    } else {
      fleet = { ...fleet, ...next };
    }
    status(fleet.error);
  } catch {
    fleet.refreshing = false;
    if (accessToken) status("El panel ha perdido la conexión local. Comprueba que Lamo siga abierto y pulsa Actualizar.");
  } finally {
    requestInFlight = false;
  }
}

function setSchedule() {
  clearInterval(autoTimer);
  const milliseconds = Number(refreshSelect.value);
  if (milliseconds >= 60000) {
    autoTimer = setInterval(() => {
      if (!document.hidden && !fleet.refreshing) fetchFleet(true);
    }, milliseconds);
  }
}
try {
  const saved = localStorage.getItem("lamo-refresh");
  if (Array.from(refreshSelect.options).some(option => option.value === saved)) refreshSelect.value = saved;
} catch {
  // The selector still works when browser storage is disabled.
}

refreshSelect.addEventListener("change", () => {
  try { localStorage.setItem("lamo-refresh", refreshSelect.value); } catch { /* Optional preference storage. */ }
  setSchedule();
});
refreshButton.addEventListener("click", () => fetchFleet(true));
function resetApps() {
  pages.app = 0;
  fillApps();
}
byId("search").addEventListener("input", resetApps);
byId("maintenance-clear").addEventListener("click", () => {
  byId("maintenance-search").value = "";
  byId("maintenance-type").value = "";
  resetMaintenance();
  byId("maintenance-search").focus();
});
byId("maintenance-node").addEventListener("change", resetMaintenance);
byId("maintenance-search").addEventListener("input", resetMaintenance);
byId("maintenance-type").addEventListener("change", resetMaintenance);
byId("crowdsec-node").addEventListener("change", () => {
  fillCrowdSec();
  loadCrowdActivity();
});
byId("crowdsec-window").addEventListener("change", () => loadCrowdActivity());
byId("crowdsec-search").addEventListener("input", renderCrowdActivity);
byId("crowdsec-results").addEventListener("toggle", event => {
  const key = event.target.dataset?.alertKey;
  if (key == null) return;
  if (event.target.open) openAlerts.add(key);
  else openAlerts.delete(key);
}, true);
new IntersectionObserver(([entry]) => {
  securityVisible = entry.isIntersecting;
  if (securityVisible) loadCrowdActivity(true);
}, { rootMargin: "160px" }).observe(byId("crowdsec-activity"));
byId("node-filter").addEventListener("change", resetApps);
byId("node-search").addEventListener("input", () => { pages.node = 0; fillNodes(); });
byId("infra-search").addEventListener("input", () => { pages.infra = 0; fillInfra(); });
byId("infra-rows").addEventListener("toggle", event => {
  if (!(event.target instanceof HTMLDetailsElement)) return;
  if (event.target.open) openInfra.add(event.target.id);
  else openInfra.delete(event.target.id);
}, true);
byId("chart-app").addEventListener("change", event => {
  activeChartApp = event.target.value;
  updateChart();
});

function setPressed(button, attribute) {
  document.querySelectorAll(`[${attribute}]`).forEach(control => control.setAttribute("aria-pressed", control === button));
}

document.addEventListener("click", event => {
  const windowButton = event.target.closest("[data-window]");
  const metricButton = event.target.closest("[data-metric]");
  const sortButton = event.target.closest("[data-sort]");
  const appButton = event.target.closest("[data-app]");
  const chartButton = event.target.closest("[data-chart]");
  const incident = event.target.closest(".incident, [data-maintenance]");
  const pager = event.target.closest("[data-pager]");
  const crowdLink = event.target.closest("[data-crowd-node]");
  const address = event.target.closest("[data-security-ip]");
  const clearAddress = event.target.closest("[data-security-clear]");
  if (address) {
    securityIP = address.dataset.securityIp;
    byId("crowdsec-search").value = "";
    renderCrowdActivity();
    byId("crowdsec-alerts").scrollIntoView();
    byId("crowdsec-alerts").querySelector("[tabindex]")?.focus({ preventScroll: true });
  } else if (clearAddress) {
    securityIP = "";
    renderCrowdActivity();
    byId("crowdsec-alerts").querySelector("[tabindex]")?.focus({ preventScroll: true });
  } else if (crowdLink) {
    byId("crowdsec-node").value = crowdLink.dataset.crowdNode;
    fillCrowdSec();
    loadCrowdActivity();
  } else if (pager) {
    const kind = pager.dataset.pager;
    pages[kind] += Number(pager.dataset.step);
    if (kind === "app") fillApps();
    if (kind === "node") fillNodes();
    if (kind === "infra") fillInfra();
    if (kind === "maintenance") fillMaintenance();
    if (kind === "incident") incidents(getApps());
  } else if (windowButton) {
    activeWindow = windowButton.dataset.window;
    setPressed(windowButton, "data-window");
    fillApps();
    updateChart();
  } else if (metricButton) {
    activeMetric = Number(metricButton.dataset.metric);
    setPressed(metricButton, "data-metric");
    updateChart();
  } else if (sortButton) {
    const key = sortButton.dataset.sort;
    order = { key, direction: order.key === key ? -order.direction : key === "name" ? 1 : -1 };
    resetApps();
  } else if (appButton) {
    const key = appButton.dataset.app;
    const open = !openApps.has(key);
    if (open) openApps.add(key);
    else openApps.delete(key);
    appButton.setAttribute("aria-expanded", open);
    byId(appButton.getAttribute("aria-controls")).hidden = !open;
  } else if (chartButton) {
    activeChartApp = chartButton.dataset.chart;
    byId("chart-app").value = activeChartApp;
    updateChart();
    byId("chart-app").focus({ preventScroll: true });
    byId("usage-title").scrollIntoView();
  } else if (incident?.dataset.maintenance) {
    byId("maintenance-node").value = incident.dataset.maintenance;
    byId("maintenance-type").value = "";
    byId("maintenance-search").value = "";
    resetMaintenance();
  } else if (incident?.dataset.incidentApp) {
    byId("search").value = "";
    byId("node-filter").value = "";
    openApps.add(incident.dataset.incidentApp);
    fillApps(incident.dataset.incidentApp);
  } else if (incident) {
    const id = incident.hash.slice(1);
    const kind = id.startsWith("infra-") ? "infra" : "node";
    byId(kind + "-search").value = "";
    const index = fleet.nodes.findIndex(node => target(kind, node.name) === id);
    if (index < 0) return;
    pages[kind] = Math.floor(index / pageSizes[kind]);
    if (kind === "infra") {
      openInfra.add(id);
      fillInfra();
    } else {
      fillNodes();
    }
  }
});
function updateNav() {
  const hash = location.hash || "#main";
  document.querySelectorAll("nav a").forEach(link => {
    if (link.hash === hash) link.setAttribute("aria-current", "location");
    else link.removeAttribute("aria-current");
  });
}
window.addEventListener("hashchange", updateNav);
const chart = byId("chart");
chart.addEventListener("pointermove", event => {
  pointerX = event.offsetX;
  renderChart();
});
chart.addEventListener("pointerleave", () => {
  pointerX = null;
  renderChart();
});
new ResizeObserver(renderChart).observe(byId("chart-wrap"));
updateNav();
render();
fetchFleet();
setSchedule();
setInterval(() => {
  if ((fleet.refreshing || awaitingNewNode()) && !document.hidden) fetchFleet();
}, 1250);
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) fetchFleet();
});

const errorsDialog = byId("http-errors");
const errorsApp = byId("errors-app");
const errorsList = byId("errors-list");
const errorTime = new Intl.DateTimeFormat("es-ES", { dateStyle: "short", timeStyle: "medium" });
let errorQuery;

function openErrors(key) {
  const apps = getApps().filter(app => app.traffic?.server).sort((a, b) => b.traffic.server - a.traffic.server);
  errorsApp.replaceChildren(...apps.map(app =>
    new Option(`${app.name} · ${app.node} (${fmt(app.traffic.server)})`, keyOf(app))));
  if (key) errorsApp.value = key;
  if (!errorsApp.value) return;
  errorsDialog.showModal();
  loadErrors();
}

async function queryErrors(target, event = "") {
  const [node, app] = JSON.parse(errorsApp.value);
  const params = new URLSearchParams({ node, app });
  if (event) params.set("event", event);
  const { signal } = errorQuery;
  target.textContent = event ? "Consultando Docker…" : "Consultando Caddy…";
  try {
    const response = await panelFetch("/api/errors?" + params, { signal });
    if (!response.ok) throw new Error();
    const data = await response.json();
    if (signal.aborted) return;
    if (!data.error) return data;
    target.textContent = data.error;
  } catch {
    if (!signal.aborted) target.textContent = "No se pudo completar la consulta. Vuelve a intentarlo.";
  }
}

async function loadErrors() {
  errorQuery?.abort();
  errorQuery = new AbortController();
  const app = getApps().find(item => keyOf(item) === errorsApp.value);
  if (!app?.traffic) {
    errorsList.textContent = "La muestra ya no está disponible.";
    return;
  }
  const data = await queryErrors(errorsList);
  if (!data) return;
  const groups = new Map();
  for (const event of data.events) {
    const key = `${event.status} ${event.method} ${event.route}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(event);
  }
  const stamp = ts => errorTime.format(new Date(ts * 1000));
  const count = data.events.length === app.traffic.server
    ? countLabel(data.events.length, "respuesta", "respuestas")
    : `${fmt(data.events.length)} en los registros · ${fmt(app.traffic.server)} en la muestra`;
  errorsList.innerHTML = `<p>${count} · Muestra del ${stamp(app.traffic.at)}</p>
    ${data.partial ? '<p class="warn">Se muestran las 100 respuestas más recientes.</p>'
      : data.events.length < app.traffic.server
        ? '<p class="warn">Faltan registros de esta muestra en los archivos disponibles de Caddy.</p>' : ""}
    ${data.events.length ? "<p>Abre una petición para consultar los diagnósticos de Docker cercanos en el tiempo.</p>" : ""}
    ${[...groups.values()].map(events => {
      const first = events[0];
      return `<section class="error-group"><h3><span class="bad">${escape(first.status)}</span> ${escape(first.method)} ${escape(first.route)}
        <small>× ${events.length}</small></h3>
        ${events.map(event => `<details data-event="${escape(event.id)}">
          <summary>${stamp(event.ts)} · ${fmt(event.ms)} ms</summary><div></div></details>`).join("")}</section>`;
    }).join("")}`;
}

errorsList.addEventListener("toggle", async event => {
  const row = event.target;
  if (!row.open || !row.dataset.event || row.dataset.loaded) return;
  row.dataset.loaded = "1";
  const target = row.querySelector("div");
  const data = await queryErrors(target, row.dataset.event);
  if (!data) {
    delete row.dataset.loaded;
    return;
  }
  target.innerHTML = data.available.length
    ? `<p>Docker · ${escape(data.available.join(", "))} · Margen de 5 s. La coincidencia temporal no confirma la causa.</p>
       ${data.lines.map(line => `<p><code>${escape(line.time)} · ${escape(line.slot)} · ${escape(line.detail)}</code></p>`).join("")
         || "<p>Sin diagnósticos reconocibles en las líneas disponibles.</p>"}`
    : "<p>Sin registros de Docker accesibles para esta aplicación.</p>";
}, true);
byId("kpi-errors").addEventListener("click", () => openErrors());
byId("app-rows").addEventListener("click", event => {
  const button = event.target.closest("[data-errors]");
  if (button) openErrors(button.dataset.errors);
});
errorsApp.addEventListener("change", loadErrors);
byId("errors-close").addEventListener("click", () => errorsDialog.close());
errorsDialog.addEventListener("close", () => {
  errorQuery?.abort();
  errorsList.replaceChildren();
});
