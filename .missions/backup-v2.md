# Misión · Backups cifrados v2 de Lamo y Bover

Implementación disponible para validación del piloto. La primera adopción será en una única aplicación piloto, con la programación **desactivada por defecto**. Usar `demo` en ejemplos y pruebas. Mantener la identidad, rutas, horarios reales y credenciales del piloto fuera del repositorio. Esta misión no autoriza cambios en nodos reales, activación de backups ni publicación.

## Resultado esperado

El operador puede preparar las fuentes, hacer una copia manual, comprobar su recuperación fuera del VPS y después activar o desactivar la programación de cada aplicación sin redesplegarla. Instalar o actualizar Lamo/Bover, configurar R2, declarar fuentes o reiniciar el nodo nunca activa v2 por sí solo. Conservar la decisión del operador entre actualizaciones.

Lamo se ejecuta en la estación y delega por SSH. Bover ejecuta las copias en el nodo, sin scripts de aplicación ni demonio residente adicional. Presupuesto de referencia de 1 vCPU y 1 GB de RAM compartidos con la aplicación. Mantener el panel en localhost.

## 1. Inspección y compatibilidad

Antes de editar, resumir el flujo actual y los puntos de integración. Revisar en `lamo` la CLI y el transporte SSH, en `scripts/bover-cli.py` el manifiesto, los comandos backup, vault, SigV4, systemd, estados, alertas, rotación y reintentos, y en `scripts/bover_volume.py` la resolución de volúmenes. Revisar también el instalador, las vistas de estado y las pruebas. Reutilizar las operaciones existentes en Python.

| Estado persistido por app | Programación efectiva |
|---|---|
| Sin bloque backup | Conservar v1 según auto_backup. Sin activación previa queda apagada. |
| Bloque backup con enabled ausente o false | Apagada, incluso si auto_backup sigue siendo true. |
| Bloque backup con enabled true | Solo las modalidades v2 explícitamente habilitadas. Excluir la app del lote v1. |
| Bloque inválido | Rechazar el cambio antes de guardarlo y conservar el estado válido anterior. Si se detecta en disco, avisar y omitir la app sin recurrir a v1. |

Nunca insertar un bloque v2 por defecto en apps v1 existentes. Informar al migrar una app con v1 activo de que un bloque v2 desactivado suspende su programación. Evitar que retirar el bloque reactive v1 inadvertidamente. Documentar la vuelta explícita a v1 y mantener acceso a archivos históricos, listado, verificación y rotación v1.

## 2. Contrato de app.json y CLI

Ejemplo preparado para una app de prueba. Los interruptores de modalidad son preferencias guardadas. El interruptor general prevalece sobre ambos.

```json
{
  "backup": {
    "enabled": false,
    "sources": [
      {
        "target": "/data",
        "sqlite": ["main.sqlite"],
        "dirs": ["blobs"]
      }
    ],
    "intraday": {
      "enabled": true,
      "interval_minutes": 30,
      "include_dirs": false
    },
    "daily": {
      "enabled": true,
      "time_utc": "03:00",
      "include_dirs": true
    }
  }
}
```

- Admitir varias fuentes. Resolver cada target de contenedor contra un único bind declarado y su entrada en encrypted_volumes. Las rutas interiores son relativas a esa raíz. No inferir rutas de producción ni escoger el primer volumen.
- Validar tipos estrictos, modalidades, intervalos de 15, 20 o 30 minutos, hora UTC HH:MM, fuentes efectivas no vacías, duplicados y solapamientos. Una modalidad ausente queda apagada. Rechazar la activación sin modalidades. Permitir guardar preferencias apagadas antes de configurar R2.
- Rechazar rutas absolutas interiores, escapes, enlaces simbólicos, archivos especiales, montajes anidados ajenos y recursión sobre temporales. Evitar cambios de ruta entre validación y apertura. No crear una SQLite vacía si falta el original.
- Proponer esta interfaz conservando la sintaxis posicional y los comandos v1.

```sh
./lamo app backup config
./lamo app backup status demo
./lamo app backup run demo --tier daily
./lamo app backup list demo
./lamo app backup verify demo --tier daily
./lamo app backup enable demo
./lamo app backup disable demo
```

- Para v2 exigir tier en ejecuciones manuales. Una orden manual explícita puede probar una modalidad configurada con la programación apagada. No modifica preferencias ni genera reintentos automáticos si está apagada. No convertir una orden v2 en un backup v1 por omisión.
- Enable valida dependencias, destino, destinatario, fuentes y montajes antes de activar. Disable funciona incluso con R2 inaccesible o volumen cerrado. Ambos son idempotentes, persisten el cambio y reconcilian timers. Si falla la reconciliación, informar del estado efectivo y evitar nuevas ejecuciones no autorizadas.
- Al desactivar, impedir nuevos arranques, descartar reintentos pendientes de esa app y volver a comprobar el estado tras adquirir el bloqueo. Dejar terminar una copia ya en curso. Conservar fuentes, horarios, históricos y configuración compartida. No afectar a otras apps.
- Unificar la lectura del estado efectivo en CLI, listados y panel. Mostrar versión, programación y modalidades, última copia completa, último fallo y próxima ejecución, sin secretos.

## 3. Destino y recuperación de claves

Extender backup config y el vault existente con endpoint/jurisdicción, bucket y destinatario público age, conservando configuraciones anteriores. Para R2 UE usar `https://<account_id>.eu.r2.cloudflarestorage.com`. Validar el destino antes de guardar. Permitir un destinatario público específico en `backup.age_recipient`. Cuando esté presente, cifra todos los artefactos y el manifiesto solo para esa app. El destinatario global se usa si se omite el campo. La identidad privada age permanece en la estación y en custodia independiente. Nunca enviarla al VPS ni incluirla en argumentos visibles, logs o manifiestos. Documentar rotación y conservación de identidades antiguas.

Permitir que una app seleccione un bucket diferente mediante `backup.destination`, que referencia una configuración con credenciales propias en el vault de Bover. Ambos tiers usan el bucket seleccionado. Si el campo se omite, usar el destino compartido. El operador puede definir una política Lifecycle distinta para cada bucket.

El operador configura en R2 la expiración de `intraday/` a 3 días y `daily/` a 30 días. No gestionar buckets ni Lifecycle desde código. Las claves antiguas quedan fuera de estas reglas. Documentar su tratamiento por separado.

## 4. Ejecución y publicación

1. Usar un único flock exclusivo por nodo para manuales, timers, lotes y reintentos de ambas versiones. Preparar un archivo de bloqueo estable y accesible a bover bajo /run mediante systemd o tmpfiles. Evitar bloqueos anidados. Acotar espera y ejecución, registrar saturación y evitar acumulación ilimitada. No asumir orden FIFO.
2. Comprobar positivamente que cada fuente corresponde al mapper LUKS2 declarado y está montada. Reutilizar encrypted_volume_states y require_encrypted_volumes. Fallar antes de escribir si falta la declaración o el montaje. Prever espacio libre y margen para la aplicación y el WAL.
3. Crear temporales privados por ejecución en cada volumen correspondiente, fuera de las fuentes empacadas. Mantener todo texto claro en LUKS2, incluidos temporales auxiliares. Limpiar en éxito, error y señales manejables. Bajo bloqueo, retirar solo restos propios tras interrupciones abruptas. No usar /tmp ni /dev/shm para datos de la copia.
4. Capturar SQLite en caliente con sqlite3.backup incremental, con espera limitada y comprobaciones de integridad. Medir interferencia con escrituras y crecimiento del WAL. Evaluar VACUUM INTO solo si las mediciones lo justifican. No prometer consistencia simultánea entre bases y archivos vivos.
5. Procesar artefactos secuencialmente. Comprimir con zstd --single-thread -3 y cifrar con age antes de transmitir. Para directorios usar tar en streaming con rutas relativas seguras. Comprobar la salida de cada proceso. Si SigV4 requiere tamaño o hash previo, preparar el cifrado en LUKS2 y subir desde archivo con memoria acotada. Nunca recurrir a texto claro ni copiarlo a la retención local v1.
6. Generar un identificador UTC único por ejecución y nombres sin colisiones entre volúmenes y rutas. Ejemplo de copia diaria completa.

```text
daily/demo/20261213T030000Z-a7c912ef/
  source-01/db-01.sqlite.zst.age
  source-01/dir-01.tar.zst.age
  manifest.json.age
```

7. Publicar al final el manifiesto cifrado con versión, app, modalidad, identificador, horas UTC, fuentes, alcance, rutas de restauración, claves, tamaños y SHA-256 de los objetos cifrados. Usar el mismo esquema bajo intraday/. Un prefijo sin manifiesto es incompleto. La publicación del marcador no implica una transacción multiobjeto. Distinguir publicado de verificado. Nunca mezclar intentos, sobrescribir una copia completa ni considerar éxito una subida parcial.
8. Registrar por separado la cobertura de adjuntos. Con el ejemplo, la copia intraday solo recupera SQLite. No combinar automáticamente bases recientes con adjuntos antiguos. Si la app requiere coherencia estricta, definir y probar un mecanismo de captura coordinada antes de activar el piloto.

## 5. Orquestación y avisos

- Generar servicios oneshot por app y modalidad como usuario bover. Invocar directamente `/usr/local/bin/bover backup run demo --tier daily` con un indicador interno de origen automático. Mantener el endurecimiento de systemd y permisos mínimos. Instalar y comprobar dependencias en el flujo de actualización.
- Usar calendarios UTC, Persistent=true y RandomizedDelaySec=2m. Desplegar únicamente timers habilitados. Reconciliar al configurar, actualizar, desactivar o retirar la app. Excluir v2 del timer global v1 y revisar también la cola de reintentos heredada.
- Ajustar prioridad, memoria y tiempos con mediciones en el VPS de referencia. Medir la duración total con varias apps y la coincidencia diaria. Avisar si se pierde cobertura por saturación.
- Reutilizar avisos y reintentos de Bover. Identificar app, modalidad y ejecución. Conservar modalidad en reintentos, limitar intentos y evitar trabajos obsoletos. Un aviso por incidente y uno al recuperarse, sin duplicados entre Bover y OnFailure. No presentar una desactivación voluntaria como fallo.

## 6. Restauración y criterios de aceptación

La estación debe poder listar y descargar directamente desde R2 aun si se ha perdido el VPS. Documentar acceso independiente al bucket, identidad age y configuración de reconstrucción de la aplicación. No depender exclusivamente del vault del nodo perdido. Explicitar qué configuración, secretos y datos quedan fuera del backup.

- [ ] Probar alta, actualización, reinicio y migración v1 sin activación implícita. Probar enable y disable repetidos, desactivación con trabajos esperando y reintentos, y ejecución manual con programación apagada.
- [ ] Probar dos apps y varios volúmenes, bases homónimas, montajes incorrectos o ausentes, rutas maliciosas, falta de espacio, limpieza tras error y recuperación de restos.
- [ ] Probar SQLite WAL con escrituras concurrentes, compresión, cifrado, descifrado, integrity_check, foreign_key_check y datos esperados. Medir memoria máxima, CPU, tiempos y espacio.
- [ ] Simular fallos de tar, zstd, age, red y publicación del manifiesto. Verificar ausencia de subidas en claro, exclusión de parciales y rechazo de objetos corruptos, ausentes o con identidad incorrecta.
- [ ] Validar unidades y calendarios en Linux desechable, exclusión mutua entre todos los orígenes, alertas de fallo y recuperación sin duplicados y ausencia de timers v2 activos al desactivar.
- [ ] Restaurar desde la estación en un directorio vacío y seguro, verificando manifiesto, tamaños, hashes, descifrado y rutas de extracción. Rechazar escapes y sobrescrituras. Probar una diaria con adjuntos y una intraday parcial. Medir tiempo de recuperación y comprobar que la app de demo puede usar los datos.
- [ ] Ejecutar make test. Si cambia el empaquetado de Bover, ejecutar tests/git-permission-recovery.sh en Linux con el montaje de CI. Si cambia la vista de flota, probar unos 100 nodos ficticios y conservar el refresco configurable mínimo de un minuto.
- [ ] Actualizar README y docs/ con preparación, alcance, costes según tamaño y frecuencia, retención, recuperación, migración y reversión. Usar exclusivamente datos ficticios.

## 7. Entrega y piloto

Implementar por etapas revisables. Primero contrato y compatibilidad, después motor y publicación, recuperación desde la estación y finalmente automatización y pruebas integradas. Entregar resultados, límites medidos y pendientes. El piloto queda con **backup.enabled = false**. Para una futura activación autorizada, confirmar fuentes reales, tolerancia a pérdida de adjuntos, destino UE y custodia de claves. Hacer una copia manual y ensayar la recuperación antes de habilitar los timers. La reversión operativa inmediata es desactivar la programación sin borrar copias.

## Verificación realizada

- `make test` pasó, incluida la auditoría estática de firewall.
- El ensayo Linux de recuperación de permisos Git pasó con el repositorio montado en solo lectura.
- El ensayo Linux de backups creó y montó un LUKS2 real. La llave temporal de apertura se protegió con una identidad age independiente. Ambas modalidades prepararon los artefactos en el montaje, seleccionaron el bucket específico en el almacén simulado y se restauraron con la identidad de la aplicación. La identidad global fue rechazada para los artefactos y los manifiestos.
- systemd aceptó los calendarios de 15, 20 y 30 minutos y el calendario diario UTC. Quedan para el piloto las mediciones con el volumen de datos previsto y la comprobación con el bucket y las alertas reales.
