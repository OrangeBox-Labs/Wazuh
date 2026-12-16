# `custom-orangebox-email.py`

## Excepciones y exclusiones de correo

## Por qué se implementan aquí y no en las reglas Wazuh

Estas excepciones pertenecen deliberadamente a `custom-orangebox-email.py`, en la capa de notificación, y no a las reglas de detección.

En los casos operacionales que originaron estos filtros se probaron excepciones en las reglas Wazuh, pero no se comportaron de forma fiable: las alertas continuaban llegando al integrador y se producían tormentas de correo. Por eso el control se trasladó a la última etapa que decide si se envía el email.

Esta separación es intencional:

- **Las reglas Wazuh detectan y clasifican.** La regla original conserva su ID, nivel, grupos y evento.
- **El integrador decide si corresponde enviar un correo.** Recibe el JSON final y puede correlacionar en una sola condición el agente, ID de regla, ruta FIM, tipo de evento, modo de monitoreo y atribución Who-Data.
- **La supresión afecta exclusivamente al correo.** No elimina ni rebaja la alerta en `alerts.json`, no la quita del Dashboard/Indexer y no desactiva Active Response.
- **Alcance global de Google Cloud:** para `10036` compara semánticamente las líneas modificadas de `/etc/hosts`; para `10032` reconoce únicamente los dos estados de contenido conocidos de `/etc/sudoers.d/google_sudoers` (archivo vacío y política canónica). Ambos filtros son independientes de hostname, IP y grupo, pero cada uno exige su combinación exacta de regla, ruta, modo y evidencia.
- **Alcance global systemd:** las eliminaciones `10044/deleted` de unidades `.service` bajo `/etc/systemd/system/` y `/etc/systemd/user/` se suprimen para cualquier agente y modo FIM. Las restantes excepciones operacionales FIM de CloudLinux/Imunify360, cPanel, SocialBee/XOVI y BitNinja se evalúan únicamente para agentes de los grupos efectivos `cpanel` o `DNS`. Se usa `agent.groups` cuando viene en la alerta y, como fallback, `agent_groups -s -i` en el Manager. No se deduce la pertenencia por hostname o IP.
- **Fail-open de alcance:** para las excepciones operacionales cPanel/DNS, si el grupo no viene en la alerta y el Manager no logra resolverlo, no se aplica la excepción. Los filtros globales de Google Cloud no dependen de hostname ni de grupo: `10036` exige equivalencia semántica de `/etc/hosts`, y `10032` exige el fingerprint exacto de uno de los dos estados conocidos de `google_sudoers`.
- **Criterio de tolerancia:** los filtros operacionales con churn normal se basan en grupo + ID de regla + familia de rutas + evento FIM, sin fijar hashes, tamaños, comentarios, orden ni versión menor de Perl/Python cuando esos datos varían entre actualizaciones. Excepción deliberada: para el archivo de política de seguridad `google_sudoers`, el tamaño y los tres hashes se fijan porque la política canónica observada es una línea estable; cualquier contenido distinto sigue notificándose.
- **Límites de seguridad:** la excepción global systemd cubre deliberadamente cualquier eliminación de unidades `.service`, no sus modificaciones ni drop-ins. Las demás excepciones mantienen allowlists específicas; no se excluye todo `/etc/cron.d` ni toda la configuración systemd.
- **La supresión afecta exclusivamente al correo.** No elimina ni rebaja la alerta original, no la quita del Dashboard/Indexer y no desactiva Active Response.
- **Trazabilidad:** las supresiones FIM aceptadas se registran en `/var/ossec/logs/integrations.log`.

Las excepciones de correo no deben sustituir las reglas de detección. Toda ampliación debe incluir una prueba positiva para el evento operacional y pruebas negativas para agentes/grupos/rutas/eventos ajenos.

## Supresión global de eliminaciones de unidades systemd .service

- **Regla:** `10044`.
- **Función:** `_is_expected_systemd_service_unit_deletion()`.
- **Alcance global:** cualquier agente, sin depender de hostname, IP, grupos efectivos, modo FIM ni atribución Who-Data.
- **Rutas:** cualquier archivo o enlace terminado en `.service` bajo `/etc/systemd/system/` o `/etc/systemd/user/`, incluidos subdirectorios como `multi-user.target.wants/`.
- **Sufijo FIM:** acepta el sufijo opcional `;<hex>` de 6 a 16 caracteres hexadecimales que Wazuh puede agregar a `syscheck.path`.
- **Condición:** regla `10044` y evento `deleted`. Se aceptan `realtime`, `scheduled`, `whodata` y modos no informados.
- **Supresión:** solo evita el correo. La alerta crítica original permanece en `alerts.json`, Dashboard e Indexer y la coincidencia queda registrada en `/var/ossec/logs/integrations.log`.
- **Fuera de alcance:** modificaciones, drop-ins como `override.conf`, temporales `.dpkg-*`, rutas fuera de `/etc/systemd/{system,user}/` y otras unidades como `.socket` o `.timer` continúan notificándose.

Esta es una excepción deliberadamente amplia para el ruido de eliminación de unidades de servicio: no verifica qué proceso hizo el borrado ni si correspondía a una actualización. Por ese motivo, cualquier eliminación de un `.service` en esos árboles dejará de generar correo, aunque la detección y la evidencia sigan presentes en Wazuh.

## Inventario de excepciones vigentes

### 1. Reescrituras y churn administrado de Google Cloud en \`/etc/hosts\`

- **Regla:** \`10036\`.
- **Funciones:** \`_is_expected_google_hosts_rewrite()\` y \`_is_google_hosts_semantic_noop()\`.
- **Motivo:** Google Cloud Guest Agent administra entradas MDS y Hostname en \`/etc/hosts\`. Sus ciclos de alta, retirada, reescritura y normalización pueden generar FIM aunque sean operaciones rutinarias del agente.
- **Alcance global:** regla \`10036\` y ruta exacta \`/etc/hosts\`, para cualquier agente, hostname, IP o grupo. Los filtros se ejecutan antes de la puerta de perfil cPanel/DNS.
- **Reescrituras:** se comparan las identidades semánticas de todas las líneas Google modificadas, independientemente de letras del diff, números de línea, orden, whitespace, mayúsculas o sufijos del comentario. El conjunto anterior y posterior debe ser idéntico para esta variante.
- **Alta/retirada de Hostname:** también se acepta una única línea añadida o eliminada que contenga una IPv4, hostname, uno o más alias y el marcador \`# Added by Google - Hostname\`. No se fijan \`agent.ip\`, IP, FQDN, alias, longitud/formato del hostname ni hashes. En Who-Data se exige usuario y usuario efectivo root, pero no un proceso, padre, PID/PPID o \`cwd\` literal. En \`scheduled/realtime\` se admite la ausencia de auditoría.
- **Fail-open:** cualquier cambio adicional en el mismo diff, archivo o regla diferente, marcador no Google Hostname, evento distinto de \`modified\`, modo no soportado o usuario no root en Who-Data conserva el correo. Las alertas originales permanecen en Wazuh.

### 2. Actualización del cron de Imunify360

- **Regla:** `10035`.
- **Función:** `_is_expected_imunify_manual_handler_update()`.
- **Motivo:** migración conocida de `/etc/cron.d/imunify-manual-handler` que sustituye `run-with-intensity` por `nice/ionice`.
- **Alcance:** modo `scheduled`, ruta exacta y diff completo esperado, incluyendo comentarios y comandos anterior/nuevo.
- **Fail-open:** cualquier cambio adicional, distinto horario, usuario, ejecutable, argumentos, splay o redireccionamiento se notifica.

### 3. Reprogramación del cron de cPanel Analytics

- **Regla:** `10035`.
- **Función:** `_is_expected_cpanel_analytics_cron_churn()`.
- **Motivo:** cPanel Analytics retira temporalmente y vuelve a crear su entrada de cron con el mismo comando y un horario actualizado.
- **Alcance:** `/etc/cron.d/cpanel-analytics`, modo `whodata` o `realtime`, diff de una sola línea y comando `gather_update_log_stats` exacto. En `whodata` exige Perl de cPanel como root; en `realtime` exige ausencia de auditoría y diff completo de retirada/recreación.
- **Fail-open:** otro modo, ruta, proceso en Who-Data o comando distinto no se suprime.

### 4. Limpieza de lockfiles de cPanel Analytics

- **Regla:** `10045`.
- **Función:** `_is_expected_cpanel_analytics_lock_cleanup()`.
- **Motivo:** limpieza automatizada de archivos lock temporales del cron de Analytics.
- **Alcance:** `/etc/cron.d/cpanel-analytics.lock` y variantes con sufijo hexadecimal (incluido el sufijo de cinco caracteres observado), evento `deleted`, modo `whodata` con Perl de cPanel como root o `realtime` sin auditoría.
- **Fail-open:** cualquier otro archivo, evento, modo o actor sigue notificándose.

### 5. Rotación de cron y unidades systemd de Comet Backup

- **Reglas:** `10034`, `10035`, `10044` y `10045`.
- **Función:** `_is_expected_cpanel_comet_runtime_churn()`.
- **Motivo:** Comet Backup actualiza y retira sus archivos de runtime, incluyendo cron jobs y drop-ins de systemd. Las versiones recientes reemplazan contenidos previos por un stub de configuración retirada y pueden borrar/recrear archivos con nombres temporales.
- **Alcance:** exclusivamente agentes de los grupos `cpanel` o `DNS`; rutas permitidas:
  - Cron: `backup_jobs_helper`, `comet_account_capture`, `comet_license_sync` y `comet_runtime_compat` bajo `/etc/cron.d/`.
  - Systemd: `backup-tool.service.d/50-cpanel-nice.conf`, `backup-tool.service.d/50-tmpdir.conf`, `comet-license-sync.path`, `comet-license-sync.service` y `paths.target.wants/comet-license-sync.path`.
  - Se aceptan sufijos FIM temporales `;<hex>` de 6 a 16 caracteres, sin depender del valor exacto del sufijo.
- **Validación:** la regla y el evento deben coincidir con la familia de archivo: `10035/modified` para cron, `10045/deleted` para cron, `10034/modified` para systemd y `10044/deleted` para systemd. Se aceptan modos `scheduled`, `realtime` y `whodata`. No se comparan hashes, tamaño, comentarios ni diff completo, porque son artefactos que cambian con las releases.
- **Fail-open:** rutas ajenas a esta allowlist, reglas/eventos incongruentes y modos desconocidos siguen notificándose. Las alertas originales permanecen intactas en Wazuh.

### 6. Limpieza del timer de inicialización de SocialBee

- **Regla:** `10044`.
- **Función:** `_is_expected_socialbee_timer_cleanup()`.
- **Motivo:** cPanel/SocialBee elimina el timer de inicialización una vez ejecutada la tarea.
- **Alcance:** los timers `initialize_socialbee_plugin.timer` e `initialize_xovi_plugin.timer` bajo `/etc/systemd/system/timers.target.wants/`. En `realtime` exige evento `deleted` sin auditoría; en `whodata` conserva root/UID 0, Python 3.12, Perl de cPanel como padre, PID/PPID válidos y `cwd=/`.
- **Fail-open:** otros timers, unidades `.service`, rutas, modos o actores generan correo normalmente.

### 7. Actualización automatizada de la unidad systemd de BitNinja

- **Regla:** `10034`.
- **Función:** `_is_expected_bitninja_systemd_update()`.
- **Agente:** `webserver01.example.invalid`.
- **Archivo:** `/etc/systemd/system/bitninja.service`.
- **Motivo:** actualización legítima del agente BitNinja que ajusta el timeout de apagado, documenta la instalación condicional de `MemoryHigh` mediante drop-in y agrega limpieza de procesos residuales con `ExecStopPost`.
- **Alcance exacto:** evento FIM `modified`, modo `whodata`, usuario root/UID 0, grupo `bitninja`, usuario efectivo root/UID 0, proceso `/usr/bin/python3.9`, padre `/usr/bin/bash`, PID/PPID válidos y `cwd=/opt/bitninja`.
- **Fail-open:** no se excluyen otras unidades systemd, otros agentes, procesos Python distintos, otros directorios ni modificaciones de BitNinja que no coincidan con toda la identidad auditada.

### 8. Limpieza de archivos temporales dpkg de BitNinja en SYSTEMD

- **Regla:** `10044`.
- **Función:** `_is_expected_bitninja_dpkg_systemd_temp_cleanup()`.
- **Agente:** `webserver02.example.invalid`, IP `192.0.2.3` (ambos deben coincidir).
- **Archivos:** únicamente `/etc/systemd/system/bitninja.service.dpkg-new`, `bitninja.service.dpkg-tmp`, `bitninja-waf3.service.dpkg-new` y `bitninja-waf3.service.dpkg-tmp`.
- **Motivo:** `dpkg` crea y elimina archivos temporales `.dpkg-new` y `.dpkg-tmp` al reemplazar unidades durante una actualización legítima de BitNinja. Los cuatro borrados observados ocurrieron bajo `apt-get` → `dpkg`, como root y desde `/`.
- **Alcance exacto:** evento FIM `deleted`, modo `whodata`, regla `10044`, usuario root/UID 0, grupo root, usuario efectivo root/UID 0, proceso `/usr/bin/dpkg`, padre `/usr/bin/apt-get`, PID/PPID válidos y `cwd=/`.
- **Fail-open:** no se excluyen archivos de unidades reales, otros nombres o sufijos, otros agentes, otras reglas, otros procesos ni eliminaciones sin atribución Who-Data completa. En particular, borrar `bitninja.service` o `bitninja-waf3.service` sin sufijo temporal sigue generando correo.

### 9. Exclusión explícita por ID: `NO_EMAIL_RULES`

La lista actual contiene:

- **`10051`:** correlación de tres o más sondeos PHP2Shell/PEAR desde una misma IP no IOC y no proxy autorizado en 5 minutos. Se omite el correo individual aunque la regla conserve `orangebox_immediate`; la alerta de nivel 12 permanece en Wazuh y `orangebox_web_auto_block` sigue activando `firewall-drop` local por 24 horas.
- **`10055`:** URL larga con wrapper `unix:` y callback HTTP/OAST. Se omite el correo individual para la detección específica de OrangeBox; la alerta de nivel 14 permanece en Wazuh y `orangebox_web_auto_block` sigue activando `firewall-drop` local por 24 horas. La regla nativa genérica `31115` no se excluye.
- **`10059`:** enumeración automatizada de scripts PHP bajo `wp-content/uploads`. Aunque la regla conserva `orangebox_immediate`, se omite explícitamente el correo individual para este ID. La alerta de nivel 14 permanece en Wazuh y el grupo `orangebox_web_auto_block` sigue activando `firewall-drop` local por 24 horas.
- **`10455`:** posible DDoS distribuido. La alerta sigue registrada en Wazuh, pero no se envía un correo individual porque el tratamiento operacional y el reporte consolidado evitan multiplicar mensajes por el mismo escenario.

Esta lista solo debe contener IDs cuya política de notificación haya sido revisada expresamente. No agregar reglas por conveniencia ni por compartir grupo.

### 10. Supresión dinámica de correos para reglas con `firewall-drop`

- **Mecanismo:** consulta la configuración efectiva de `ossec.conf` mediante `firewall_drop_policy_for_alert()`.
- **Alcance:** suprime el correo individual de alertas que tienen `firewall-drop` configurado y que no están marcadas para envío inmediato.
- **Motivo:** los bloqueos y sus resultados se consolidan en el reporte de seguridad; enviar un email por cada intento produciría tormentas de notificaciones.
- **Excepciones a esta supresión:** las alertas marcadas como inmediatas conservan el correo. La lista de IDs no sustituye la política dinámica.
- **Trazabilidad:** la configuración no demuestra por sí sola que el bloqueo se ejecutó; la ejecución real se valida con el evento Wazuh `651`, la correlación `10458` cuando corresponda y `active-responses.log`.

### 11. Correlaciones de fuerza bruta de correo

- **Reglas:** `10700` y `10701`.
- **Motivo:** representan correlaciones de múltiples fallos de autenticación en servicios de correo. Se mantienen en Wazuh y ejecutan `firewall-drop`, pero no se envía un correo individual por cada evento correlacionado.
- **Alcance:** la supresión evita la tormenta de emails; no elimina la alerta ni la respuesta configurada.

### 12. Deduplicación de notificaciones de login SSH

- **Reglas:** `5715` y `10001`.
- **Motivo:** ambas pueden representar el mismo login SSH exitoso.
- **Política:** máximo un correo por agente + IP origen + día; se recupera la IP desde `full_log` cuando no viene en `srcip`, y se usa fingerprint/identidad SSH como alternativa cuando está disponible.
- **Importante:** esto es deduplicación de correo, no una exclusión de detección. Los logins repetidos siguen en Wazuh y si falla el estado, el integrador opera fail-open.


### 13. Actualización del cron watchdog de Imunify360

- **Regla:** `10035`.
- **Función:** `_is_expected_imunify360_cron_update()`.
- **Archivo:** `/etc/cron.d/imunify360`.
- **Alcance:** diff de una sola línea `3c3`; la línea antigua ejecuta `/usr/sbin/imunify360-watchdog 1200` a las 13:00 y la nueva ejecuta el mismo watchdog a las 03:00 tras un splay aleatorio de hasta 1200 segundos. Se acepta `scheduled` con diff completo o `whodata` atribuido a root → `/usr/bin/bash` → `/usr/bin/rm`, desde `/root`.
- **Fail-open:** cualquier cambio del watchdog, argumentos, redireccionamiento, archivo, proceso o diff se notifica.

### 14. Limpieza de Imunify360

- **Reglas:** `10044` y `10045`.
- **Funciones:** `_is_expected_imunify_agent_proxy_symlink_cleanup()` y `_is_expected_imunify_cron_cleanup()`.
- **Alcance:** borrado `scheduled` del enlace exacto `/etc/systemd/system/multi-user.target.wants/imunify-agent-proxy.service`; y borrado `realtime`, sin Who-Data, de `/etc/cron.d/imunify-notifier;<8 caracteres hexadecimales>` o de la familia `/etc/cron.d/imunify360-(wafd|webshield)-<tarea>[;<8 caracteres hexadecimales>]`. El sufijo puede variar entre eventos.
- **Fail-open:** otros componentes Imunify, crons ajenos a WAFD/WebShield, la unidad systemd real, otros enlaces, modos/eventos distintos o eventos con auditoría no se suprimen.

### 15. Reprogramación de tareas CloudLinux/Xray

- **Regla:** `10035`.
- **Función:** `_is_expected_cloudlinux_xray_cron_reschedule()`.
- **Archivos:** `/etc/cron.d/xray_wp_plugin_install` y `/etc/cron.d/xray_update_advices_metadata`.
- **Alcance:** solo cambio de minuto/hora en una única línea; el comando completo debe permanecer idéntico (`cl-smart-advice wordpress-plugin-install` o `cl-smart-advice update-advices-metadata`) y Who-Data debe identificar root → bash → bash, PID/PPID válidos y `cwd=/`.
- **Fail-open:** cualquier cambio de comando, lockfile, ejecutable, parámetros, usuario, proceso o ruta se notifica.

### 16. Cambios operacionales de CSF/Imunify360

- **Regla:** `10037`.
- **Funciones:** `_is_expected_imunify_csf_allow_temp_churn()`, `_is_expected_imunify_csf_pignore_newline()` y `_is_expected_csf_allow_reorder()`.
- **Alcance:** archivos temporales `/etc/csf/csf.allow.<6 caracteres>` modificados por root mediante `chmod`/`sed` desde bash; diffs de eliminación limitados a entradas etiquetadas `csf_tool: imunify360 server` (o el evento de metadatos sin diff). También se permite exclusivamente el agregado de una línea vacía a `/etc/csf/csf.pignore` mediante bash lanzado por Python 3.9 como root. Para el archivo activo `/etc/csf/csf.allow`, solo se suprime en `server26.example.invalid` el movimiento exacto de una misma entrada `Manually allowed` (misma línea agregada y eliminada) ejecutado por `mv`.
- **Fail-open:** otros nombres temporales, contenido ajeno a las reglas Imunify, entradas agregadas/eliminadas distintas, otros agentes o actores siguen notificándose. La modificación de una regla efectiva del CSF activo no queda exceptuada.

### 17. Primera observación de la cuenta de servicio `fwupd-refresh`

- **Regla:** `100315`.
- **Función:** `_is_expected_inventory_fwupd_refresh_discovery()`.
- **Agente:** `dns01.example.invalid` (`192.0.2.3`).
- **Alcance:** solo el evento `dbsync_users/INSERTED` del usuario `fwupd-refresh`, UID/GID 62803, grupo `fwupd-refresh`, home `/`, shell `/usr/sbin/nologin`, contraseña bloqueada y `user_created=0`. Es una cuenta de servicio preexistente descubierta por inventario, no un alta interactiva.
- **Fail-open:** otra cuenta, UID, shell, estado de contraseña, agente, regla o `user_created` distinto conserva el correo. Las reglas de usuario privilegiado `100316`/`100320` no se excluyen.

### 18. Transiciones realtime de cPanel y timers de plugins

Las excepciones 3, 4 y 6 anteriores se ampliaron para los modos realmente observados: `realtime` sin auditoría y diffs exactos para cPanel Analytics; lockfiles de Analytics borrados en `realtime`; y timers SocialBee/XOVI eliminados en `realtime`. No se extienden a otros crons, servicios ni nombres de archivo.

Las pruebas de regresión verifican cada condición positiva y también que un cambio de agente, contenido, modo, evento o proceso fuera de la allowlist siga el flujo normal de correo.

### 19. Reprogramación del cron automático de JetApps

- **Regla:** `10035`.
- **Función:** `_is_expected_jetapps_cron_reschedule()`.
- **Archivo:** `/etc/cron.d/jetapps`.
- **Motivo:** JetApps reprograma la ejecución diaria de su actualizador automático. Los eventos observados cambian únicamente minuto y hora, conservando intacto el comando `yum -y update jetapps --disablerepo=* --enablerepo=jetapps` seguido de `/usr/bin/jetapps --autoupdate`.
- **Alcance:** solo agentes dentro del alcance operativo cPanel/DNS (grupos efectivos `cpanel` o `DNS`), regla `10035`, evento `modified`, ruta exacta y un diff de una única línea. Los campos día, mes y día de semana deben seguir siendo `*`; el usuario debe ser `root`; el comando completo, incluidos argumentos y redirecciones, debe ser idéntico antes y después, y solo puede cambiar minuto/hora.
- **Modos aceptados:** `realtime` sin auditoría; o `whodata` con usuario y usuario efectivo root/UID 0, proceso `/usr/bin/bash`, padre `/usr/bin/python3.9`, PID/PPID válidos y `cwd=/`.
- **Fail-open:** otro archivo, regla, evento, modo, usuario, horario calendario, comando, argumento, redirección o actor mantiene el correo. La supresión afecta únicamente la notificación; la alerta FIM original permanece en Wazuh y se registra la supresión en `integrations.log`.

### 20. Reescritura de SMTP Restrictions de cPanel en nftables

- **Regla:** `10037`.
- **Función:** `_is_expected_cpanel_nftables_smtp_restrictions_update()`.
- **Ruta:** exclusivamente `/etc/sysconfig/nftables.conf`.
- **Alcance:** acepta la inserción completa de las tablas `cpanel_smtp_restrict` IPv4 e IPv6. Compara el bloque semántico completo, sin fijar el UID local de SMTP, el agente, la IP, los hashes, el tamaño, la indentación ni los números de línea. El UID se obtiene del diff y debe coincidir en las dos reglas IPv4.
- **Modos:** `scheduled` sin auditoría, solo para la inserción íntegra; o `whodata` con los actores cPanel/Wazuh ya validados para retirada/restauración. La excepción operacional principal se aplica a los agentes dentro de los grupos efectivos `cpanel` o `DNS`.
- **Fail-open:** una tabla ausente, reglas/puertos distintos, UID incoherente, diff parcial, otra ruta o un actor Who-Data no reconocido conserva el correo. La regla `10037` y su alerta original no se rebajan ni se eliminan.
- **Compatibilidad heredada:** si el agente `dns01.example.invalid` entrega el evento truncado de newline en vez del diff completo, permanece un fallback independiente que exige la transición histórica exacta de tamaño, MD5/SHA1/SHA256 y Who-Data. No es el filtro general y no amplía la supresión a cambios desconocidos.

### 21. Limpieza de cron WAFD/WebShield de Imunify360

- **Regla:** `10045`.
- **Función:** `_is_expected_imunify_cron_cleanup()`.
- **Alcance:** eliminaciones `realtime` sin Who-Data bajo `/etc/cron.d/` que correspondan a la familia `imunify360-wafd-<tarea>` o `imunify360-webshield-<tarea>`. El sufijo hexadecimal opcional de Wazuh no se fija a un valor concreto. También conserva la excepción preexistente del temporal `imunify-notifier`.
- **Fail-open:** otros prefijos de cron, reglas, eventos, modos o eventos con auditoría siguen notificándose. La alerta crítica permanece en Wazuh; solo se suprime el correo.


### 22. Recreación de `/etc/sudoers.d/google_sudoers` por Google Cloud Guest Agent

- **Regla:** `10032` (modificación FIM crítica).
- **Función:** `_is_expected_google_sudoers_recreation()`.
- **Motivo:** se observaron dos estados consecutivos durante la recreación del archivo administrado por Google Guest Agent: truncado de 43 a 0 bytes y restauración de 0 a 43 bytes con la política canónica `%google-sudoers ALL=(ALL:ALL) NOPASSWD:ALL`.
- **Alcance global:** regla `10032`, ruta exacta `/etc/sudoers.d/google_sudoers`, modo `realtime` y evento `modified` si ese campo viene en el JSON. El estado vacío exige los hashes MD5/SHA-1/SHA-256 del archivo vacío; la restauración exige tamaño 43 y los tres hashes de la política canónica observada. Si Wazuh entrega `size_before` o hashes previos, también deben corresponder al estado inverso esperado.
- **Independencia del agente:** no depende de hostname, IP, grupos ni identidad del endpoint. Se aplica a cualquier agente que produzca exactamente esos fingerprints.
- **Fail-open:** otra ruta, regla, modo, evento, tamaño, hash o transición previa conocida conserva el correo. Las eliminaciones cubiertas por `10042` no se exceptúan.
- **Alcance de la correlación:** cada alerta se valida por separado; el integrador no mantiene una correlación temporal obligatoria entre el evento vacío y la posterior restauración. La supresión solo evita el email: ambas alertas originales siguen disponibles en Wazuh y la decisión queda en `integrations.log`.

## Encabezado y mantenimiento del segmento

En `custom-orangebox-email.py`, todas las funciones de filtrado operacional están agrupadas bajo el encabezado:

`EXCEPCIONES DE CORREO / SUPRESIONES OPERACIONALES (FAIL-OPEN)`.

La lógica de cada excepción debe permanecer junto a su documentación. Toda nueva excepción debe incluir: regla, agente si aplica, ruta, modo/evento, identidad de proceso, motivo operacional, comportamiento fail-open y prueba positiva/negativa. La supresión debe ejecutarse antes de construir o encolar el correo y debe dejar registro cuando sea una excepción FIM.

---

# Qué hace

Es la integración de correo HTML de OrangeBox para Wazuh.

Wazuh entrega la alerta en JSON y este script decide si:

- la envía inmediatamente;
- la agrupa durante una ventana de 10 minutos;
- evita duplicados;
- conserva el detalle FIM;
- genera el correo HTML;
- lo entrega al SMTP local.

La razón de tener un script propio es que el correo nativo de Wazuh no entrega el formato ni el comportamiento de agrupación que necesitamos.

## Alcance efectivo de excepciones operacionales cPanel/DNS

La puerta común de las excepciones operacionales cPanel/DNS utiliza `_is_managed_cpanel_dns_agent()`. Solo admite los grupos Wazuh `cpanel` y `DNS`, normalizados sin distinguir mayúsculas/minúsculas. Si la alerta no contiene los grupos, se consultan en el Manager mediante `agent_groups -s -i <agent-id>`. Si esa consulta falla o no entrega los grupos, esas excepciones no se aplican. El comparador semántico único de Google Cloud para `/etc/hosts` se despacha antes de esta puerta y no requiere pertenecer a esos grupos.

La puerta común limita las excepciones operacionales de cliente a las reglas `10034`, `10035`, `10036`, `10037`, `10044` y `10045`. En `10036`, la excepción genérica de Google Hostname y el comparador semántico de `/etc/hosts` se despachan antes de esa puerta y son globales; el fallback histórico por SHA-256 para eventos sin diff y otras excepciones particulares permanecen dentro de la puerta cPanel/DNS. La excepción de `10032` para `google_sudoers` también se despacha antes de esa puerta y se limita por contenido exacto, no por perfil.

La revisión del evento de retirada de `# Added by Google - Hostname` encontró que `_is_expected_google_hosts_rewrite()` estaba definida y tenía pruebas unitarias aisladas, pero no tenía llamada en el dispatcher del integrador. Por eso el helper podía reconocer el caso al probarlo directamente, mientras el flujo real seguía enviando el correo. Ahora se invoca globalmente antes de la puerta de grupo y cubre altas/bajas de una sola entrada Google Hostname con valores dinámicos.

La tolerancia se centra en aquello que normalmente cambia entre actualizaciones (hashes, tamaños, comentarios, whitespace, sufijos temporales y versión de intérprete). Se conservan límites estables: grupo administrado, ID de regla, familia de ruta y tipo de evento. Los cambios de contenido fuera de las rutas Comet/Google reconocidas continúan notificándose.

## Supresión exacta de ruido FIM de Google Cloud

La validación vive directamente en `custom-orangebox-email.py` y se despacha antes de la puerta de grupos cPanel/DNS. Es una barrera global de correo para la alerta FIM `10036` en `/etc/hosts`; no depende de hostname, IP del agente ni pertenencia a un grupo.

Para reescrituras con diff, compara las identidades semánticas de todas las líneas Google modificadas, con independencia de la letra del diff, rangos, orden, espacios, mayúsculas y comentarios equivalentes. Para altas o retiradas aisladas, acepta una sola línea que tenga la estructura IPv4 + hostname + alias(s) + marcador `Added by Google - Hostname`. No compara IP con `agent.ip`, no fija FQDN/alias ni hashes y no ata la operación a `sed`, `bash` o una versión del Guest Agent. En Who-Data exige usuario y usuario efectivo root; en `scheduled/realtime` acepta la ausencia de auditoría.

Existe además una excepción global para eventos `10036` de `/etc/hosts` en modo `scheduled/realtime` cuando Wazuh no entrega diff utilizable. Ya no mantiene allowlists de hostname, IP, grupo, tamaño fijo ni pares de hashes por servidor. En su lugar exige evento `modified`, ausencia de auditoría, marcador de diff vacío/placeholder, atributos modificados limitados a `inode`, `mtime` y hashes (debe incluir `inode`, `mtime` y `sha256`), hashes anterior/nuevo válidos y distintos, y ningún cambio de tamaño ni de otros atributos. Si Wazuh informa ambos tamaños, deben coincidir. Por eso aplica también a equipos nuevos o con otros nombres/IP, siempre que el evento tenga esa misma forma.

**Límite importante:** cuando no hay diff, los hashes prueban que el contenido cambió, pero no indican qué líneas cambiaron. Una reescritura atómica del mismo tamaño puede ser legítima o maliciosa; esta excepción elige no enviar correo para ese patrón FIM. No se debe interpretar como validación semántica del contenido ni como prueba de que el archivo quedó intacto.

Esta barrera solo suprime el mensaje de correo de la integración. No elimina ni reduce la alerta Wazuh, no cambia `alerts.json`, Indexer o Active Response. Los diffs reales con cambios no reconocidos, cambios de tamaño, atributos ajenos, archivos distintos y eventos distintos continúan notificándose.

La validación global de `10032` para `/etc/sudoers.d/google_sudoers` es independiente: solo reconoce el archivo vacío con sus hashes canónicos de contenido vacío y la política Google de 43 bytes con sus hashes conocidos. Si el payload incluye la huella anterior, exige que represente el estado opuesto esperado. No se filtra el resto de `/etc/sudoers.d`, ni se infiere confianza por nombre o IP del agente.

Cada supresión válida queda registrada en `/var/ossec/logs/integrations.log`. La lógica y sus pruebas se mantienen dentro del script existente y del conjunto de pruebas del repositorio; no se agrega otro archivo de producción.


## Envío inmediato

La integración utiliza una marca funcional de regla:

`orangebox_immediate`

Cuando este grupo aparece en `rule.groups`, el correo se envía inmediatamente y no pasa por el buffer de 10 minutos.

Se conserva además una lista de compatibilidad por ID para reglas históricas o nativas que no siempre pueden etiquetarse desde OrangeBox:

- `5715` - login SSH exitoso nativo.
- `10001` - login SSH exitoso OrangeBox.
- `10004` - `su` hacia root.
- `10005` - `sudo` hacia root sin excepción válida.
- `10008` - correlación de logins SSH exitosos.
- `10009` - sudo exitoso, cuando corresponda a la integración instalada.
- `99903`, `99906`, `99910`, `99912`, `99913` y `99920` - autenticación exitosa o ataque web crítico desde IOC conocido; se notifican inmediatamente aunque tengan `firewall-drop` configurado o el campo IP no sea compatible con `firewall-drop`.

Las reglas nuevas de alta prioridad deben preferir `orangebox_immediate` en lugar de agregar otro ID al script.

Esto evita una falla de diseño donde una regla crítica nueva, aunque tuviera nivel alto o perteneciera a `privilege_escalation`, quedara accidentalmente en el buffer por no aparecer en una lista Python.

Las reglas IOC OrangeBox `10460`-`10463` también utilizan esta marca funcional. La regla nativa `99906` se mantiene en `IMMEDIATE_RULES` porque no podemos editar sus grupos desde OrangeBox. Las reglas `100316`, `100318`, `100319` y `10613` utilizan esta marca funcional. Las detecciones de alta confianza `10039` (endpoint de metadatos IAM), `10502`/`10510`/`10511` (YARA webshell/múltiples firmas) y `10810` (caída fatal de BIND) también incorporan `orangebox_immediate`; por ello no esperan la ventana de agrupación. Las reglas experimentales `10615`-`10618` fueron retiradas del ruleset base porque podían reemplazar la identidad de las alertas base de autenticación (especialmente `10001`) antes de llegar a esta integración.

La política se aplica por función, no solo por familia de regla: `10453` detecta port scan y queda bajo el umbral de correo; `10456` es el disparador de `firewall-drop` para ese scan; `10454` detecta SYN flood y tiene respuesta configurada; `10455` se excluye explícitamente mediante `NO_EMAIL_RULES`. Las alertas con `firewall-drop` configurado se suprimen solamente si no son inmediatas. Una detección IOC crítica marcada como inmediata conserva su correo.

## Fuerza bruta de correo

Las reglas OrangeBox `10700` y `10701` representan correlaciones de múltiples fallos de autenticación en servicios de correo. Ambas permanecen registradas en Wazuh y ejecutan `firewall-drop`; la integración suprime el correo individual para evitar una tormenta de avisos. No se envían de inmediato.

La integración usa el mismo mecanismo de entrega resiliente mediante `/usr/sbin/sendmail -t -i`.

## Deduplicación de 5715 / 10001

`5715` y `10001` pueden representar el mismo login SSH.

La política efectiva es:

```text
máximo 1 correo
por agente + IP origen + día
```

Cuando journald no entrega `srcip`, primero se intenta recuperar la IP directamente desde `full_log` en mensajes `Accepted ... from <IP> port <N>`. Si tampoco existe una IP utilizable, se utiliza la identidad/fingerprint SSH cuando existe.

La implementación usa marcadores individuales creados con `O_CREAT | O_EXCL`. Esto evita que varias ejecuciones simultáneas del integrador ganen la carrera para enviar el mismo primer correo.

También se consulta el estado JSON histórico `ssh_notifications.json` para conservar compatibilidad con la implementación anterior.

Esto **no elimina las alertas de Wazuh**. Un segundo o tercer login desde la misma IP durante el mismo día permanece en `alerts.json`, pero no genera otro correo SSH.

Si falla el mecanismo de estado, la integración opera fail-open y registra el error en `/var/ossec/logs/integrations.log`; la prioridad es no perder alertas.

La deduplicación por IP se implementa mediante marcadores individuales atómicos (`O_CREAT | O_EXCL`), evitando carreras entre procesos separados del integrador. El marcador incluye agente, IP y fecha. La regla de negocio sigue siendo una sola notificación SSH por agente + IP + día.

## Agrupación de alertas

### `10005` y aplicaciones automatizadas

`10005` permanece en `IMMEDIATE_RULES` porque representa un `sudo -> root` que no fue validado por una excepción operacional. Un servidor cPanel con WP Toolkit debe eliminar del flujo los comandos conocidos mediante reglas `level 0` por perfil; cualquier `10005` restante se considera no autorizado y se envía inmediatamente.

La alerta Wazuh no se elimina ni se retrasa en `alerts.json`: únicamente se retrasa/agruppa el correo.

Las alertas que no son inmediatas se agrupan durante `600` segundos.

La clave del buffer es:

```text
agent_id + rule_id
```

Esto evita mezclar cosas que no tienen relación.

Por ejemplo:

```text
agente A + regla 10410
agente A + regla 10030
```

usan buffers diferentes.

También quedan separados dos agentes aunque tengan la misma regla.

### Por qué existe el proceso hijo

El primer evento crea el buffer y genera un proceso hijo que espera los 10 minutos.

El proceso principal termina inmediatamente. Esto es importante porque no queremos que Wazuh quede esperando un `sleep()` mientras la integración está procesando eventos.

Además, la creación del buffer usa `O_EXCL`. Así, cuando llegan muchas alertas simultáneamente, solamente un proceso puede declararse dueño del buffer.

Esto corrige el problema clásico de:

```text
25 alertas simultáneas
        ↓
25 procesos creen que son el primero
        ↓
25 correos
```

## Protección contra duplicados

Cada evento conserva el `alert_id` de Wazuh.

Si el mismo evento vuelve a entrar al buffer, no se agrega nuevamente.

No usamos la ruta del archivo como identificador porque el mismo archivo puede generar eventos legítimos distintos.

## FIM: conservar la evidencia completa

El script conserva el objeto `syscheck` completo.

Además mantiene algunos campos individuales por compatibilidad:

- ruta;
- diff;
- tamaño;
- propietario;
- hashes;
- atributos modificados;
- modo y tipo de evento FIM;
- atribución Who-Data disponible: usuario/UID, grupo, proceso/PID, proceso padre/PPID y directorio de trabajo.

El HTML muestra estos datos únicamente cuando vienen en el evento. Un evento `scheduled` sin auditoría no se presenta como si tuviera un proceso identificado.

Esto se hizo porque una versión anterior guardaba solamente algunos campos y podía perder información entregada por Wazuh.

Para seguridad esto importa bastante: cuando estamos investigando un cambio de archivo, queremos ver la evidencia que Wazuh realmente recibió, no una versión recortada por una normalización incompleta del evento. 😎

También se conserva el JSON completo de la alerta dentro del evento. Eso permite recuperar información adicional en el futuro sin rediseñar nuevamente el buffer.

## HTML

El correo se genera directamente en HTML y contiene:

- nivel de alerta;
- regla;
- agente;
- origen/ubicación;
- grupos;
- cantidad de eventos;
- detalles FIM;
- hashes disponibles;
- diff;
- logs crudos;
- enlace directo al Dashboard de Wazuh.

Los datos variables pasan por `html.escape()` antes de insertarse en el HTML. Esto evita que contenido proveniente del log o del diff termine interpretándose como HTML.

### Logs extensos y clientes móviles

`format_log_for_html()` es una transformación exclusiva de presentación: escapa el contenido y divide las líneas visuales cada 72 caracteres para que cadenas HTTP sin espacios no fuercen un ancho excesivo en Gmail para Android. No modifica el JSON original ni el contenido de `full_log` guardado en el evento. La tabla de detalles usa ancho fluido, `table-layout: fixed`, columna de valores más ancha y alineación a la izquierda para evitar que las dos columnas queden visualmente partidas por la mitad.

### Estado de Active Response

El módulo `orangebox_active_response.py` inspecciona el `ossec.conf` efectivo y reproduce los selectores Wazuh de `rules_id`, `rules_group` y `level`. Estos selectores son alternativos (OR), no filtros acumulativos. El correo muestra la acción, selector, ubicación y timeout configurados. Para alertas críticas con IP de origen, también muestra explícitamente cuando ningún selector coincide: `NO BLOQUEADA`, excepto para logins exitosos SSH (`5715`/`10001`) sin una política `firewall-drop`: una IP de origen en un login exitoso no significa ataque ni bloqueo pendiente. Los eventos que usan campos de IP distintos de `srcip` se muestran para investigación, pero no se asocian al `firewall-drop` estándar. El estado se expresa como **configurado; ejecución pendiente de confirmar**: la configuración por sí sola no demuestra que el bloqueo se ejecutó. Para verificar la ejecución real se debe revisar el evento nativo `651`, la correlación OrangeBox `10458` cuando corresponda y `/var/ossec/logs/active-responses.log` en el agente.

Las reglas IOC críticas `10460`-`10463` y `99903`, `99906`, `99910`, `99912`, `99913`, `99920` conservan el correo inmediato aunque tengan Active Response. `10455` continúa excluida explícitamente mediante `NO_EMAIL_RULES`. Las reglas nativas fuente `99903`, `99904`, `99905`, `99907`, `99908`, `99911`-`99914` también activan contención de 7 días cuando Wazuh entrega el origen en `srcip`; su envío por correo continúa sujeto al umbral/configuración funcional de notificación.

## Niveles visuales

El encabezado clasifica visualmente el correo según el nivel máximo:

- `>= 12` → CRITICO
- `>= 7` → ADVERTENCIA
- menor → INFORMACION

No cambia el nivel real de Wazuh; solamente cambia la presentación del correo.

## SMTP

El script entrega el correo a:

```text
localhost
```

El relay SMTP local se encarga de la entrega posterior.

El remitente usado por el HTML es:

```text
Wazuh SOC <wazuh@example.com>
```

## Integración con `ossec.conf`

`ossec.conf` llama esta integración con:

- formato `json`;
- nivel `12`;
- destinatario configurado en `hook_url`.

El correo nativo de Wazuh queda con `email_alert_level=16`, evitando que una misma alerta termine saliendo por dos caminos.

## Manejo de errores

Si falla la deduplicación SSH, el script prefiere **enviar la alerta** antes que perderla.

Los errores se escriben en:

```text
/var/ossec/logs/integrations.log
```

La filosofía es simple: un mecanismo de control de duplicados nunca debe convertirse en un mecanismo para perder alertas.

## Archivos utilizados

```text
/tmp/wazuh_email_buffer/
```

Buffers temporales de agrupación.

```text
/var/ossec/logs/orangebox_email_state/ssh_notifications.json
```

Estado persistente de deduplicación SSH.

El estado SSH basado en marcadores se conserva aproximadamente 7 días. La implementación usa archivos creados atómicamente con `O_CREAT | O_EXCL`; el JSON histórico se mantiene como compatibilidad.

## Decisiones que no deben cambiarse a la ligera

### No usar `sleep()` en el proceso principal

Bloquear el proceso de integración puede afectar el procesamiento de alertas.

### No deduplicar todo por regla

Dos alertas iguales en texto pueden representar incidentes distintos. La deduplicación agresiva puede esconder evidencia.

### No deduplicar FIM por ruta

Un mismo archivo puede ser creado, modificado y eliminado. Son eventos distintos y deben conservarse.

### No confiar en que `full_log` sea seguro para HTML

Los logs son datos externos. Siempre deben escaparse antes de insertarlos en el correo.

## Dependencias

- Python 3.
- Wazuh Manager.
- SMTP local en `localhost`.
- Permisos para escribir en `/tmp/wazuh_email_buffer` y `/var/ossec/logs/orangebox_email_state`.
- Integración JSON configurada en `ossec.conf`.


### 10. Limpieza de lockfiles temporales SSHD de PAM

- **Regla:** \`10043\` (eliminación de configuración PAM).
- **Función:** \`_is_expected_sshd_pam_lock_cleanup()\`.
- **Alcance global:** cualquier agente, hostname, IP o grupo; no requiere pertenecer a \`cpanel\` o \`DNS\`.
- **Rutas:** \`/etc/pam.d/sshd.lock\` y cualquier variante temporal del mismo basename, como \`/etc/pam.d/sshd.lock-<sufijo-generado>\`. También admite el sufijo hexadecimal \`;...\` que Wazuh puede adjuntar al path FIM.
- **Condición:** regla \`10043\` y eliminación. Si \`syscheck.event\` está presente debe ser \`deleted\`; cuando no viene, se acepta porque la regla 10043 desciende de la regla nativa 553 (File deleted).
- **Sin fingerprints frágiles:** no se fijan longitudes ni formato de los segmentos generados, modo FIM, hashes, usuario, proceso, PID/PPID ni atribución Who-Data. Se acepta tanto realtime como scheduled o whodata, con o sin objeto \`audit\`.
- **Límite de seguridad:** no se suprime \`/etc/pam.d/sshd\`, otros archivos PAM, backups \`.bak\`, subdirectorios ni otros lockfiles. Las eliminaciones de la configuración PAM efectiva siguen generando correo.
- **Retención:** solo se suprime el email. La alerta original de nivel 15 permanece en Wazuh/Indexer y la decisión queda registrada en \`integrations.log\`.

### 9. Limpieza de temporales PAM de Exim en cPanel

- **Regla:** `10043` (eliminación de configuración PAM).
- **Función:** `_is_expected_cpanel_exim_pam_temp_cleanup()`.
- **Ruta permitida:** únicamente `/etc/pam.d/exim;` seguida de ocho caracteres hexadecimales en minúscula, por ejemplo `/etc/pam.d/exim;6b09bbe5`.
- **Evento:** eliminación FIM, modo `realtime`, sin datos Who-Data. Si `syscheck.event` está presente debe ser `deleted`; puede faltar porque la propia regla `10043` desciende de `553` (File deleted).
- **Alcance:** solo agentes de los grupos efectivos `cpanel` o `DNS`, mediante el control de alcance cPanel/DNS.
- **Causa de las alertas anteriores:** la regla `10043` no estaba incluida en el conjunto de IDs que habilitaba el dispatcher cPanel/DNS. Por ello no se ejecutaba ninguna excepción PAM, incluida la excepción preexistente para los locks temporales de `sshd`. Además, la función de `sshd` no reconocía los temporales de Exim ni el modo `realtime`.
- **Fail-open:** el archivo efectivo `/etc/pam.d/exim`, otros archivos PAM, sufijos distintos, reglas diferentes, eventos de modificación, modo Who-Data o eventos con auditoría siguen generando correo.
- **Retención:** la supresión solo evita el email. La alerta crítica original permanece en `alerts.json`, Dashboard e Indexer y se registra la supresión en `integrations.log`.


## Nota

Este script forma parte de la política de alertamiento OrangeBox. Las reglas deciden **qué pasó**; este script decide **cómo avisarnos sin convertir el correo en una ametralladora de spam**.


## Eventos consolidados de vulnerabilidades

El detector complementario escribe eventos JSONL en `/var/ossec/logs/vulnerability-alerts/events.jsonl`. Wazuh los lee mediante `localfile` con `log_format=json` y las reglas 100321–100323 convierten cada evento en una alerta normal.

Cada evento contiene una sola CVE con la lista completa de agentes afectados, IP disponible, paquetes/versiones, descripción y fecha de publicación.

Para este tipo de evento, la alerta nace técnicamente del manager (agente 000), pero `data.affected_agents` contiene los endpoints afectados. La integración usa los grupos efectivos de cada agente para calcular destinatarios con `CLIENT_GROUPS`:

- `operator@example.com` recibe un correo consolidado con todos los agentes afectados.
- Cada contacto de cliente con `enabled: 1` recibe una copia filtrada que incluye solamente los agentes de su grupo.
- Si una IP no viene en el documento del inventario, la integración intenta recuperarla desde el manager.
- La misma CVE no genera un correo individual por cada agente.

Esta ruta específica de vulnerabilidades no usa el buffer de 10 minutos por agente; las alertas normales continúan siguiendo su lógica de envío inmediato, deduplicación y agrupación. Para probar una CVE que ya conste como notificada sin vaciar SQLite, el detector soporta `--dry-run --force --cve CVE-...` para inspeccionar el evento y `--force --cve CVE-...` para emitir un evento de prueba real. Este último sí puede enviar correos.


### OOM por límite de memoria cgroup (regla 5108)

La integración omite únicamente el correo cuando se cumplen todas estas condiciones:

- La alerta corresponde a la regla `5108`.
- El agente pertenece a uno de los grupos funcionales efectivos `cpanel` o `DNS`.
- `full_log` contiene la firma `Memory cgroup out of memory: Killed process`.

La coincidencia es específica del OOM de un límite cgroup. Las firmas de OOM global del kernel, como `Out of Memory: Killed process` o `oom-kill` con `oom_memcg=/`, continúan notificándose. Si falta el grupo o no se puede resolver, el filtro opera fail-open y conserva el correo.

La regla, el nivel y la alerta original permanecen en Wazuh/Indexer. La excepción no añade `5108` a `NO_EMAIL_RULES`; solo evita el correo del evento cgroup que coincide exactamente.
