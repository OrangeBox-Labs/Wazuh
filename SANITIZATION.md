# Sanitización de la distribución pública

Este repositorio contiene una distribución **sanitizada** de configuraciones y herramientas de OrangeBox para Wazuh. No es un mirror Git de una instalación productiva ni representa la topología de ningún cliente.

La implementación operativa completa se mantiene de forma privada. El contenido publicado conserva lógica reutilizable y reemplaza datos privados por ejemplos documentales. Un archivo público puede diferir intencionalmente de su equivalente privado cuando la versión pública usa placeholders o valores configurables más seguros.

## Valores de ejemplo

| Tipo | Valor de documentación |
|---|---|
| IPv4 | Rangos TEST-NET de RFC 5737: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` |
| Hostname/FQDN | `host01.example.invalid`, `server.example.invalid` |
| Dominio | `example.com`, `example.net`, `example.org` |
| Correo | `user@example.com`, `user@example.test` |
| Grupo | `CLIENTE_01`, `CLIENTE_02` |
| Usuario | `service-user`, `operator` |

No sustituyas una IP privada por cualquier dirección pública de Internet. Usa TEST-NET. No copies valores reales desde logs, alertas, documentación, capturas o configuraciones de clientes.

`127.0.0.1`, `0.0.0.0` y `169.254.169.254` pueden aparecer cuando son necesarios para explicar comportamiento de loopback, binding o metadatos cloud; su presencia debe tener justificación técnica.

## Datos que no deben aparecer en Git público

- IPs privadas o públicas de infraestructura, proxies, agentes, servidores y clientes;
- hostnames, dominios internos, nombres de VM/tenants, rutas de clientes o usuarios;
- correos reales, nombres personales, grupos e identificadores de agente;
- listas CDB operativas de proxies, SFTP, allowlists, inventarios o IOC privadas;
- contraseñas, tokens, API keys, Auth-Keys, certificados, claves privadas, cookies o URLs firmadas;
- logs, alertas, fixtures reales, capturas, reportes, SQLite/JSONL, caches, exports y volcados;
- RPMs privados, builds candidatos y artefactos internos no aprobados.

Una IP, hash o nombre de host puede identificar actividad o infraestructura aunque no sea una credencial.

## Mantener plantillas, no copiar inventarios

Al sincronizar lógica desde la fuente privada:

- conserva las CDB públicas genéricas como `orangebox-sftp-authorized`, `orangebox-web-auth-proxies`, `orangebox-web-discovery-proxies`, `orangebox-zimbra-agents` y las listas BackupPC de ejemplo;
- conserva `orangebox-reports-example` como schedule genérico; nunca publiques cron individuales de clientes;
- no sustituyas datos TEST-NET o `example.invalid` por valores privados;
- parametriza hostnames (por ejemplo, `BACKUPPC_HOSTNAME`) en vez de fijar un destino real en el script;
- no publiques el RPM OPT privado ni builds candidatos solo porque el builder esté versionado.

Una CDB con valores de ejemplo no representa una lista autorizada real. Reemplázala localmente y valida la semántica de cada regla antes de habilitar Active Response.

## Revisión previa a cada publicación

1. Comparar los dos árboles y clasificar cada diferencia como código genérico, configuración parametrizable, dato privado o artefacto excluido.
2. Buscar IPs, dominios, emails, hostnames, grupos, IDs, rutas, nombres de usuario y clientes en código, comentarios, pruebas y documentación.
3. Buscar credenciales, tokens, claves privadas, certificados, URL firmadas y valores de autenticación.
4. Comprobar las referencias de los archivos nuevos y los nombres de las CDB, rutas, funciones y grupos que se hayan renombrado.
5. Mantener o mejorar los ejemplos públicos existentes cuando sean más seguros que la fuente privada.
6. Ejecutar la CI pública (Python, Bash, XML y pruebas); complementar reglas/CDB con `wazuh-analysisd -t` y `wazuh-logtest` en una instalación compatible.
7. Revisar el árbol público completo después de los cambios.

Los commits se hacen explícitamente sobre `main` en el repositorio público. No se fusiona ni copia el historial Git privado; se publican únicamente archivos/blobs revisados y sanitizados.

## Si se detecta una exposición

Eliminar un archivo en un commit nuevo no elimina su contenido del historial. Revoca/rota credenciales expuestas, investiga su posible uso y evalúa un procedimiento separado para sanear el historial. Considera que forks, clones y caches pueden conservar versiones anteriores.

## Límites

El repositorio público es una **referencia técnica**, no un paquete listo para instalar sin adaptación. La organización que lo utilice debe reemplazar valores de ejemplo, revisar permisos, CDB, destinatarios, exclusiones y Active Response, probar en laboratorio y verificar el resultado en sus propios Agents/Manager.

La automatización CI valida el contenido; no despliega a producción ni certifica que un entorno externo esté configurado de forma segura.
