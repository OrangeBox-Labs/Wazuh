# OrangeBox Wazuh — estado de la distribución pública

> Revisión del repositorio `main`: 16 de diciembre de 2026. Este documento describe únicamente el contenido versionado. **No demuestra que exista una instalación desplegada ni que un Manager/Agent externo use estos mismos archivos.**

## Alcance de la distribución

El repositorio público contiene una selección genérica y sanitizada de componentes OrangeBox para Wazuh. Es una referencia de implementación, no una copia de datos operacionales. La fuente de verdad funcional se mantiene en un repositorio privado de ingeniería; los cambios se publican después de su revisión y sanitización.

| Subsistema | Contenido versionado |
|---|---|
| Manager | `configuration/manager/etc/ossec.conf` y documentación |
| Reglas | `configuration/manager/etc/rules/*.xml` y Markdown adyacente |
| Decoders | `configuration/manager/etc/decoders/` |
| Perfiles FIM | `configuration/manager/etc/shared/{default,cpanel,zimbra,webserver}/` |
| CDB de ejemplo | `configuration/manager/etc/lists/` |
| Integraciones | correo, Active Response, vulnerabilidades |
| Reportes | motor ejecutivo/detallado y documentación |
| Agent | instalador y builder OPT |
| Herramientas | utilidades de actualización, verificación y despliegue |
| Pruebas | `tests/` y GitHub Actions |

## Detección y cobertura

Los rulesets cubren autenticación, SSH/SUDO, hardening/FIM, IOC, web, PHP2Shell, correo, BIND/DNS, YARA, ataques de disponibilidad y eventos de vulnerabilidades. Los decoders propios complementan los decoders nativos sin sustituirlos cuando no es necesario.

La detección WordPress incluye correlaciones para abuso REST Batch y enumeración de scripts PHP bajo `wp-content/uploads` (reglas 10056–10059). La detección SMTP incluye una correlación de password spraying (10711) basada en múltiples cuentas distintas desde una misma IP.

Las reglas son la fuente de detección. Las CDB añaden contexto o exclusiones específicas; no deben convertirse en allowlists generales. Las reglas que contienen Active Response deben revisarse junto con `ossec.conf`, sus selectores, duración y exclusiones locales.

## FIM y excepciones de notificación

La integración aplica una excepción específica para OOM de memoria cgroup de la regla 5108: solo omite el correo cuando el agente pertenece a los grupos funcionales efectivos `cpanel` o `DNS` y el log contiene `Memory cgroup out of memory: Killed process`. Los OOM globales del kernel continúan notificándose. La alerta original y su nivel permanecen en Wazuh/Indexer; si el grupo no puede resolverse, se conserva el correo (fail-open).

Los perfiles compartidos permiten graduar el alcance entre Linux general, cPanel, Zimbra/Carbonio y servidores web. La configuración FIM debe validarse junto con las reglas que procesan los eventos.

La integración de correo contiene excepciones genéricas para ciertos cambios operacionales. Para los eventos de `/etc/hosts` sin diff utilizable, la supresión de correo requiere regla 10036, ruta exacta, evento modificado, modo scheduled/realtime, ausencia de auditoría, cambios limitados a inode/mtime/hashes, inode+mtime+SHA-256 y hashes anterior/nuevo válidos y distintos, sin cambio de tamaño u otros atributos. **La falta de diff no demuestra que el contenido sea benigno**: la excepción suprime solo el correo y la alerta se conserva en Wazuh. Revise la política antes de desplegarla en una instalación propia.

Las exclusiones de correo para alertas repetitivas no eliminan las reglas, bajan su nivel ni desactivan Active Response.

## Active Response

La configuración versionada utiliza selectores explícitos, por ejemplo `firewall-drop`, YARA y cuarentena. Los tiempos y alcances exactos deben inspeccionarse en `configuration/manager/etc/ossec.conf`; no se deben inferir a partir del nivel de una alerta.

Antes de activar una respuesta automática:

1. confirmar que la regla tiene suficiente confianza;
2. comprobar el campo de IP que espera la acción;
3. revisar allowlists y proxies locales;
4. validar los timeouts y el lugar de ejecución;
5. probar primero en laboratorio y confirmar la ejecución real en el Agent.

## CDB y datos de ejemplo

Las CDB publicadas contienen valores reservados para documentación o plantillas genéricas. No son una allowlist lista para producción. Deben sustituirse localmente, con revisión de cada origen/destino y prueba de reglas positiva/negativa. No se deben usar las listas de ejemplo como inventario de clientes, proxies ni IOC reales.

Los crons públicos son plantillas; los schedules y destinatarios de cada organización deben definirse fuera de este repositorio o mantenerse en configuración privada.

## Agent, YARA y vulnerabilidades

`tools/agent/install.sh` instala y ajusta los componentes del Agent según el sistema soportado. YARA descarga su ruleset externo y registra su commit para trazabilidad. El motor de vulnerabilidades consolida resultados por CVE/agente y los publica al pipeline Wazuh; sus estados de runtime (SQLite, JSONL e inventarios) permanecen fuera de Git.

## Validación

Desde la raíz del repositorio:

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
bash tests/test_agent_audit_rotation.sh
```

El workflow `OrangeBox regression tests` compila Python, valida sintaxis Bash y XML y ejecuta las pruebas unitarias. La suite que necesita `wazuh-logtest` requiere un Manager compatible y se ejecuta manualmente. La CI no ejecuta Active Response ni despliega archivos a servidores externos.

## Límites de estado

- Un archivo en `main` no significa que haya sido desplegado.
- Un test verde valida el contrato probado, no la seguridad de cada topología externa.
- Los rangos TEST-NET, dominios `example.*` y destinatarios genéricos son placeholders.
- Cada instalación debe adaptar las rutas, grupos, CDB, destinatarios, credenciales externas, permisos y Active Response antes de producción.

Consulte [README.md](README.md), [SANITIZATION.md](SANITIZATION.md) y [tests/README.md](tests/README.md) antes de adaptar la distribución.
