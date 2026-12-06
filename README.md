# OrangeBox · Wazuh

> Reglas, configuraciones de referencia y herramientas para mejorar la seguridad de Wazuh en Linux Enterprise.

[![OrangeBox IT Services](https://img.shields.io/badge/OrangeBox-IT%20Services-ff6a00?style=for-the-badge)](https://www.orangebox.cl/)
[![Wazuh](https://img.shields.io/badge/Wazuh-security-0073c6?style=for-the-badge)](https://wazuh.com/)

## Qué contiene

Este repositorio publica componentes reutilizables de OrangeBox para Wazuh Manager y Agent: reglas, decoders, perfiles FIM, integraciones, herramientas, reportes, pruebas y documentación. Está orientado a detección de amenazas, integridad de archivos, autenticación, explotación web, correo, IOC, YARA y Active Response.

**Es una distribución de referencia sanitizada, no una copia literal de una infraestructura productiva.** Los hostnames, direcciones, grupos, destinatarios y CDB que aparecen aquí son ejemplos. Antes de desplegar, cada organización debe adaptar y validar esos valores.

## Alcance y relación con la fuente de verdad

La implementación completa se mantiene en un repositorio privado de ingeniería de OrangeBox. Este proyecto público es una distribución derivada y revisada:

- No es un mirror Git del repositorio privado y no contiene su historial.
- Los componentes genéricos se sincronizan después de revisar código, configuración, pruebas y documentación.
- Los datos privados se sustituyen por placeholders, nombres `example.invalid`, correos `example.com` / `example.test` y direcciones TEST-NET.
- Las listas de clientes, proxies reales, IOC operacionales, crons individuales, inventarios, logs, capturas y paquetes privados se excluyen.
- No se deben inferir hosts, topología, rangos permitidos ni destinatarios de los ejemplos publicados.

La política completa está en [SANITIZATION.md](SANITIZATION.md). Las entradas genéricas de las CDB son plantillas: reemplácelas localmente por valores verificados antes de habilitar una detección que dependa de ellas.

## Estructura

```text
configuration/manager/   Configuración de Manager, reglas, decoders y perfiles
packages/agent/          Builder de paquetes OPT
tools/                   Instaladores y utilidades
tests/                   Pruebas; no se despliegan al Manager
docs/                    Guías técnicas
articles/                Material técnico publicable
```

El árbol `configuration/manager/` refleja la raíz de instalación de Wazuh y puede servir como base para despliegues controlados. No se recomienda ejecutar un `rsync` indiscriminado ni copiar la configuración sin revisar las secciones locales de cada entorno.

## Componentes

### Reglas y perfiles

Los rulesets están en `configuration/manager/etc/rules/` y tienen documentación adyacente. Los decoders propios están en `configuration/manager/etc/decoders/`. Los perfiles compartidos (`default`, `cpanel`, `zimbra`, `webserver`) viven en `configuration/manager/etc/shared/`.

La política FIM debe revisarse junto con las reglas que consumen sus eventos. Las excepciones deben ser específicas y verificables; evitar whitelists globales por proceso, ruta, usuario o grupo.

### Integraciones y respuesta

- `custom-orangebox-email.py` controla notificaciones, agrupación y deduplicación. Una supresión de correo no elimina la alerta original de Wazuh.
- `orangebox_active_response.py` lee la política configurada de Active Response.
- `vulnerability-alerts/` consolida los hallazgos CVE.
- `reports/` genera resúmenes y reportes detallados.
- `tools/agent/install.sh` instala el conjunto de componentes del Agent, según sus opciones.

Active Response puede bloquear tráfico o poner archivos en cuarentena. Revise los selectores, exclusiones, timeouts y alcance local antes de habilitarlo.

## Instalación y adaptación

1. Revise [SANITIZATION.md](SANITIZATION.md) y sustituya cada valor de ejemplo.
2. Adapte `ossec.conf`, destinatarios, Manager/Indexer, proxies, grupos y CDB a su topología real.
3. Revise las reglas y los perfiles que se aplican a cada grupo de Agents.
4. Valide sintaxis y reglas antes de reiniciar servicios.
5. Despliegue primero en un entorno de prueba y confirme los eventos y respuestas en el Manager y en el Agent.

GitHub Actions valida el contenido del repositorio; **no despliega cambios** a ninguna instalación Wazuh.

## Validación

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
bash tests/test_agent_audit_rotation.sh
```

El workflow **OrangeBox regression tests** verifica sintaxis Python, Bash, XML y las suites unitarias. La prueba `tests/test-ioc-active-response.sh` necesita un Wazuh Manager instalado y `wazuh-logtest`; no forma parte de la CI genérica.

## Documentación

- [Arquitectura de referencia](ARCHITECTURE.md)
- [Estado del repositorio](SYSTEM_STATUS.md)
- [Política de sanitización](SANITIZATION.md)
- [Árbol de configuración](configuration/README.md)
- [Pruebas](tests/README.md)

La documentación detallada de reglas, decoders, integraciones y perfiles se mantiene junto a sus archivos.

## OrangeBox IT Services

Enterprise Linux · Wazuh · Security · Monitoring · Zimbra · VMware · Infrastructure

https://www.orangebox.cl/
