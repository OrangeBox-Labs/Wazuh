# Decoder hermano Postfix SASL: extracción de usuario

Este decoder complementa el decoder nativo `postfix-sasl` para extraer el usuario SASL sin reemplazar ni modificar el decoder original.

## Evento de referencia

```text
Dec  2 03:18:14 mail postfix/smtps/smtpd[545935]: warning: unknown[192.0.2.88]: SASL LOGIN authentication failed: authentication failure, sasl_username=contacto@example.test
```

El decoder nativo extrae `srcip`. El decoder hermano de OrangeBox extrae `sasl_username` al campo estático `user`.

## Diseño de decoders hermanos

- Decoder: `postfix-sasl`, el mismo nombre del decoder nativo.
- Parent: `postfix`, el mismo padre que el decoder nativo.
- No declara `prematch`: la condición nativa ya reconoce el evento.
- No declara `offset`: ambos regex hermanos buscan de forma independiente sobre el evento completo.
- El regex PCRE2 captura el valor de `sasl_username` hasta el primer espacio o coma y lo almacena como `user`.
- No modifica la extracción de `srcip`, no usa `use_own_name` y no modifica archivos de `ruleset/decoders`.

En Wazuh 4.14.9, `_OS_AddOSDecoder()` marca `get_next` en el decoder existente cuando encuentra otro decoder con el mismo nombre y padre, y ambos contienen regex. En `DecodeEvent()`, los regex sin offset se evalúan sobre `lf->log`; por eso no hace falta encadenar el segundo patrón con `after_regex`. El código fuente está en `src/analysisd/decoders/decoders_list.c` y `src/analysisd/decoders/decoder.c`, tag `v4.14.9`.

## Resultado esperado

La fase 2 de `wazuh-logtest` debe mostrar:

```text
name: 'postfix'
parent: 'postfix'
srcip: '192.0.2.88'
user: 'contacto@example.test'
```

La fase 3 debe conservar la clasificación nativa `3332`. Tras cuatro cuentas distintas de la misma IP en 600 segundos, la regla OrangeBox `10711` debe dispararse.
